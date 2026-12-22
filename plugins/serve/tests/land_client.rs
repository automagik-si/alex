//! `alex-serve land` against real git repositories and a loopback mock Lander.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use alex_serve::land_client::{
    LandOutcome, LandToken, PrepareOptions, prepare_land_bundle, run_land_cmd_to, submit_land_bundle,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const TOKEN: &str = "land-test-token-0123456789";
const SHA1: &str = "1111111111111111111111111111111111111111";
const SHA256: &str = "2222222222222222222222222222222222222222222222222222222222222222";

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("ax-land-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(dir).unwrap())
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git_input(dir: &Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut cmd = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(key);
        }
    }
    let mut child = cmd
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
        // Detached maintenance would write to the repository while a test inspects it.
        .args(["-c", "gc.auto=0", "-c", "maintenance.auto=false"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

fn git(dir: &Path, args: &[&str]) -> String {
    String::from_utf8_lossy(&git_input(dir, args, b"")).trim().to_string()
}

fn commit(dir: &Path, message: &str) {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", message]);
}

/// `dev` (also `origin/dev`) holds the base; the checked-out `feature` branch is two commits ahead.
fn fixture() -> (Tmp, PathBuf) {
    let tmp = Tmp::new();
    let repo = tmp.path("repo");
    fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "dev"]);
    fs::write(repo.join("a.txt"), "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\n").unwrap();
    fs::write(repo.join("old.txt"), "moved\n").unwrap();
    fs::write(repo.join("run.sh"), "#!/bin/sh\n").unwrap();
    fs::write(repo.join("blob.bin"), [0u8, 1, 2, 3]).unwrap();
    commit(&repo, "base");
    git(&repo, &["update-ref", "refs/remotes/origin/dev", "HEAD"]);
    git(&repo, &["checkout", "-q", "-b", "feature"]);
    fs::write(repo.join("a.txt"), "one\ntwo\nthree\nfour\nFIVE\nsix\nseven\neight\n").unwrap();
    fs::rename(repo.join("old.txt"), repo.join("new.txt")).unwrap();
    commit(&repo, "edit and rename");
    fs::set_permissions(repo.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(repo.join("blob.bin"), [0u8, 9, 9, 9, 0]).unwrap();
    commit(&repo, "mode and binary");
    (tmp, repo)
}

fn prepare(repo: &Path, out: &Path, opts: &PrepareOptions) -> anyhow::Result<alex_serve::land_client::PreparedLand> {
    prepare_land_bundle(repo, "origin/dev", "HEAD", out, opts)
}

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Every file under `dir` with its content, to show the source repository was not written to.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in fs::read_dir(next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let content = fs::read(&path).unwrap();
                files.insert(path, content);
            }
        }
    }
    files
}

// --- mock Lander ------------------------------------------------------------------------------

#[derive(Clone)]
enum Reply {
    /// Status line code, extra headers, body.
    Http(u16, String, Vec<u8>),
    /// A body delimited by connection close, without `Content-Length`.
    Unsized(u16, Vec<u8>),
    Drop,
    Hang,
}

fn reply(code: u16, body: Value) -> Reply {
    Reply::Http(code, String::new(), body.to_string().into_bytes())
}

/// Request head and body, in arrival order.
type Requests = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

struct Mock {
    url: String,
    port: u16,
    connections: Arc<AtomicUsize>,
    requests: Requests,
}

async fn mock(reply: Reply) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (count, seen) = (connections.clone(), requests.clone());
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let (reply, seen) = (reply.clone(), seen.clone());
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 16 * 1024];
                let (head, body) = loop {
                    if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&data[..at]).to_ascii_lowercase();
                        let length: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .map_or(0, |v| v.trim().parse().unwrap());
                        if data.len() >= at + 4 + length {
                            break (String::from_utf8_lossy(&data[..at]).into_owned(), data[at + 4..].to_vec());
                        }
                    }
                    match stream.read(&mut buf).await {
                        Ok(n) if n > 0 => data.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                };
                seen.lock().unwrap().push((head, body));
                match reply {
                    Reply::Http(code, headers, body) => {
                        let head = format!(
                            "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    }
                    Reply::Unsized(code, body) => {
                        let head = format!("HTTP/1.1 {code} X\r\nConnection: close\r\n\r\n");
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    }
                    Reply::Drop => {}
                    Reply::Hang => std::future::pending().await,
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    Mock { url: format!("http://127.0.0.1:{port}"), port, connections, requests }
}

// --- CLI driver -------------------------------------------------------------------------------

struct Run {
    code: i32,
    out: String,
    err: String,
}

impl Run {
    /// Exactly one JSON object on stdout.
    fn json(&self) -> Value {
        assert_eq!(self.out.lines().count(), 1, "{}", self.out);
        let value: Value = serde_json::from_str(&self.out).unwrap();
        assert_eq!(value["schema"], "alex.land.cli.v1");
        assert_eq!(value["exit_code"], self.code);
        assert_eq!(value["ok"], self.code == 0);
        value
    }
}

async fn land(repo: &Path, extra: &[&str]) -> Run {
    let mut args = vec!["--repo-dir".to_string(), repo.display().to_string()];
    args.extend(extra.iter().map(|s| s.to_string()));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_land_cmd_to(&args, &mut out, &mut err).await.unwrap();
    let run = Run { code, out: String::from_utf8(out).unwrap(), err: String::from_utf8(err).unwrap() };
    assert!(!run.out.contains(TOKEN) && !run.err.contains(TOKEN), "token leaked: {}{}", run.out, run.err);
    run
}

fn token_file(tmp: &Tmp) -> String {
    let path = tmp.path("token");
    fs::write(&path, format!("{TOKEN}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path.display().to_string()
}

async fn submit(repo: &Path, tmp: &Tmp, url: &str, extra: &[&str]) -> Run {
    let token = token_file(tmp);
    let mut args = vec!["--endpoint", url, "--token-file", &token, "--change-id", "chg-1", "--repo", "org/repo"];
    args.extend_from_slice(extra);
    land(repo, &args).await
}

// --- tests ------------------------------------------------------------------------------------

#[tokio::test]
async fn landed_request_is_complete_and_its_bundle_imports_into_a_clone_of_base() {
    let (tmp, repo) = fixture();
    let server = mock(reply(
        200,
        json!({"status":"landed","commit_sha":SHA1,"receipt_sha256":SHA256,"ledger_ref":"refs/l/1","extra":1}),
    ))
    .await;
    let before = snapshot(&repo);
    let run = submit(&repo, &tmp, &server.url, &[]).await;
    assert_eq!(run.code, 0, "{}", run.err);
    assert!(run.out.starts_with(&format!("Landed on dev: {SHA1}\n")), "{}", run.out);
    assert_eq!(snapshot(&repo), before);

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let (head, body) = &requests[0];
    assert!(head.starts_with("POST /v1/land HTTP/1.1\r\n"), "{head}");
    let header = |name: &str| {
        head.lines()
            .find_map(|l| l.split_once(": ").filter(|(k, _)| k.eq_ignore_ascii_case(name)))
            .map(|(_, v)| v.to_string())
            .unwrap()
    };
    assert_eq!(header("authorization"), format!("Bearer {TOKEN}"));
    assert_eq!(header("idempotency-key"), "chg-1");
    let boundary = header("content-type").split_once("boundary=").unwrap().1.to_string();

    let delimiter = format!("--{boundary}");
    let find = |from: usize, needle: &[u8]| from + body[from..].windows(needle.len()).position(|w| w == needle).unwrap();
    let meta_start = find(0, b"\r\n\r\n") + 4;
    let meta_end = find(meta_start, format!("\r\n{delimiter}").as_bytes());
    let bundle_start = find(meta_end, b"\r\n\r\n") + 4;
    let tail = format!("\r\n{delimiter}--\r\n");
    let bundle = &body[bundle_start..body.len() - tail.len()];
    assert!(body.ends_with(tail.as_bytes()));
    let text = String::from_utf8_lossy(body);
    assert_eq!(text.matches("Content-Disposition:").count(), 2);
    assert!(text.contains("name=\"metadata\"\r\nContent-Type: application/json"));
    assert!(text.contains("name=\"bundle\"; filename=\"chg-1.bundle\"\r\nContent-Type: application/x-git-bundle"));

    let meta: Value = serde_json::from_slice(&body[meta_start..meta_end]).unwrap();
    let head_commit = git(&repo, &["rev-parse", "HEAD"]);
    let base = git(&repo, &["rev-parse", "dev"]);
    assert_eq!(meta.as_object().unwrap().len(), 10);
    assert_eq!(meta["schema"], "alex.land.v1");
    assert_eq!(meta["repo"], "org/repo");
    assert_eq!(meta["target_branch"], "dev");
    assert_eq!(meta["change_id"], "chg-1");
    assert_eq!(meta["base_commit"], base);
    assert_eq!(meta["head_commit"], head_commit);
    assert_eq!(meta["head_tree"], git(&repo, &["rev-parse", "HEAD^{tree}"]));
    assert_eq!(meta["bundle_sha256"], sha(bundle));
    assert_eq!(meta["bundle_bytes"], bundle.len());

    // The server side: import into a clone that only has the base, then recompute the patch hash.
    let bundle_path = tmp.path("received.bundle");
    fs::write(&bundle_path, bundle).unwrap();
    let server_repo = tmp.path("server.git");
    git(
        &tmp.0,
        &["clone", "-q", "--bare", "--no-local", "--single-branch", "-b", "dev", "repo", "server.git"],
    );
    git(
        &server_repo,
        &[
            "-c",
            "fetch.fsckObjects=true",
            "fetch",
            "-q",
            bundle_path.to_str().unwrap(),
            "refs/alex/land/chg-1:refs/heads/imported",
        ],
    );
    assert_eq!(git(&server_repo, &["rev-parse", "imported"]), head_commit);
    git(&server_repo, &["fsck", "--full", "--strict"]);
    let patch = git_input(
        &server_repo,
        &[
            "diff-tree", "-r", "-p", "--full-index", "--no-ext-diff", "--no-textconv", "--no-renames",
            "--no-color", "--unified=3", "--diff-algorithm=myers", "--src-prefix=a/", "--dst-prefix=b/", &base,
            &head_commit,
        ],
        b"",
    );
    assert_eq!(meta["patch_sha256"], sha(&patch));
}

#[tokio::test]
async fn every_outcome_has_its_exit_code_output_and_json_shape() {
    let (tmp, repo) = fixture();
    let cases = [
        (200, 0, json!({"status":"landed","commit_sha":SHA1,"receipt_sha256":SHA256,"ledger_ref":"l"})),
        (
            409,
            3,
            json!({"status":"conflict","next":"rebase\u{1b}[2J\nLanded on dev: forged","conflicts":[
                {"path":"a\u{1b}[31m.txt","kind":"modify_delete",
                 "base":{"oid":SHA1,"mode":"100644","size":3},"ours":{"oid":SHA1,"mode":"100755"},
                 "hunks":[{"ours":"x\u{9b}\n","theirs":"y\n"}]}]}),
        ),
        (
            422,
            4,
            json!({"status":"gate_failed","summary":"tests\u{7} failed","checks":[
                {"name":"unit","passed":false,"exit_code":101,"log_sha256":SHA256,"summary":"2\u{202e} failed"},
                {"name":"fmt","passed":true}]}),
        ),
        (202, 5, json!({"status":"pending_approval","approval_id":"ap-1","approval_url":"https://x.invalid/a"})),
    ];
    for (http, exit, body) in cases {
        let server = mock(reply(http, body.clone())).await;
        let human = submit(&repo, &tmp, &server.url, &[]).await;
        assert_eq!(human.code, exit, "{}", human.err);
        assert!(!human.out.chars().any(|c| (c.is_control() && c != '\n') || c == '\u{202e}'), "{:?}", human.out);
        assert_eq!(human.out.lines().any(|l| l.starts_with("Landed")), exit == 0, "{}", human.out);
        if exit != 0 {
            assert!(!human.out.lines().any(|l| l.to_lowercase().starts_with("landed")));
        }

        let run = submit(&repo, &tmp, &server.url, &["--json"]).await;
        assert!(!run.out.trim_end().chars().any(|c| c.is_control() || c == '\u{202e}'), "{:?}", run.out);
        let value = run.json();
        assert_eq!(run.code, exit);
        assert_eq!(value["result"], body["status"]);
        assert_eq!(value["change_id"], "chg-1");
        assert_eq!(value["metadata"]["schema"], "alex.land.v1");
        let outcome: LandOutcome = serde_json::from_value(value["outcome"].clone()).unwrap();
        assert_eq!(outcome, serde_json::from_value(body).unwrap(), "escaping must be lossless");
    }
}

#[tokio::test]
async fn untrustworthy_answers_are_never_success() {
    let (tmp, repo) = fixture();
    let landed = json!({"status":"landed","commit_sha":SHA1,"receipt_sha256":SHA256,"ledger_ref":"l"});
    let huge = vec![b' '; 4 * 1024 * 1024 + 1];
    let echo = format!("bad token \u{1b}[31m{TOKEN}\r\nLanded");
    // (reply, whether the outcome is unknown, text expected on stderr)
    let cases = [
        (reply(422, landed.clone()), true, "contradicts"),
        (reply(201, landed.clone()), true, "HTTP 201"),
        (reply(200, json!({"status":"conflict","conflicts":[]})), true, "contradicts"),
        (reply(409, json!({"status":"gate_failed","checks":[],"summary":""})), false, "contradicts"),
        (reply(200, json!({"status":"merged","commit_sha":SHA1})), true, "not a valid outcome"),
        (reply(200, json!({"status":"landed","commit_sha":"HEAD","receipt_sha256":SHA256,"ledger_ref":"l"})), true, "malformed"),
        (Reply::Http(200, String::new(), b"<html>".to_vec()), true, "not a valid outcome"),
        (Reply::Http(500, String::new(), echo.clone().into_bytes()), true, "[redacted]"),
        (Reply::Http(401, String::new(), echo.into_bytes()), false, "[redacted]"),
        (Reply::Http(200, String::new(), huge.clone()), true, "over 4194304 bytes"),
        (Reply::Unsized(200, huge), true, "over 4194304 bytes"),
        (Reply::Drop, true, "after sending began"),
        (Reply::Hang, true, "timed out"),
    ];
    for (answer, unknown, expected) in cases {
        let server = mock(answer).await;
        let run = submit(&repo, &tmp, &server.url, &["--json", "--timeout-secs", "2"]).await;
        assert_eq!(run.code, 1, "{expected}: {}", run.out);
        let value = run.json();
        assert_eq!(value["result"], "error");
        assert_eq!(value["change_id"], "chg-1");
        assert_eq!(value["outcome_unknown"], unknown, "{expected}: {}", run.err);
        assert!(run.err.contains(expected), "{expected}: {}", run.err);
        let retry = format!(
            "retry with the same change id (--change-id chg-1 --head {} --base {})",
            git(&repo, &["rev-parse", "HEAD"]),
            git(&repo, &["rev-parse", "dev"])
        );
        assert_eq!(run.err.contains(&retry), unknown, "{}", run.err);
        assert!(!run.err.contains('\u{1b}') && !run.err.contains('\r'));
        assert_eq!(server.connections.load(Ordering::SeqCst), 1, "{expected}: no automatic retry");
    }

    // The advertised retry still reaches the Lander once the base ref already holds the change.
    let (head, base) = (git(&repo, &["rev-parse", "HEAD"]), git(&repo, &["rev-parse", "dev"]));
    git(&repo, &["update-ref", "refs/remotes/origin/dev", &head]);
    let server = mock(reply(200, landed)).await;
    assert_eq!(submit(&repo, &tmp, &server.url, &[]).await.code, 1);
    assert_eq!(submit(&repo, &tmp, &server.url, &["--head", &head, "--base", &base]).await.code, 0);
    git(&repo, &["update-ref", "refs/remotes/origin/dev", &base]);

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let run = submit(&repo, &tmp, &format!("http://{closed}"), &["--json"]).await;
    assert_eq!(run.json()["outcome_unknown"], false);
    assert!(run.err.contains("nothing was sent"), "{}", run.err);
}

/// The token holds characters JSON may escape, so an echo of it need not match byte for byte.
#[tokio::test]
async fn an_echoed_token_is_redacted_however_it_is_encoded() {
    const SECRET: &str = "land/to\"ken-0123";
    let (tmp, repo) = fixture();
    let token = tmp.path("secret");
    fs::write(&token, SECRET).unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    let raw = |code, body: &str| Reply::Http(code, String::new(), body.as_bytes().to_vec());
    let gate = r#"{"status":"gate_failed","summary":"saw ECHO","checks":[{"name":"ECHO","passed":false}]}"#;
    let mut cases = Vec::new();
    for echo in [r#"land\/to\"ken-0123"#, r#"land/to\"ken-0123"#, r#"\u006cand/to\u0022ken-0123"#] {
        for (reply, code) in [
            (raw(422, &gate.replace("ECHO", echo)), 4),
            (raw(401, &format!(r#"{{"error":"bad {echo}","{echo}":1}}"#)), 1),
            (raw(422, &format!(r#"{{"status":"unknown","x":["{echo}"]}}"#)), 1),
            // Not JSON, so it cannot be decoded.
            (raw(502, &format!("<p>bad {echo}</p>")), 1),
        ] {
            cases.push((reply, code));
        }
    }
    // Upstream bodies and log lines, passed on raw or inside a string of the server's own JSON.
    let every_char: String = SECRET.chars().map(|c| format!("\\u{:04x}", c as u32)).collect();
    for upstream in [
        json!({ "auth": SECRET }).to_string(),
        json!({ "error": json!({ "auth": SECRET }).to_string() }).to_string(),
        every_char,
        r#"\u006cand/to\u0022ken-0123"#.into(),
        "<p>bad land/to&quot;ken-0123</p>".into(),
        "<p>bad land/to&#34;ken-0123</p>".into(),
        "<p>bad land&#x2F;to&#x22;ken-0123</p>".into(),
        "<p>bad land/to&amp;quot;ken-0123</p>".into(),
        r"nginx: land/to\x22ken-0123".into(),
        "/login?t=land%2Fto%22ken-0123".into(),
        "/login?t=land%252fto%2522ken-0123".into(),
        // Still not plain after many layers.
        format!("%{}22", "25".repeat(40)),
    ] {
        cases.push((raw(502, &upstream), 1));
        cases.push((reply(401, json!({ "error": format!("upstream: {upstream}") })), 1));
        let checks = json!([{ "name": upstream, "passed": false }]);
        cases.push((reply(422, json!({ "status": "gate_failed", "summary": upstream, "checks": checks })), 4));
    }
    let mut leaks = Vec::new();
    for (reply, code) in cases {
        let Reply::Http(_, _, body) = &reply else { unreachable!() };
        let body = String::from_utf8_lossy(body).into_owned();
        let server = mock(reply).await;
        for json in [&[][..], &["--json"]] {
            let mut args = vec!["--endpoint", &server.url, "--token-file", token.to_str().unwrap(), "--repo", "r"];
            args.extend_from_slice(json);
            let run = land(&repo, &args).await;
            assert_eq!(run.code, code, "{}", run.err);
            let shown = format!("{}{}", run.out, run.err);
            let hidden = shown.contains("[redacted]") || shown.contains("withheld");
            if shown.contains("ken-0123") || !hidden {
                leaks.push(format!("{code} {json:?} {body}"));
            }
        }
    }
    assert!(leaks.is_empty(), "{} leaks:\n{}", leaks.len(), leaks.join("\n"));

    // Escapes that do not hide the token stay readable.
    let harmless = r#"<p>100% of caf\u00e9 &amp; land&#47;to failed %zz &unknown; \"#;
    let server = mock(raw(502, harmless)).await;
    let run = land(&repo, &["--endpoint", &server.url, "--token-file", token.to_str().unwrap()]).await;
    assert!(run.err.contains(harmless), "{}", run.err);

    // Too short to redact without mangling ordinary text, so it is never sent.
    fs::write(&token, "abc1234").unwrap();
    let server = mock(raw(401, "bad token abc1234")).await;
    let run = land(&repo, &["--endpoint", &server.url, "--token-file", token.to_str().unwrap()]).await;
    assert!(run.code == 1 && run.err.contains("shorter than") && !run.err.contains("abc1234"), "{}", run.err);
    assert_eq!(server.connections.load(Ordering::SeqCst), 0);
}

/// Decoding, cleaning and serializing the text again must not put the token back together.
#[tokio::test]
async fn an_echoed_token_is_not_rebuilt_on_the_way_out() {
    let (tmp, repo) = fixture();
    let token = tmp.path("secret");
    let mut leaks = Vec::new();
    for (secret, echo) in [
        (r"abc\ndef-01", r"abc\ndef-01"),
        (r"abc\u0001def", r"abc\u0001def"),
        ("abcd-0123", "ab\u{200e}cd-0123"),
        ("abcd-0123", r"ab\u200ecd-0123"),
        ("abcd-0123", r"ab\u0007cd-0123"),
        // JSON has short escapes for these, and `clean` drops them too.
        ("abcd-0123", "ab\u{8}cd-0123"),
        ("abcd-0123", "ab\u{c}cd-0123"),
        ("abcd-0123", "ab\rcd-0123"),
        ("abcd-0123", r"ab\bcd-0123"),
        ("abcd-0123", r"ab\fcd-0123"),
        ("abcd-0123", r"ab\rcd-0123"),
        ("abcd-0123", r"ab\u000dcd-0123"),
    ] {
        // A raw control character makes the body invalid JSON.
        let gate_failed = if echo.contains(char::is_control) { 1 } else { 4 };
        fs::write(&token, secret).unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
        for (status, code, body) in [
            (401, 1, format!(r#"{{"error":"{echo}"}}"#)),
            (502, 1, format!("<p>{echo}</p>")),
            (422, gate_failed, format!(r#"{{"status":"gate_failed","summary":"{echo}","checks":[]}}"#)),
        ] {
            let server = mock(Reply::Http(status, String::new(), body.clone().into_bytes())).await;
            for json in [&[][..], &["--json"]] {
                let mut args = vec!["--endpoint", &server.url, "--token-file", token.to_str().unwrap(), "--repo", "r"];
                args.extend_from_slice(json);
                let run = land(&repo, &args).await;
                assert_eq!(run.code, code, "{}", run.err);
                let shown = format!("{}{}", run.out, run.err).replace('\u{200e}', "");
                if shown.contains(secret) || !(shown.contains("[redacted]") || shown.contains("withheld")) {
                    leaks.push(format!("{secret}: {status} {json:?} {body}"));
                }
            }
        }
    }
    assert!(leaks.is_empty(), "{} leaks:\n{}", leaks.len(), leaks.join("\n"));
}

#[tokio::test]
async fn redirects_are_refused_and_plain_http_stays_on_loopback() {
    let (tmp, repo) = fixture();
    let target = mock(reply(200, json!({}))).await;
    for code in [301, 302, 307, 308] {
        let location = format!("Location: {}/v1/land\r\n", target.url);
        let server = mock(Reply::Http(code, location, Vec::new())).await;
        let run = submit(&repo, &tmp, &server.url, &[]).await;
        assert_eq!(run.code, 1);
        assert!(run.err.contains("redirects are refused"), "{}", run.err);
        assert!(run.out.is_empty());
    }
    assert_eq!(target.connections.load(Ordering::SeqCst), 0);

    // 0.0.0.0 would reach the listener, but is not a loopback address.
    let run = submit(&repo, &tmp, &format!("http://0.0.0.0:{}", target.port), &[]).await;
    assert_eq!(run.code, 2, "{}", run.err);
    let run = submit(&repo, &tmp, &format!("http://u:{TOKEN}@127.0.0.1:{}", target.port), &[]).await;
    assert_eq!(run.code, 2, "{}", run.err);
    assert_eq!(target.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_bundle_that_changed_after_preparation_is_not_sent() {
    let (tmp, repo) = fixture();
    let server = mock(Reply::Drop).await;
    let out = tmp.path("b.bundle");
    let prepared = prepare(&repo, &out, &PrepareOptions::default()).unwrap();
    let mut bytes = fs::read(&out).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&out, bytes).unwrap();
    let token = LandToken::parse(TOKEN).unwrap();
    let err = submit_land_bundle(&server.url, &token, &out, &prepared.metadata("r", "dev")).await.unwrap_err();
    assert!(format!("{err:#}").contains("nothing was sent"), "{err:#}");
    assert!(!format!("{token:?} {err:?}").contains(TOKEN));
    assert_eq!(server.connections.load(Ordering::SeqCst), 0);
}

#[test]
fn unsafe_inputs_are_refused() {
    let (tmp, repo) = fixture();
    let out = tmp.path("b.bundle");
    let refused = |repo: &Path, base: &str, head: &str, expected: &str| {
        let err = prepare_land_bundle(repo, base, head, &out, &PrepareOptions::default()).unwrap_err();
        assert!(format!("{err:#}").contains(expected), "{expected}: {err:#}");
        assert!(!out.exists());
    };
    for bad in ["-x", "--all", "", "HEAD\n"] {
        refused(&repo, bad, "HEAD", "refusing revision");
        refused(&repo, "dev", bad, "refusing revision");
    }
    refused(&repo, "no-such-ref", "HEAD", "does not name a commit");
    refused(&repo, "feature", "dev", "empty range");
    refused(&repo, "HEAD", "HEAD", "empty range");

    git(&repo, &["checkout", "-q", "--orphan", "island"]);
    commit(&repo, "unrelated");
    refused(&repo, "dev", "HEAD", "unrelated histories");

    // Criss-cross: two branches that each merged the other's first commit.
    git(&repo, &["checkout", "-q", "-b", "left", "dev"]);
    git(&repo, &["commit", "-q", "--allow-empty", "-m", "l"]);
    git(&repo, &["checkout", "-q", "-b", "right", "dev"]);
    git(&repo, &["commit", "-q", "--allow-empty", "-m", "r"]);
    let right = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["merge", "-q", "--no-ff", "-m", "rl", "left"]);
    git(&repo, &["checkout", "-q", "left"]);
    git(&repo, &["merge", "-q", "--no-ff", "-m", "lr", &right]);
    refused(&repo, "left", "right", "2 merge bases");

    git(&repo, &["checkout", "-q", "feature"]);
    let url = format!("file://{}", repo.display());
    git(&tmp.0, &["clone", "-q", "--depth", "1", &url, "shallow"]);
    refused(&tmp.path("shallow"), "HEAD", "HEAD", "shallow repository");

    let id = PrepareOptions { change_id: Some("../x".into()), ..Default::default() };
    assert!(prepare(&repo, &out, &id).is_err());
}

#[test]
fn dirty_trees_are_refused_with_the_paths() {
    let (tmp, repo) = fixture();
    let out = tmp.path("b.bundle");
    git(&repo, &["config", "status.showUntrackedFiles", "no"]);
    fs::write(repo.join("untracked.txt"), "x").unwrap();
    let err = format!("{:#}", prepare(&repo, &out, &PrepareOptions::default()).unwrap_err());
    assert!(err.contains("?? untracked.txt") && err.contains("global core.excludesFile"), "{err}");

    fs::write(repo.join(".gitignore"), "untracked.txt\n").unwrap();
    commit(&repo, "ignore");
    prepare(&repo, &out, &PrepareOptions::default()).unwrap();

    // A filter that only the user's global config would define.
    fs::write(repo.join(".gitattributes"), "*.txt filter=globalonly\n").unwrap();
    commit(&repo, "attributes");
    fs::write(repo.join("a.txt"), "smudged\n").unwrap();
    let again = PrepareOptions { force: true, ..Default::default() };
    let err = format!("{:#}", prepare(&repo, &out, &again).unwrap_err());
    assert!(err.contains(" M a.txt") && err.contains("git filter `globalonly`"), "{err}");

    let allow = PrepareOptions { allow_dirty: true, force: true, ..Default::default() };
    assert_eq!(prepare(&repo, &out, &allow).unwrap().dirty_paths, [" M a.txt"]);
}

#[test]
fn source_repo_is_untouched_and_outputs_are_not_overwritten() {
    let (tmp, repo) = fixture();
    let out_dir = tmp.path("out");
    fs::create_dir(&out_dir).unwrap();
    let out = out_dir.join("b.bundle");

    // Hooks and fsmonitor configured by the repository itself must not run.
    let marker = tmp.path("hook-ran");
    let hook = format!("#!/bin/sh\ntouch '{}'\n", marker.display());
    let hooks = tmp.path("hooks");
    fs::create_dir(&hooks).unwrap();
    for name in ["reference-transaction", "post-index-change", "pre-auto-gc", "fsmonitor"] {
        for dir in [&hooks, &repo.join(".git/hooks")] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join(name), &hook).unwrap();
            fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    git(&repo, &["config", "core.hooksPath", hooks.to_str().unwrap()]);
    git(&repo, &["config", "core.fsmonitor", hooks.join("fsmonitor").to_str().unwrap()]);
    let _ = fs::remove_file(&marker);

    let before = snapshot(&repo);
    let opts = PrepareOptions { change_id: Some("same-id".into()), ..Default::default() };
    let first = prepare(&repo, &out, &opts).unwrap();
    assert_eq!(snapshot(&repo), before);
    assert!(!marker.exists());
    assert_eq!(first.commit_count, 2);
    assert_eq!(first.bundle_sha256, sha(&fs::read(&out).unwrap()));
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 1, "no temporary files left");

    fs::write(&out, "keep me").unwrap();
    assert!(format!("{:#}", prepare(&repo, &out, &opts).unwrap_err()).contains("already exists"));
    assert_eq!(fs::read_to_string(&out).unwrap(), "keep me");
    let force = PrepareOptions { force: true, ..opts.clone() };
    let retried = prepare(&repo, &out, &force).unwrap();
    assert_eq!((retried.change_id, retried.head_commit), (first.change_id, first.head_commit));
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 1);

    let generated = prepare(&repo, &out_dir.join("c.bundle"), &PrepareOptions::default()).unwrap();
    assert!(uuid::Uuid::parse_str(&generated.change_id).is_ok());
}

#[test]
fn works_from_a_worktree_of_a_repo_that_has_alternates() {
    let (tmp, repo) = fixture();
    git(&tmp.0, &["clone", "-q", "--shared", "repo", "borrower"]);
    let borrower = tmp.path("borrower");
    git(&borrower, &["worktree", "add", "-q", "-b", "wt", "../wt", "origin/feature"]);
    let worktree = tmp.path("wt");
    fs::write(worktree.join("wt.txt"), "w\n").unwrap();
    commit(&worktree, "in worktree");
    let prepared =
        prepare_land_bundle(&worktree, "origin/dev", "HEAD", &tmp.path("b.bundle"), &PrepareOptions::default()).unwrap();
    assert_eq!(prepared.commit_count, 3);
    assert_eq!(prepared.head_commit, git(&worktree, &["rev-parse", "HEAD"]));
    assert_eq!(prepared.base_commit, git(&repo, &["rev-parse", "dev"]));
}

#[test]
fn works_with_sha256_repositories() {
    let tmp = Tmp::new();
    git(&tmp.0, &["init", "-q", "-b", "dev", "--object-format=sha256", "repo"]);
    let repo = tmp.path("repo");
    fs::write(repo.join("a"), "1\n").unwrap();
    commit(&repo, "base");
    git(&repo, &["checkout", "-q", "-b", "feature"]);
    fs::write(repo.join("a"), "2\n").unwrap();
    commit(&repo, "change");
    let out = tmp.path("b.bundle");
    let prepared = prepare_land_bundle(&repo, "dev", "HEAD", &out, &PrepareOptions::default()).unwrap();
    assert_eq!((prepared.head_commit.len(), prepared.head_tree.len()), (64, 64));
    git(&repo, &["bundle", "verify", out.to_str().unwrap()]);
}

#[test]
fn changed_files_cover_binary_rename_mode_and_non_utf8_paths() {
    let (tmp, repo) = fixture();
    let prepared = prepare(&repo, &tmp.path("b.bundle"), &PrepareOptions::default()).unwrap();
    let files: Vec<String> =
        prepared.changed_files.iter().map(|f| format!("{} {} {} {}", f.status, f.old_mode, f.mode, f.path)).collect();
    assert_eq!(
        files,
        [
            "M 100644 100644 a.txt",
            "M 100644 100644 blob.bin",
            "A 000000 100644 new.txt",
            "D 100644 000000 old.txt",
            "M 100644 100755 run.sh",
        ]
    );

    // Built with plumbing: some filesystems refuse such names.
    let blob = String::from_utf8(git_input(&repo, &["hash-object", "-w", "--stdin"], b"x\n")).unwrap();
    let mut entry = format!("100644 blob {}\t", blob.trim()).into_bytes();
    entry.extend_from_slice(std::ffi::OsStr::from_bytes(b"bad-\xff.txt").as_bytes());
    entry.push(0);
    let mut listing = git_input(&repo, &["ls-tree", "-z", "HEAD"], b"");
    listing.extend_from_slice(&entry);
    let tree = String::from_utf8(git_input(&repo, &["mktree", "-z"], &listing)).unwrap();
    let odd = git(&repo, &["commit-tree", tree.trim(), "-p", "HEAD", "-m", "odd"]);

    let prepared =
        prepare_land_bundle(&repo, "origin/dev", &odd, &tmp.path("c.bundle"), &PrepareOptions::default()).unwrap();
    let odd = prepared.changed_files.iter().find(|f| f.path_hex.is_some()).unwrap();
    assert_eq!(odd.path, "bad-\u{fffd}.txt");
    assert_eq!(odd.path_hex.as_deref(), Some("6261642dff2e747874"));
}

#[test]
fn patch_hash_ignores_the_repositorys_diff_configuration() {
    let (tmp, repo) = fixture();
    let first = prepare(&repo, &tmp.path("b.bundle"), &PrepareOptions::default()).unwrap();
    for (key, value) in [
        ("diff.noprefix", "true"),
        ("diff.mnemonicPrefix", "true"),
        ("diff.algorithm", "histogram"),
        ("diff.context", "0"),
        ("diff.interHunkContext", "9"),
        ("diff.external", "false"),
        ("diff.suppressBlankEmpty", "true"),
        ("diff.indentHeuristic", "false"),
        ("core.quotePath", "false"),
        ("core.compression", "0"),
    ] {
        git(&repo, &["config", key, value]);
    }
    fs::create_dir_all(repo.join(".git/info")).unwrap();
    fs::write(repo.join(".git/info/attributes"), "* -diff\n").unwrap();
    let second = prepare(&repo, &tmp.path("c.bundle"), &PrepareOptions::default()).unwrap();
    assert_eq!(first.patch_sha256, second.patch_sha256);
}

#[tokio::test]
async fn local_modes_need_no_network_or_token() {
    let (tmp, repo) = fixture();
    let bundle = tmp.path("b.bundle").display().to_string();
    git(&repo, &["remote", "add", "origin", "https://bot:s3cret@git.example.invalid/org/name.git"]);

    let run = land(&repo, &["--bundle-only", &bundle, "--json"]).await;
    let value = run.json();
    assert_eq!((run.code, value["result"].as_str()), (0, Some("bundle_written")));
    assert_eq!(value["metadata"]["repo"], "org/name");
    assert_eq!(value["metadata"]["bundle_sha256"], sha(&fs::read(&bundle).unwrap()));
    assert_eq!(value["changed_files"].as_array().unwrap().len(), 5);
    assert!(!run.out.contains("s3cret"));

    let run = land(&repo, &["--bundle-only", &bundle]).await;
    assert_eq!(run.code, 1, "no overwrite without --force");
    assert_eq!(land(&repo, &["--bundle-only", &bundle, "--force"]).await.code, 0);

    let before = snapshot(&repo);
    let run = land(&repo, &["--dry-run", "--json", "feature"]).await;
    let value = run.json();
    assert_eq!((run.code, value["result"].as_str()), (0, Some("dry_run")));
    assert!(value["bundle_path"].is_null());
    assert_eq!(snapshot(&repo), before);

    let run = land(&repo, &["--dry-run"]).await;
    assert!(run.out.starts_with("Dry run OK; nothing was sent.\n2 commit(s), 5 file(s), "), "{}", run.out);
}

/// The real binary against a TLS server that only speaks post-quantum key exchange.
#[tokio::test]
async fn https_verifies_certificates_and_needs_no_system_roots() {
    use base64::Engine as _;
    let (tmp, repo) = fixture();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = cert.cert.der().clone();
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let provider = alex_agentd::alex_llm::pq_only_crypto_provider();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let backend = mock(reply(
        200,
        json!({"status":"landed","commit_sha":SHA1,"receipt_sha256":SHA256,"ledger_ref":"l"}),
    ))
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let backend_port = backend.port;
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let mut plain = tokio::net::TcpStream::connect(("127.0.0.1", backend_port)).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut plain).await;
            });
        }
    });

    let trusted = tmp.path("ca.pem");
    let body = base64::engine::general_purpose::STANDARD.encode(&der);
    fs::write(&trusted, format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")).unwrap();
    let absent = tmp.path("no-such-roots");
    let token = token_file(&tmp);
    for (roots, code) in [(&absent, 1), (&trusted, 0)] {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_alex-serve"))
            .args(["land", "--json", "--change-id", "chg-1", "--repo", "r", "--timeout-secs", "20"])
            .args(["--endpoint", &format!("https://localhost:{port}"), "--token-file", &token, "--repo-dir"])
            .arg(&repo)
            .env("SSL_CERT_FILE", roots)
            .env("SSL_CERT_DIR", &absent)
            .env("NO_PROXY", "localhost")
            .output()
            .await
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{err}");
        let value: Value = serde_json::from_slice(&out.stdout).unwrap();
        if code == 0 {
            assert_eq!(value["result"], "landed");
        } else {
            // The client was built without any system root, then refused the unknown issuer.
            assert!(err.contains("nothing was sent") && err.contains("UnknownIssuer"), "{err}");
            assert_eq!(value["outcome_unknown"], false);
            assert_eq!(backend.connections.load(Ordering::SeqCst), 0);
        }
    }
    assert_eq!(backend.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn usage_and_token_errors() {
    let (tmp, repo) = fixture();
    let missing = land(&tmp.path("missing"), &["--dry-run"]).await;
    assert_eq!(missing.code, 2);
    assert!(missing.err.contains("--repo-dir") && !missing.err.contains("branch"), "{}", missing.err);
    let not_git = land(&tmp.0, &["--dry-run"]).await;
    assert!(not_git.code == 1 && not_git.err.contains("not a git repository"), "{}", not_git.err);
    for args in [
        &["--token", TOKEN][..],
        &["--nope"],
        &["--base"],
        &["--change-id", "a..b", "--dry-run"],
        &["--dry-run", "--bundle-only", "x"],
        &["--timeout-secs", "0"],
        &["--head", "a", "b"],
        &["--dry-run", "--target-branch", "-x"],
        &["--endpoint", "http://lander.example.invalid"],
    ] {
        let run = land(&repo, args).await;
        assert_eq!(run.code, 2, "{args:?}: {}", run.err);
        assert!(run.out.is_empty());
        let mut with_json = args.to_vec();
        with_json.insert(0, "--json");
        let value = land(&repo, &with_json).await.json();
        assert_eq!((value["result"].as_str(), value["exit_code"].as_i64()), (Some("error"), Some(2)));
    }

    let help = land(&repo, &["--help"]).await;
    assert!(help.code == 0 && help.out.contains("EXIT CODES"));
    assert_eq!(land(&repo, &["-h", "--json"]).await.json()["result"], "help");

    let token = token_file(&tmp);
    fs::set_permissions(&token, fs::Permissions::from_mode(0o644)).unwrap();
    let run = land(&repo, &["--endpoint", "http://127.0.0.1:9", "--token-file", &token]).await;
    assert_eq!(run.code, 1);
    assert!(run.err.contains("chmod 600"), "{}", run.err);
}
