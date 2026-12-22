//! First-run behaviour of the real `alex` binary against a loopback gateway that answers 401.
//! Every HTTPS request is routed to the same loopback server, so nothing here can reach production.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const HOSTED: &str = "https://llm.automagik.si/v1";
const LOGIN_TOKEN: &str = "token-minted-by-login";

struct Fixture {
    home: PathBuf,
    url: String,
    /// Raw requests in arrival order: first line, headers and body.
    requests: Arc<Mutex<Vec<String>>>,
}

struct Outcome {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn read_request(stream: &mut TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let (mut buf, mut chunk) = (Vec::new(), [0u8; 8192]);
    loop {
        let text = String::from_utf8_lossy(&buf).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let expected = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if body.len() >= expected {
                return text;
            }
        }
        match stream.read(&mut chunk) {
            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => return text,
        }
    }
}

fn sse(chunks: &[Value]) -> String {
    let frames: String = chunks.iter().map(|c| format!("data: {c}\n\n")).collect();
    format!("{frames}data: [DONE]\n\n")
}

/// The given tool calls, then an answer.
fn orchestrator_turn(tools: &[(&str, Value)], tools_are_done: bool) -> Value {
    if tools_are_done {
        return json!([{"choices": [{"delta": {"content": "done"}, "finish_reason": "stop"}]}]);
    }
    let calls: Vec<Value> = tools
        .iter()
        .enumerate()
        .map(|(i, (name, args))| {
            let function = json!({"name": name, "arguments": args.to_string()});
            json!({"index": i, "id": format!("t{i}"), "type": "function", "function": function})
        })
        .collect();
    json!([{"choices": [{"delta": {"tool_calls": calls}, "finish_reason": "tool_calls"}]}])
}

/// The header is all that the image tool needs.
fn png() -> Vec<u8> {
    let mut raw = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    raw.extend(1280u32.to_be_bytes());
    raw.extend(720u32.to_be_bytes());
    raw.extend([8, 2, 0, 0, 0, 0, 0, 0, 0]);
    raw
}

/// Files under `dir`, at any depth, that contain `needle`.
fn files_with(dir: &Path, needle: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let p = entry.path();
        if p.is_dir() {
            found.extend(files_with(&p, needle));
        } else if String::from_utf8_lossy(&std::fs::read(&p).unwrap()).contains(needle) {
            found.push(p);
        }
    }
    found
}

/// The `alex` binary on the filesystem of `CARGO_TARGET_TMPDIR`, since a hard link cannot leave its own.
/// A needed copy is made once, before any test starts a process: a child started while the copy is
/// being written inherits the open file, and running the copy then fails with "Text file busy".
fn linkable_exe() -> &'static Path {
    static EXE: OnceLock<PathBuf> = OnceLock::new();
    EXE.get_or_init(|| {
        let built = PathBuf::from(env!("CARGO_BIN_EXE_alex"));
        let local = Path::new(env!("CARGO_TARGET_TMPDIR")).join("first-run-alex");
        let _ = std::fs::remove_file(&local);
        if std::fs::hard_link(&built, &local).is_err() {
            std::fs::copy(&built, &local).unwrap();
        }
        local
    })
}

impl Fixture {
    /// `login_base` is the endpoint the device login hands out; `None` means this same server.
    fn new(name: &str, login_base: Option<&str>) -> Self {
        let home = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("first-run-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("alex")).unwrap();
        // Run from a private directory, so plugin binaries built next to `alex` are not picked up.
        std::fs::hard_link(linkable_exe(), home.join("bin")).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1", listener.local_addr().unwrap());
        let login_base = login_base.unwrap_or(&url).to_string();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let req = read_request(&mut stream);
                let line = req.lines().next().unwrap_or("").to_string();
                let (code, body) = if line.contains("/device") {
                    (
                        200,
                        json!({"device_code": "d", "user_code": "U", "verification_uri": "http://127.0.0.1/", "interval": 0}),
                    )
                } else if line.contains("/poll") {
                    (
                        200,
                        json!({"status": "approved", "api_key": LOGIN_TOKEN, "base_url": login_base}),
                    )
                } else {
                    // Some gateways echo the key back.
                    let auth = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                        .unwrap_or("");
                    let echo =
                        json!({"error": {"message": format!("invalid api key, received {auth}")}});
                    let done = req.contains("\"role\":\"tool\"");
                    // `/delegate/` and `/look/` are healthy models that use tools, then answer.
                    if line.contains("/delegate/") {
                        let task = json!({"tasks": [{"id": "w1", "objective": "Say hello"}]});
                        (200, orchestrator_turn(&[("task", task)], done))
                    } else if line.contains("/look/") {
                        let edit = json!({"path": "page.txt", "content": "new"});
                        let look = json!({"path": "shot.png"});
                        let tools = [("write", edit), ("view_image", look)];
                        (200, orchestrator_turn(&tools, done))
                    } else if line.contains("/broken/") {
                        (500, echo)
                    } else {
                        (401, echo)
                    }
                };
                seen.lock().unwrap().push(req);
                let (kind, body) = match body {
                    Value::Array(chunks) => ("text/event-stream", sse(&chunks)),
                    other => ("application/json", other.to_string()),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {code} X\r\nContent-Type: {kind}\r\nRetry-After: 0\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self {
            home,
            url,
            requests,
        }
    }

    fn save_credentials(&self, key: &str) {
        std::fs::write(
            self.home.join("alex/credentials.json"),
            json!({"api_key": key}).to_string(),
        )
        .unwrap();
    }

    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Outcome {
        let origin = self.url.trim_end_matches("/v1");
        let (out, err) = (self.home.join("stdout"), self.home.join("stderr"));
        let mut cmd = Command::new(self.home.join("bin"));
        cmd.args(args)
            .env_clear()
            .env("HOME", &self.home)
            .env("ALEX_HOME", self.home.join("alex"))
            .env("ARCA_SECRETS_DIR", self.home.join("no-secrets"))
            .env("ALEX_PLUGINS_LOCKED", "1")
            .env("PATH", self.home.join("no-path"))
            .env("HTTPS_PROXY", origin)
            .env("NO_PROXY", "127.0.0.1")
            .env("ALEX_DEVICE_START_URL", format!("{origin}/device"))
            .env("ALEX_DEVICE_POLL_URL", format!("{origin}/poll"))
            .envs(env.iter().copied())
            .current_dir(&self.home)
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out).unwrap())
            .stderr(std::fs::File::create(&err).unwrap());
        // No controlling terminal: the TUI stops at its terminal setup instead of taking over ours.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let mut child = cmd.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let ok = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status.success();
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let read = |p: &Path| String::from_utf8_lossy(&std::fs::read(p).unwrap()).into_owned();
        Outcome {
            ok,
            stdout: read(&out),
            stderr: read(&err),
        }
    }

    fn seen(&self) -> Vec<String> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// `base_url` recorded by the one session under `dir`, or `None` when no session was opened.
fn session_base_url(dir: &Path) -> Option<String> {
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if let Some(found) = session_base_url(&p) {
                return Some(found);
            }
        } else if p.extension().is_some_and(|e| e == "jsonl") {
            let raw = std::fs::read_to_string(&p).unwrap();
            let meta: Value = serde_json::from_str(raw.lines().next()?).unwrap();
            return meta["base_url"].as_str().map(String::from);
        }
    }
    None
}

#[test]
fn a_custom_endpoint_401_names_the_variable_and_never_blames_the_alex_token() {
    let f = Fixture::new("custom-401", None);
    f.save_credentials("saved-secret-key");

    let env_key = f.run(
        &["--base-url", &f.url, "hello"],
        &[("OPENAI_API_KEY", "stale-secret-key")],
    );
    assert!(
        !env_key.ok && env_key.stderr.contains("HTTP 401"),
        "{}",
        env_key.stderr
    );
    assert!(
        env_key.stderr.contains("Unset or update `OPENAI_API_KEY`"),
        "{}",
        env_key.stderr
    );

    let saved = f.run(&["--base-url", &f.url, "hello"], &[]);
    assert!(
        !saved.ok && saved.stderr.contains("--api-key-env"),
        "{}",
        saved.stderr
    );

    for out in [env_key, saved] {
        assert!(
            !out.stderr.contains("alex login") && !out.stderr.contains("Alex token"),
            "{}",
            out.stderr
        );
        assert!(
            !out.stderr.contains("secret-key"),
            "key value printed: {}",
            out.stderr
        );
    }
}

#[test]
fn quoted_prompts_and_prompts_starting_with_guard_reach_the_model() {
    let f = Fixture::new("prompts", None);
    for args in [
        &["log in"][..],
        &["log out"],
        &["guard", "the", "main", "branch"],
        &["guard"],
        &["Guard"],
        &["Dataguard"],
    ] {
        let out = f.run(args, &[("ALEX_BASE_URL", &f.url), ("ALEX_API_KEY", "k")]);
        let seen = f.seen();
        assert!(
            seen.iter()
                .any(|r| r.contains("/chat/completions") && r.contains(&args.join(" "))),
            "{args:?} did not reach the model: {}",
            out.stderr
        );
    }
    let exact = f.run(
        &["dataguard"],
        &[("ALEX_BASE_URL", &f.url), ("ALEX_API_KEY", "k")],
    );
    assert!(
        exact.stderr.contains("cannot unlock `dataguard`"),
        "{}",
        exact.stderr
    );
    assert!(f.seen().is_empty());
}

#[test]
fn vault_is_reported_as_not_available_without_a_download() {
    let f = Fixture::new("vault", None);
    for args in [&["vault"][..], &["plugins", "unlock", "vault"]] {
        let out = f.run(args, &[("ALEX_PLUGINS_LOCKED", "0")]);
        assert!(
            !out.ok && out.stderr.contains("`vault` is not available yet"),
            "{}",
            out.stderr
        );
        assert!(f.seen().is_empty(), "{args:?} started a download");
    }
    let listed = f.run(&["plugins"], &[]).stdout;
    let row = |name: &str| {
        listed
            .lines()
            .find(|l| l.trim_start().starts_with(name))
            .unwrap()
            .to_string()
    };
    assert!(row("vault").contains("not available yet"), "{listed}");
    assert!(row("dataguard").contains("unlockable"), "{listed}");
    let json: Vec<Value> =
        serde_json::from_str(&f.run(&["plugins", "--json"], &[]).stdout).unwrap();
    let available =
        |name: &str| json.iter().find(|p| p["name"] == name).unwrap()["available"].clone();
    assert_eq!(
        (available("vault"), available("dataguard")),
        (json!(false), json!(true))
    );
}

#[test]
fn a_signed_out_run_still_writes_machine_output() {
    let f = Fixture::new("machine-output", None);
    let report_path = f.home.join("out/report.json");
    let out = f.run(
        &[
            "--output-json",
            report_path.to_str().unwrap(),
            "--events-jsonl",
            "hello",
        ],
        &[],
    );
    assert!(
        !out.ok && out.stderr.contains("alex login"),
        "{}",
        out.stderr
    );

    let report: Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).expect("report written"))
            .unwrap();
    assert_eq!(report["status"], "llm_error");
    assert!(
        report["final_answer"]
            .as_str()
            .unwrap()
            .contains("not signed in")
    );
    let events: Vec<Value> = out
        .stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let kinds: Vec<&str> = events.iter().filter_map(|e| e["type"].as_str()).collect();
    assert_eq!(kinds, ["run_start", "run_end"]);
    assert_eq!(events[1]["report"], report);
    assert!(
        f.seen().is_empty(),
        "a signed-out run must not call the gateway"
    );
}

#[test]
fn the_hosted_gateway_is_recognised_however_it_is_spelled() {
    let f = Fixture::new("hosted-spelling", None);
    let out = f.run(
        &["--base-url", " HTTPS://LLM.Automagik.SI:443/v1/ ", "hello"],
        &[],
    );
    assert!(
        !out.ok && out.stderr.contains("not signed in"),
        "{}",
        out.stderr
    );
    assert!(
        f.seen().is_empty(),
        "a signed-out run must not call the gateway"
    );
}

#[test]
fn the_tui_opens_on_the_endpoint_that_login_returned() {
    let f = Fixture::new("tui-login", None);
    let sessions = f.home.join("sessions");
    // An environment endpoint is not an explicit choice for this session; `--base-url` is (below).
    let out = f.run(
        &["tui", "--sessions-dir", sessions.to_str().unwrap()],
        &[("ALEX_BASE_URL", HOSTED)],
    );
    assert!(
        out.stdout.contains("Signed in"),
        "{} {}",
        out.stdout,
        out.stderr
    );
    assert_eq!(session_base_url(&sessions).as_deref(), Some(f.url.as_str()));
}

#[test]
fn a_new_token_is_not_used_on_an_explicit_endpoint_of_another_host() {
    let f = Fixture::new("tui-explicit", None);
    let sessions = f.home.join("sessions");
    let out = f.run(
        &[
            "tui",
            "--base-url",
            HOSTED,
            "--sessions-dir",
            sessions.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        !out.ok && out.stderr.contains("--base-url"),
        "{}",
        out.stderr
    );
    assert_eq!(
        session_base_url(&sessions),
        None,
        "no session may open with the new token"
    );
}

#[test]
fn login_fails_when_it_cannot_save_the_endpoint() {
    let f = Fixture::new("save-error", None);
    std::fs::create_dir_all(f.home.join("alex/config.json/in-the-way")).unwrap();
    let out = f.run(&["login", "--no-browser"], &[]);
    assert!(
        !out.ok && out.stderr.contains(&f.url),
        "{} {}",
        out.stdout,
        out.stderr
    );
    assert!(
        !f.home.join("alex/credentials.json").exists(),
        "a token without its endpoint would go to another host"
    );
}

/// A tenant endpoint left behind by an earlier account must not receive the next account's token.
#[test]
fn switching_to_a_hosted_account_replaces_the_saved_tenant_endpoint() {
    for (name, dir) in [("switch", "alex"), ("switch-legacy", ".config/alex")] {
        let f = Fixture::new(name, Some(HOSTED));
        let old = json!({"api_base": f.url, "theme": "warm"}).to_string();
        std::fs::create_dir_all(f.home.join(dir)).unwrap();
        std::fs::write(f.home.join(dir).join("config.json"), old).unwrap();

        let login = f.run(&["login", "--no-browser"], &[]);
        assert!(login.ok, "{}", login.stderr);
        assert!(!login.stdout.contains("ALEX_BASE_URL"), "{}", login.stdout);
        f.seen();

        // The old tenant is this server; the hosted gateway shows up only as a refused proxy CONNECT.
        f.run(&["models"], &[]);
        let seen = f.seen();
        assert!(
            !seen.iter().any(|r| r.contains(LOGIN_TOKEN)),
            "{name}: new token sent to the old host: {seen:?}"
        );
        assert!(
            seen.iter()
                .any(|r| r.starts_with("CONNECT llm.automagik.si:443")),
            "{name}: {seen:?}"
        );
        if dir == "alex" {
            let config = std::fs::read_to_string(f.home.join("alex/config.json")).unwrap();
            assert!(config.contains("warm"), "other settings are kept: {config}");
        }
    }
}

#[test]
fn a_first_hosted_login_creates_no_config_file() {
    let f = Fixture::new("no-config", Some(HOSTED));
    assert!(f.run(&["login", "--no-browser"], &[]).ok);
    assert!(f.home.join("alex/credentials.json").exists());
    assert!(!f.home.join("alex/config.json").exists());
}

#[test]
fn login_names_an_environment_endpoint_on_another_host() {
    let f = Fixture::new("env-endpoint", Some(HOSTED));
    let notes = |env: &[(&str, &str)]| {
        let out = f.run(&["login", "--no-browser"], env);
        assert!(out.ok, "{}", out.stderr);
        out.stdout
            .lines()
            .filter(|l| l.starts_with("note:"))
            .map(String::from)
            .collect::<Vec<_>>()
    };
    for var in [
        "ALEX_BASE_URL",
        "AUTOMAGIK_LLM_BASE_URL",
        "AUTOMAGIK_LLM_GATEWAY_URL",
    ] {
        let shown = notes(&[(var, &f.url)]);
        assert!(
            shown.len() == 1 && shown[0].contains(&format!("`{var}`")),
            "{var}: {shown:?}"
        );
    }
    assert!(notes(&[]).is_empty());
    assert!(notes(&[("ALEX_BASE_URL", "https://llm.automagik.si:443/v1/")]).is_empty());
}

const OWN_KEY: &str = "key-saved-by-hand";

/// Saving a key keeps the endpoint, so the command must say where the key will go.
#[test]
fn saving_a_key_names_the_endpoint_that_will_receive_it() {
    let f = Fixture::new("key-endpoint", None);
    let login = |env: &[(&str, &str)]| {
        let out = f.run(&["login", "--api-key", OWN_KEY], env);
        assert!(out.ok, "{}", out.stderr);
        assert!(!out.stdout.contains(OWN_KEY), "{}", out.stdout);
        out.stdout
    };
    let config = f.home.join("alex/config.json");

    let fresh = login(&[]);
    assert!(fresh.contains(HOSTED), "{fresh}");
    assert!(!config.exists(), "the default endpoint needs no file");

    let old = json!({"api_base": f.url, "theme": "warm"}).to_string();
    std::fs::write(&config, &old).unwrap();
    let kept = login(&[]);
    assert!(kept.contains(&f.url) && kept.contains("--base-url"), "{kept}");
    assert_eq!(std::fs::read_to_string(&config).unwrap(), old, "replacing a key keeps the endpoint");
    f.seen();
    f.run(&["models"], &[]);
    let seen = f.seen();
    assert!(seen.iter().any(|r| r.contains(OWN_KEY)), "the key goes to the endpoint named: {seen:?}");

    assert!(!kept.contains("note:"), "{kept}");
    let other = "https://other.example/v1";
    for var in ["ALEX_BASE_URL", "AUTOMAGIK_LLM_BASE_URL", "AUTOMAGIK_LLM_GATEWAY_URL"] {
        let shown = login(&[(var, other)]);
        assert!(shown.contains(&format!("receive it: {other}\n")), "{shown}");
        let note = shown.lines().find(|l| l.starts_with("note:")).unwrap_or_default();
        assert!(note.contains(&format!("`{var}`")) && note.contains(&f.url), "{shown}");
        assert!(!login(&[(var, &f.url)]).contains("note:"), "{var} agrees with the saved endpoint");
    }

    // A hand-edited endpoint can carry credentials of its own.
    let secret = f.url.replace("http://", "http://me:hunter2@") + "?token=hunter3";
    std::fs::write(&config, json!({"api_base": secret}).to_string()).unwrap();
    let shown = login(&[]) + &login(&[("ALEX_BASE_URL", other)]) + &f.run(&["logout"], &[]).stdout;
    assert!(shown.matches(&f.url).count() == 3 && !shown.contains("hunter"), "{shown}");
}

/// The old key must not end up next to the new endpoint, so a failed login puts the endpoint back.
#[test]
fn a_login_that_cannot_save_its_key_leaves_the_old_endpoint() {
    let old = json!({"api_base": "https://old.example/v1", "theme": "warm"}).to_string();
    for (name, args) in [
        ("undo-key", &["login", "--api-key", OWN_KEY, "--base-url", "https://new.example/v1"][..]),
        ("undo-browser", &["login", "--no-browser"][..]),
    ] {
        for has_config in [true, false] {
            let f = Fixture::new(&format!("{name}-{has_config}"), None);
            // The old key comes from the legacy directory; the current file cannot be replaced.
            let legacy = f.home.join(".config/alex");
            std::fs::create_dir_all(&legacy).unwrap();
            std::fs::write(legacy.join("config.json"), &old).unwrap();
            std::fs::write(legacy.join("credentials.json"), json!({"api_key": "old-tenant-key"}).to_string()).unwrap();
            std::fs::create_dir_all(f.home.join("alex/credentials.json/in-the-way")).unwrap();
            let config = f.home.join("alex/config.json");
            if has_config {
                std::fs::write(&config, &old).unwrap();
            }

            let out = f.run(args, &[]);
            assert!(!out.ok && !out.stderr.contains(OWN_KEY), "{} {}", out.stdout, out.stderr);
            assert_eq!(std::fs::read_to_string(&config).ok(), has_config.then(|| old.clone()), "{name}");
            let whoami = f.run(&["whoami"], &[]).stdout;
            assert!(whoami.contains("https://old.example/v1"), "{name}: {whoami}");
            let mut left: Vec<_> = std::fs::read_dir(f.home.join("alex")).unwrap().flatten().map(|e| e.file_name()).collect();
            left.retain(|n| n.to_string_lossy().starts_with(".config.json"));
            assert!(left.is_empty(), "{name}: {left:?}");
        }
    }
}

#[test]
fn saving_a_key_warns_when_it_will_travel_unencrypted() {
    let f = Fixture::new("cleartext", None);
    for (url, warns) in [
        ("http://gateway.example/v1", true),
        ("http://192.168.0.7:8000/v1", true),
        ("https://gateway.example/v1", false),
        ("http://localhost:8000/v1", false),
        ("http://127.0.0.1:8000/v1", false),
        ("http://[::1]:8000/v1", false),
    ] {
        let set = f.run(&["login", "--api-key", OWN_KEY, "--base-url", url], &[]);
        let kept = f.run(&["login", "--api-key", OWN_KEY], &[]);
        for out in [set, kept] {
            assert!(out.ok, "{url} is allowed: {}", out.stderr);
            assert_eq!(out.stdout.contains("unencrypted"), warns, "{url}: {}", out.stdout);
        }
    }
}

#[test]
fn no_command_prints_a_secret_kept_in_the_endpoint() {
    let f = Fixture::new("endpoint-secrets", None);
    let config = f.home.join("alex/config.json");
    for (url, shown) in [
        ("https://me:hunter2@gw.example/v1?token=hunter3#hunter4", "https://gw.example/v1"),
        ("data:text/plain;secret=hunter5", "not a valid URL"),
        ("mailto:me:hunter6@gw.example", "not a valid URL"),
    ] {
        for args in [&["login", "--api-key", OWN_KEY][..], &["whoami"], &["whoami", "--json"], &["logout"], &["whoami"]] {
            // Logged out, `whoami` reads the endpoint from the environment.
            let gone = !f.home.join("alex/credentials.json").exists() && args[0] == "whoami";
            if !gone {
                std::fs::write(&config, json!({"api_base": url}).to_string()).unwrap();
            }
            let env = [("ALEX_BASE_URL", url)];
            let out = f.run(args, &env[..usize::from(gone)]);
            assert!(out.stdout.contains(shown), "{args:?}: {}", out.stdout);
            assert!(!(out.stdout + &out.stderr).contains("hunter"), "{args:?} leaks from {url}");
        }
    }
}

/// Leaving a tenant and pasting a hosted key must not send that key to the tenant.
#[test]
fn logout_forgets_the_endpoint_so_the_next_key_does_not_go_there() {
    for (name, dir) in [("logout", "alex"), ("logout-legacy", ".config/alex")] {
        for by_login in [true, false] {
            let f = Fixture::new(&format!("{name}-{by_login}"), None);
            let config = f.home.join(dir).join("config.json");
            std::fs::create_dir_all(f.home.join(dir)).unwrap();
            let old = json!({"api_base": f.url, "theme": "warm"}).to_string();
            std::fs::write(&config, &old).unwrap();
            if by_login {
                // Writes the same endpoint to the current config, next to any legacy one.
                std::fs::write(f.home.join("alex/config.json"), &old).unwrap();
                assert!(f.run(&["login", "--no-browser"], &[]).ok);
            }

            let out = f.run(&["logout"], &[]);
            assert!(out.ok && out.stdout.contains(&f.url), "{} {}", out.stdout, out.stderr);
            assert!(files_with(&f.home.join(dir), &f.url).is_empty(), "{name}: endpoint kept");
            assert!(!f.home.join("alex/credentials.json").exists());
            let kept = std::fs::read_to_string(&config).unwrap();
            assert!(kept.contains("warm"), "other settings are kept: {kept}");
            let again = f.run(&["logout"], &[]);
            assert!(again.ok && !again.stdout.contains("endpoint"), "{}", again.stdout);
            f.seen();

            let login = f.run(&["login", "--api-key", OWN_KEY], &[]);
            assert!(login.ok && login.stdout.contains(HOSTED), "{} {}", login.stdout, login.stderr);
            f.run(&["models"], &[]);
            let seen = f.seen();
            assert!(!seen.iter().any(|r| r.contains(OWN_KEY)), "{name}: key sent to the old tenant: {seen:?}");
            assert!(seen.iter().any(|r| r.starts_with("CONNECT llm.automagik.si:443")), "{name}: {seen:?}");
        }
    }
}

#[test]
fn a_key_and_its_endpoint_are_saved_together() {
    for (name, dir) in [("key-base", "alex"), ("key-base-legacy", ".config/alex")] {
        let f = Fixture::new(name, None);
        let old = json!({"api_base": f.url, "theme": "warm"}).to_string();
        std::fs::create_dir_all(f.home.join(dir)).unwrap();
        std::fs::write(f.home.join(dir).join("config.json"), old).unwrap();

        // Away from the old endpoint, which is this server.
        let login = f.run(&["login", "--api-key", OWN_KEY, "--base-url", HOSTED], &[]);
        assert!(login.ok, "{}", login.stderr);
        assert!(login.stdout.contains(HOSTED) && !login.stdout.contains(&f.url), "{}", login.stdout);
        f.run(&["models"], &[]);
        let seen = f.seen();
        assert!(!seen.iter().any(|r| r.contains(OWN_KEY)), "{name}: new key sent to the old host: {seen:?}");
        assert!(seen.iter().any(|r| r.starts_with("CONNECT llm.automagik.si:443")), "{name}: {seen:?}");

        // And back, in either flag order.
        let login = f.run(&["login", "--base-url", &format!("{}/", f.url), "--api-key", OWN_KEY], &[]);
        assert!(login.ok && login.stdout.contains(&f.url), "{} {}", login.stdout, login.stderr);
        f.run(&["models"], &[]);
        let seen = f.seen();
        assert!(seen.iter().any(|r| r.contains(OWN_KEY)), "{name}: {seen:?}");
        if dir == "alex" {
            let config = std::fs::read_to_string(f.home.join("alex/config.json")).unwrap();
            assert!(config.contains("warm"), "other settings are kept: {config}");
        }
    }
}

#[test]
fn a_refused_key_login_changes_nothing() {
    let f = Fixture::new("key-refused", None);
    let config = f.home.join("alex/config.json");
    let old = json!({"api_base": f.url}).to_string();
    std::fs::write(&config, &old).unwrap();
    f.save_credentials("old-key");
    for (args, why) in [
        (&["login", "--base-url", HOSTED][..], "--api-key"),
        (&["login", "--api-key", OWN_KEY, "--base-url", "llm.example/v1"][..], "http"),
        (&["login", "--api-key", OWN_KEY, "--base-url", "https://u:p@llm.example/v1"][..], "userinfo"),
        (&["login", "--api-key", OWN_KEY, "--base-url", "https://llm.example:70000/v1"][..], "port"),
        (&["login", "--api-key", OWN_KEY, "--base-url", "https://llm.example:0/v1"][..], "port"),
        (&["login", "--api-key", OWN_KEY, "--base-url", "https://llm.example\\evil.example/v1"][..], "backslash"),
        (&["login", "--api-key", OWN_KEY, "--base-url", "https://[::1/v1"][..], "IPv6"),
        (&["login", "--api-key", " ", "--base-url", HOSTED][..], "empty"),
    ] {
        let out = f.run(args, &[]);
        assert!(!out.ok && out.stderr.contains(why), "{args:?}: {} {}", out.stdout, out.stderr);
        assert!(!out.stderr.contains(OWN_KEY), "{}", out.stderr);
        assert_eq!(std::fs::read_to_string(&config).unwrap(), old, "{args:?}");
        let creds = std::fs::read_to_string(f.home.join("alex/credentials.json")).unwrap();
        assert!(creds.contains("old-key"), "{args:?}: {creds}");
    }
    assert!(f.seen().is_empty(), "nothing may start a browser sign-in");
}

#[test]
fn a_key_is_not_saved_when_its_endpoint_cannot_be() {
    let f = Fixture::new("key-save-error", None);
    std::fs::create_dir_all(f.home.join("alex/config.json/in-the-way")).unwrap();
    let out = f.run(&["login", "--api-key", OWN_KEY, "--base-url", &f.url], &[]);
    assert!(!out.ok && out.stderr.contains(&f.url), "{} {}", out.stdout, out.stderr);
    assert!(!f.home.join("alex/credentials.json").exists());
}

/// The home holds stdout, stderr, the report and everything the run wrote under ALEX_HOME.
#[test]
fn a_key_echoed_by_an_endpoint_reaches_no_output_and_no_file() {
    // The key goes to the endpoint itself, or to a role that a healthy orchestrator starts.
    for (name, path, role) in [
        ("echo-401", "", None),
        ("echo-500", "/broken", None),
        ("echo-worker", "/delegate", Some("worker")),
        ("echo-verifier", "/look", Some("verifier")),
    ] {
        for machine in [&["--output-json", "report.json", "--events-jsonl"][..], &[]] {
            let f = Fixture::new(name, None);
            // The run's own logs must not change the workspace, or the screenshot counts as stale.
            std::fs::create_dir(f.home.join("work")).unwrap();
            std::fs::write(f.home.join("work/shot.png"), png()).unwrap();
            let base = f.url.replace("/v1", &format!("{path}/v1"));
            let mut roles = json!({
                "routes": {
                    "main": {"base_url": base, "api_key_env": "MAIN_KEY"},
                    "role": {"base_url": f.url, "api_key_env": "ROLE_KEY"}
                },
                "orchestrator": {"route": "main", "model": "m"}
            });
            if let Some(role) = role {
                roles[role] = json!({"route": "role", "model": "m"});
            }
            std::fs::write(f.home.join("roles.json"), roles.to_string()).unwrap();

            let mut args = vec!["--roles-file", "roles.json", "--cwd", "work"];
            if role == Some("verifier") {
                args.extend(["--visual-qc", "--check-cmd", "true"]);
            }
            args.extend(machine);
            args.push("hello");
            f.run(
                &args,
                &[
                    ("MAIN_KEY", "echoed/secret-main"),
                    ("ROLE_KEY", "echoed/secret-role"),
                    // The completion check of `--visual-qc` needs bash.
                    ("PATH", "/usr/bin:/bin"),
                ],
            );
            let key = role.map_or("echoed/secret-main", |_| "echoed/secret-role");
            let rejected = |r: &String| !r.contains("/look/") && !r.contains("/delegate/");
            let seen = f.seen();
            assert!(
                seen.iter().filter(|r| rejected(r)).any(|r| r.contains(key)),
                "{name}: the key was never sent"
            );
            assert!(
                !files_with(&f.home, "invalid api key, received").is_empty(),
                "{name}: the error was recorded nowhere"
            );
            let leaks = files_with(&f.home, "echoed/secret");
            assert!(
                leaks.is_empty(),
                "{name} {machine:?}: key found in {leaks:?}"
            );
        }
    }
}

#[test]
fn a_rejection_names_only_the_key_that_was_sent() {
    let f = Fixture::new("sent-key", None);
    let env = [
        ("OPENAI_API_KEY", "ambient-secret-key"),
        ("ROUTE_KEY", "route-secret-key"),
    ];
    let run = |route: Value| {
        let roles =
            json!({"routes": {"mine": route}, "orchestrator": {"route": "mine", "model": "m"}});
        std::fs::write(f.home.join("roles.json"), roles.to_string()).unwrap();
        let err = f.run(&["--roles-file", "roles.json", "hello"], &env).stderr;
        assert!(!f.seen().iter().any(|r| r.contains("ambient-secret-key")));
        assert!(
            err.contains("HTTP 401") && !err.contains("OPENAI_API_KEY"),
            "{err}"
        );
        err
    };
    let none = run(json!({"base_url": f.url}));
    assert!(none.contains("--api-key-env"), "{none}");
    let own = run(json!({"base_url": f.url, "api_key_env": "ROUTE_KEY"}));
    assert!(own.contains("`ROUTE_KEY`"), "{own}");
}

#[test]
fn an_expired_sign_in_on_the_endpoint_login_saved_advises_a_new_login() {
    let f = Fixture::new("tenant-expired", None);
    assert!(f.run(&["login", "--no-browser"], &[]).ok);
    let advice = |args: &[&str], env: &[(&str, &str)]| {
        let out = f.run(args, env);
        assert!(out.stderr.contains("HTTP 401"), "{}", out.stderr);
        (out.stderr.contains("Run `alex login`"), out.stderr)
    };
    let (login, err) = advice(&["hello"], &[]);
    assert!(login, "{err}");

    let other = f.url.replace("/v1", "/other/v1");
    let (login, err) = advice(&["--base-url", &other, "hello"], &[]);
    assert!(!login && err.contains("--api-key-env"), "{err}");
    let (login, err) = advice(&["hello"], &[("ALEX_API_KEY", "k")]);
    assert!(!login && err.contains("`ALEX_API_KEY`"), "{err}");

    // A key saved by hand did not come with this endpoint.
    assert!(f.run(&["login", "--api-key", "by-hand"], &[]).ok);
    let (login, err) = advice(&["hello"], &[]);
    assert!(!login && err.contains("--api-key-env"), "{err}");
}
