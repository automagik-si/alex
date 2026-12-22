//! First-run behaviour of the real `alex` binary against a loopback gateway that answers 401.
//! Every HTTPS request is routed to the same loopback server, so nothing here can reach production.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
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

impl Fixture {
    /// `login_base` is the endpoint the device login hands out; `None` means this same server.
    fn new(name: &str, login_base: Option<&str>) -> Self {
        let home = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("first-run-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("alex")).unwrap();
        // Run from a private directory, so plugin binaries built next to `alex` are not picked up.
        std::fs::hard_link(env!("CARGO_BIN_EXE_alex"), home.join("bin")).unwrap();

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
                    // Some gateways echo the rejected key back.
                    let auth = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                        .unwrap_or("");
                    (
                        401,
                        json!({"error": {"message": format!("invalid api key, received {auth}")}}),
                    )
                };
                seen.lock().unwrap().push(req);
                let body = body.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
