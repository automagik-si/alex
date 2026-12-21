//! End-to-end CLI integration tests for RFC 0005 (`alex-dataguard pii ...`) against the compiled
//! `alex-dataguard` binary (`CARGO_BIN_EXE_alex-dataguard`).

use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use alex_vault::canon::CanonEncoder;
use alex_vault::crypto::SigDomain;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde_json::{Value, json};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_alex-dataguard")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
fn sign_ed25519_reveal_json(
    kp: &Ed25519KeyPair,
    viewer_fp: &str,
    tenant_id: &str,
    conv: &str,
    tags: &[String],
    reason: &str,
    ttl_secs: u64,
    context_mode: &str,
    nonce: &str,
    issued_at_unix: u64,
) -> Value {
    let mut enc = CanonEncoder::new("alex-dataguard.v1.pii-reveal-grant");
    enc.field_str(1, viewer_fp);
    enc.field_str(2, tenant_id);
    enc.field_str(3, conv);
    enc.field_str_list(4, tags);
    enc.field_str(5, reason);
    enc.field_u64(6, ttl_secs);
    enc.field_str(7, context_mode);
    enc.field_str(8, nonce);
    enc.field_u64(9, issued_at_unix);
    let payload = enc.into_bytes();

    let ctx = SigDomain::PiiRevealGrant.context();
    let mut msg = Vec::with_capacity(ctx.len() + 1 + payload.len());
    msg.extend_from_slice(ctx);
    msg.push(0x00);
    msg.extend_from_slice(&payload);

    let sig_b64 = B64.encode(kp.sign(&msg).as_ref());
    json!({
        "viewer_fingerprint": viewer_fp,
        "tenant_id": tenant_id,
        "conversation_hmac": conv,
        "tags": tags,
        "reason": reason,
        "ttl_secs": ttl_secs,
        "context_mode": context_mode,
        "nonce": nonce,
        "issued_at_unix": issued_at_unix,
        "signature_b64": sig_b64,
    })
}

#[test]
fn pii_cli_full_lifecycle_and_tamper_exit_code_e2e() {
    let tmp = std::env::temp_dir().join(format!("alex-dg-pii-cli-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let store_dir = tmp.join("store");
    let external_key_file = tmp.join("external_master.key");
    let external_hwm_file = tmp.join("external_reveal.hwm.json");
    let conv = "conv_a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4";

    // 0. Manifest advertises `pii` and its subcommands
    let man = Command::new(bin()).arg("--alex-manifest").output().unwrap();
    assert!(man.status.success());
    let man_json: Value = serde_json::from_slice(&man.stdout).unwrap();
    let subs = man_json["subcommands"].as_array().unwrap();
    assert!(subs.iter().any(|v| v == "pii"));
    let pii_subs = man_json["pii_subcommands"].as_array().unwrap();
    for expected in [
        "init",
        "register-viewer",
        "revoke-viewer",
        "scrub",
        "reveal",
        "purge-expired",
        "audit-verify",
        "rebaseline-hwm",
        "serve-reveal",
    ] {
        assert!(pii_subs.iter().any(|v| v == expected));
    }

    // 0b. P1-1: init MUST fail without external --key-file or --passphrase-env, and MUST refuse a
    //     key file placed inside --store.
    let no_key_init = Command::new(bin())
        .args([
            "pii",
            "init",
            "--store",
            store_dir.to_str().unwrap(),
            "--tenant",
            "tenant-cli",
        ])
        .output()
        .unwrap();
    assert!(
        !no_key_init.status.success(),
        "pii init without --key-file or --passphrase-env MUST fail"
    );
    let inside_key_init = Command::new(bin())
        .args([
            "pii",
            "init",
            "--store",
            store_dir.to_str().unwrap(),
            "--tenant",
            "tenant-cli",
            "--key-file",
            store_dir.join("store.key").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !inside_key_init.status.success(),
        "pii init with --key-file inside --store MUST fail"
    );

    // 1. pii init with explicit external --key-file and --high-water-file outside store_dir
    let init = Command::new(bin())
        .args([
            "pii",
            "init",
            "--store",
            store_dir.to_str().unwrap(),
            "--tenant",
            "tenant-cli",
            "--key-file",
            external_key_file.to_str().unwrap(),
            "--high-water-file",
            external_hwm_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "pii init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_json: Value = serde_json::from_slice(&init.stdout).unwrap();
    assert_eq!(init_json["tenant_id"], "tenant-cli");
    assert_eq!(init_json["created_store"], true);
    let signing_pks_hash = init_json["signing_pks_hash"].as_str().unwrap().to_string();
    let ledger_pk_file = tmp.join("ledger_mldsa87.pk");
    fs::write(
        &ledger_pk_file,
        init_json["ml_dsa_87_pk_b64"].as_str().unwrap(),
    )
    .unwrap();

    // 2. B1b: pii register-viewer MUST fail closed without --high-water-file / env var, AND MUST
    //    still fail closed even with `--no-high-water-mark` because the store is HWM-bound!
    let kp = Ed25519KeyPair::generate().unwrap();
    let viewer_pk_file = tmp.join("viewer_ed25519.pk");
    fs::write(&viewer_pk_file, B64.encode(kp.public_key().as_ref())).unwrap();

    for extra_args in [&[][..], &["--no-high-water-mark"][..]] {
        let refused = Command::new(bin())
            .env_remove("ALEX_DATAGUARD_PII_HWM_FILE")
            .args(["pii", "register-viewer", "--store", store_dir.to_str().unwrap(), "--sub", "automagik|cli-reviewer-01", "--alg", "ed25519", "--pubkey-file", viewer_pk_file.to_str().unwrap(), "--tenants", "tenant-cli", "--max-ttl", "90", "--key-file", external_key_file.to_str().unwrap()])
            .args(extra_args)
            .output()
            .unwrap();
        assert!(!refused.status.success(), "B1b: register-viewer without HWM ({extra_args:?}) MUST fail closed on bound store");
    }

    let reg = Command::new(bin())
        .args([
            "pii",
            "register-viewer",
            "--store",
            store_dir.to_str().unwrap(),
            "--sub",
            "automagik|cli-reviewer-01",
            "--alg",
            "ed25519",
            "--pubkey-file",
            viewer_pk_file.to_str().unwrap(),
            "--tenants",
            "tenant-cli",
            "--max-ttl",
            "90",
            "--key-file",
            external_key_file.to_str().unwrap(),
            "--high-water-file",
            external_hwm_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        reg.status.success(),
        "register-viewer failed: {}",
        String::from_utf8_lossy(&reg.stderr)
    );
    let reg_json: Value = serde_json::from_slice(&reg.stdout).unwrap();
    let viewer_fp = reg_json["viewer_fingerprint"].as_str().unwrap().to_string();
    assert!(viewer_fp.starts_with("aid1:"));

    // 3. pii scrub (exercises ALEX_DATAGUARD_PII_HWM_FILE env var auto-attach)
    let scrub = Command::new(bin())
        .env("ALEX_DATAGUARD_PII_HWM_FILE", &external_hwm_file)
        .args([
            "pii",
            "scrub",
            "--store",
            store_dir.to_str().unwrap(),
            "--tenant",
            "tenant-cli",
            "--conversation",
            conv,
            "--text",
            "CPF 529.982.247-25 email cli.user@example.org",
            "--policy-version",
            "v1.0",
            "--key-file",
            external_key_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        scrub.status.success(),
        "pii scrub failed: {}",
        String::from_utf8_lossy(&scrub.stderr)
    );
    let scrub_json: Value = serde_json::from_slice(&scrub.stdout).unwrap();
    assert_eq!(scrub_json["tag_count"], 2);
    let tags: Vec<String> = scrub_json["tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(tags.len(), 2);

    // 4. pii reveal with signed Ed25519 request
    let req_json = sign_ed25519_reveal_json(
        &kp,
        &viewer_fp,
        "tenant-cli",
        conv,
        &tags,
        "Escalated compliance dispute #7742 verification",
        60,
        "operator_inspection",
        "nonce_cli_e2e_reveal_0001",
        now_unix(),
    );
    let req_file = tmp.join("reveal_req.json");
    fs::write(&req_file, serde_json::to_vec_pretty(&req_json).unwrap()).unwrap();

    let rev = Command::new(bin())
        .args([
            "pii",
            "reveal",
            "--store",
            store_dir.to_str().unwrap(),
            "--request",
            req_file.to_str().unwrap(),
            "--key-file",
            external_key_file.to_str().unwrap(),
            "--high-water-file",
            external_hwm_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        rev.status.success(),
        "pii reveal failed: {}",
        String::from_utf8_lossy(&rev.stderr)
    );
    let rev_json: Value = serde_json::from_slice(&rev.stdout).unwrap();
    let spans = rev_json["spans"].as_array().unwrap();
    assert_eq!(spans.len(), 2);
    let vals: Vec<&str> = spans
        .iter()
        .map(|s| s["value"].as_str().unwrap())
        .collect();
    assert!(vals.contains(&"529.982.247-25"));
    assert!(vals.contains(&"cli.user@example.org"));

    // 5. Replaying exact same signed request twice exits non-zero (ReplayDetected) and emits
    //    at most ONE denial receipt (E3)!
    for _ in 0..2 {
        let replay = Command::new(bin())
            .args([
                "pii",
                "reveal",
                "--store",
                store_dir.to_str().unwrap(),
                "--request",
                req_file.to_str().unwrap(),
                "--key-file",
                external_key_file.to_str().unwrap(),
                "--high-water-file",
                external_hwm_file.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert!(!replay.status.success(), "replayed reveal must fail");
    }

    // 5b. rebaseline-hwm writes signed `pii.hwm_rebaseline` receipt and updates external HWM
    let rebaseline = Command::new(bin())
        .args([
            "pii",
            "rebaseline-hwm",
            "--store",
            store_dir.to_str().unwrap(),
            "--high-water-file",
            external_hwm_file.to_str().unwrap(),
            "--reason",
            "OPS_SUPPORT:OPS-1001 post-restore baseline verification",
            "--key-file",
            external_key_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        rebaseline.status.success(),
        "rebaseline-hwm failed: {}",
        String::from_utf8_lossy(&rebaseline.stderr)
    );

    // 6. pii purge-expired
    let purge = Command::new(bin())
        .args([
            "pii",
            "purge-expired",
            "--store",
            store_dir.to_str().unwrap(),
            "--tenant",
            "tenant-cli",
            "--key-file",
            external_key_file.to_str().unwrap(),
            "--high-water-file",
            external_hwm_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        purge.status.success(),
        "purge-expired failed: {}",
        String::from_utf8_lossy(&purge.stderr)
    );

    // 6b. P1-2 + B1b: pii revoke-viewer refuses without HWM, then succeeds with env var HWM
    let revoke_no_hwm = Command::new(bin())
        .env_remove("ALEX_DATAGUARD_PII_HWM_FILE")
        .args(["pii", "revoke-viewer", "--store", store_dir.to_str().unwrap(), "--fingerprint", &viewer_fp, "--key-file", external_key_file.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(!revoke_no_hwm.status.success(), "B1b: revoke-viewer without HWM MUST fail closed");
    let revoke = Command::new(bin())
        .env("ALEX_DATAGUARD_PII_HWM_FILE", &external_hwm_file)
        .args([
            "pii",
            "revoke-viewer",
            "--store",
            store_dir.to_str().unwrap(),
            "--fingerprint",
            &viewer_fp,
            "--key-file",
            external_key_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        revoke.status.success(),
        "revoke-viewer failed: {}",
        String::from_utf8_lossy(&revoke.stderr)
    );

    // 7. P2-4: audit-verify without pinned key or explicit opt-in MUST fail closed!
    let verify_unpinned = Command::new(bin())
        .args(["pii", "audit-verify", "--store", store_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        !verify_unpinned.status.success(),
        "audit-verify without --pubkey-file / --expected-signing-pks-hash MUST fail closed"
    );

    // 7a. pii audit-verify with explicit external --pubkey-file succeeds (exit 0)
    let verify = Command::new(bin())
        .args([
            "pii",
            "audit-verify",
            "--store",
            store_dir.to_str().unwrap(),
            "--pubkey-file",
            ledger_pk_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "audit-verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let v_json: Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(v_json["valid"], true);
    assert_eq!(v_json["key_trust"], "pinned_pubkey_file");
    assert_eq!(v_json["scrub_events"], 1);
    assert_eq!(v_json["reveal_events"], 1);
    assert_eq!(v_json["denied_events"], 1);
    assert_eq!(v_json["purge_events"], 1);
    assert_eq!(v_json["viewer_register_events"], 1);
    assert_eq!(v_json["viewer_revoke_events"], 1);
    assert_eq!(v_json["hwm_bind_events"], 1);
    assert_eq!(v_json["pii_leak_findings"], 0);
    assert_eq!(v_json["head_anchor_verified"], true);
    let verified_head = v_json["head_hash"].as_str().unwrap().to_string();
    let verified_entries = v_json["entries"].as_u64().unwrap().to_string();

    // 7a-ii. Issue #94 CLI ancestor verification (--expected-ancestor-seq + --expected-ancestor-head)
    let first_receipt_line = fs::read_to_string(store_dir.join("pii_receipts.jsonl"))
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_string();
    let first_receipt: Value = serde_json::from_str(&first_receipt_line).unwrap();
    let ancestor1_hash = first_receipt["event_hash"].as_str().unwrap().to_string();
    let verify_anc_ok = Command::new(bin())
        .args([
            "pii",
            "audit-verify",
            "--store",
            store_dir.to_str().unwrap(),
            "--pubkey-file",
            ledger_pk_file.to_str().unwrap(),
            "--expected-ancestor-seq",
            "1",
            "--expected-ancestor-head",
            &ancestor1_hash,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        verify_anc_ok.status.success(),
        "audit-verify with valid ancestor MUST pass: {}",
        String::from_utf8_lossy(&verify_anc_ok.stderr)
    );
    let verify_anc_bad = Command::new(bin())
        .args([
            "pii",
            "audit-verify",
            "--store",
            store_dir.to_str().unwrap(),
            "--pubkey-file",
            ledger_pk_file.to_str().unwrap(),
            "--expected-ancestor-seq",
            "1",
            "--expected-ancestor-head",
            &"0".repeat(128),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !verify_anc_bad.status.success(),
        "audit-verify with wrong ancestor hash MUST fail"
    );

    // 7b. Out-of-band --expected-signing-pks-hash + --expected-seq + --expected-head passes when
    //     matching and fails on hash or head mismatch; --allow-self-attested-key labels trust.
    let verify_oob_ok = Command::new(bin())
        .args([
            "pii",
            "audit-verify",
            "--store",
            store_dir.to_str().unwrap(),
            "--expected-signing-pks-hash",
            &signing_pks_hash,
            "--expected-seq",
            &verified_entries,
            "--expected-head",
            &verified_head,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(verify_oob_ok.status.success());
    let v_oob: Value = serde_json::from_slice(&verify_oob_ok.stdout).unwrap();
    assert_eq!(v_oob["key_trust"], "pinned_pks_hash");

    let verify_wrong_pks_hash = Command::new(bin())
        .args([
            "pii",
            "audit-verify",
            "--store",
            store_dir.to_str().unwrap(),
            "--expected-signing-pks-hash",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!verify_wrong_pks_hash.status.success());

    let verify_self_attested = Command::new(bin())
        .args([
            "pii",
            "audit-verify",
            "--store",
            store_dir.to_str().unwrap(),
            "--allow-self-attested-key",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(verify_self_attested.status.success());
    let v_self: Value = serde_json::from_slice(&verify_self_attested.stdout).unwrap();
    assert_eq!(v_self["key_trust"], "self_attested_not_independent");

    let verify_oob_bad = Command::new(bin())
        .args([
            "pii",
            "audit-verify",
            "--store",
            store_dir.to_str().unwrap(),
            "--expected-signing-pks-hash",
            &signing_pks_hash,
            "--expected-seq",
            "999",
            "--expected-head",
            &verified_head,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!verify_oob_bad.status.success());

    // 7c. Malformed --categories ',' MUST be rejected (never converted into allow-all!)
    let bad_cats = Command::new(bin())
        .args([
            "pii",
            "register-viewer",
            "--store",
            store_dir.to_str().unwrap(),
            "--sub",
            "automagik|bad-cats-viewer",
            "--alg",
            "ed25519",
            "--pubkey-file",
            viewer_pk_file.to_str().unwrap(),
            "--tenants",
            "tenant-cli",
            "--categories",
            ",",
            "--key-file",
            external_key_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !bad_cats.status.success(),
        "malformed --categories ',' MUST fail"
    );

    // 7d. --device-key-file without --passphrase-env on new store init MUST be rejected
    let bad_init_dir = tmp.join("bad-device-init");
    let bad_device_init = Command::new(bin())
        .args([
            "pii",
            "init",
            "--store",
            bad_init_dir.to_str().unwrap(),
            "--tenant",
            "tenant-x",
            "--device-key-file",
            "/nonexistent/device.key",
        ])
        .output()
        .unwrap();
    assert!(
        !bad_device_init.status.success(),
        "--device-key-file without --passphrase-env MUST fail"
    );

    // 7e. B1b: Explicit `--no-high-water-mark` works ONLY on an unbound store, and omitting both
    //     `--high-water-file` and `--no-high-water-mark` still fails closed.
    let (unbound_dir, unbound_key) = (tmp.join("unbound-store"), tmp.join("unbound_master.key"));
    let unbound_init = Command::new(bin())
        .env_remove("ALEX_DATAGUARD_PII_HWM_FILE")
        .args(["pii", "init", "--store", unbound_dir.to_str().unwrap(), "--tenant", "tenant-unbound", "--key-file", unbound_key.to_str().unwrap(), "--no-high-water-mark"])
        .output()
        .unwrap();
    assert!(unbound_init.status.success(), "unbound init failed: {}", String::from_utf8_lossy(&unbound_init.stderr));
    let unbound_reg_missing = Command::new(bin())
        .env_remove("ALEX_DATAGUARD_PII_HWM_FILE")
        .args(["pii", "register-viewer", "--store", unbound_dir.to_str().unwrap(), "--sub", "automagik|unbound-viewer", "--alg", "ed25519", "--pubkey-file", viewer_pk_file.to_str().unwrap(), "--tenants", "tenant-unbound", "--key-file", unbound_key.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!unbound_reg_missing.status.success(), "register-viewer without HWM or --no-high-water-mark MUST fail");
    let unbound_reg_explicit = Command::new(bin())
        .env_remove("ALEX_DATAGUARD_PII_HWM_FILE")
        .args(["pii", "register-viewer", "--store", unbound_dir.to_str().unwrap(), "--sub", "automagik|unbound-viewer", "--alg", "ed25519", "--pubkey-file", viewer_pk_file.to_str().unwrap(), "--tenants", "tenant-unbound", "--key-file", unbound_key.to_str().unwrap(), "--no-high-water-mark"])
        .output()
        .unwrap();
    assert!(unbound_reg_explicit.status.success(), "unbound explicit --no-high-water-mark failed: {}", String::from_utf8_lossy(&unbound_reg_explicit.stderr));

    // 8. P2-2: Verify raw free-text reason NEVER entered the immutable ledger, and tamper 1 char ->
    //    audit-verify with pinned key MUST exit non-zero!
    let receipts_path = store_dir.join("pii_receipts.jsonl");
    let raw = fs::read_to_string(&receipts_path).unwrap();
    assert!(
        !raw.contains("Escalated compliance dispute"),
        "raw free-text reason MUST NOT be stored verbatim in immutable pii_receipts.jsonl"
    );
    assert!(raw.contains("\"reason_sha3_256\""));
    assert!(raw.contains("\"reason_code\""));
    let tampered = raw.replacen("tenant-cli", "tenant-clI", 1);
    assert_ne!(tampered, raw);
    fs::write(&receipts_path, tampered).unwrap();

    let bad_verify = Command::new(bin())
        .args([
            "pii",
            "audit-verify",
            "--store",
            store_dir.to_str().unwrap(),
            "--pubkey-file",
            ledger_pk_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !bad_verify.status.success(),
        "tampered ledger MUST exit non-zero"
    );
    let bad_json: Value = serde_json::from_slice(&bad_verify.stdout).unwrap();
    assert_eq!(bad_json["valid"], false);

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn pii_serve_reveal_handles_sigterm_cleanly_r7_7() {
    use std::io::BufRead;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let tmp = std::env::temp_dir().join(format!(
        "alex-dg-pii-sigterm-e2e-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let store_dir = tmp.join("store");
    let key_file = tmp.join("master.key");
    let hwm_file = tmp.join("reveal.hwm.json");

    let init = Command::new(bin())
        .args([
            "pii",
            "init",
            "--store",
            store_dir.to_str().unwrap(),
            "--tenant",
            "tenant-sigterm",
            "--key-file",
            key_file.to_str().unwrap(),
            "--high-water-file",
            hwm_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(init.status.success(), "init failed: {}", String::from_utf8_lossy(&init.stderr));

    let mut child = Command::new(bin())
        .args([
            "pii",
            "serve-reveal",
            "--store",
            store_dir.to_str().unwrap(),
            "--key-file",
            key_file.to_str().unwrap(),
            "--high-water-file",
            hwm_file.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--allow-insecure-loopback-http",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for the listening banner on stderr so signal handlers are installed.
    let stderr = child.stderr.take().unwrap();
    let mut reader = std::io::BufReader::new(stderr);
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0 && line.contains("listening on"), "unexpected banner: {line}");

    // Send SIGTERM to the child process and confirm clean exit (exit code 0).
    let pid = child.id() as libc::pid_t;
    let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
    assert_eq!(rc, 0, "kill(SIGTERM) failed");

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < deadline,
            "pii serve-reveal did not exit cleanly within 5s after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(
        status.success(),
        "pii serve-reveal must exit 0 on SIGTERM (got {status:?})"
    );

    let _ = fs::remove_dir_all(&tmp);
}
