//! End-to-end CLI hardening tests for Issue #49 (`S4`, `S5`, `S6`, `S7`).

use alex_vault::crypto::{hex_lower, random_bytes_32};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_alex-vault")
}

fn tmp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "avq-cli-{tag}-{}",
        hex_lower(&random_bytes_32()[..6])
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn run_with_stdin(cmd: &mut Command, stdin_bytes: &[u8]) -> Output {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn alex-vault");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(stdin_bytes)
        .expect("write stdin");
    child.wait_with_output().expect("wait alex-vault")
}

#[test] // S4: CLI fails closed when HOME and XDG_STATE_HOME are unset and no anchor override is passed!
fn cli_s4_fails_closed_when_home_and_xdg_unset_without_anchor_flag() {
    let base = tmp_dir("s4");
    let vault_dir = base.join("vault");
    let pass_file = base.join("pass.txt");
    let anchor_file = base.join("vault.counter");

    // 1. init with cleared env (no HOME, no XDG_STATE_HOME, no ALEX_VAULT_COUNTER_ANCHOR) MUST fail closed!
    let out = Command::new(bin())
        .env_clear()
        .args([
            "init",
            "--dir",
            vault_dir.to_str().unwrap(),
            "--out-passphrase-file",
            pass_file.to_str().unwrap(),
            "--fast-kdf",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "init without env vars or --anchor-file must fail closed");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--anchor-file") && stderr.contains("XDG_STATE_HOME") && stderr.contains("HOME"),
        "expected actionable S4 error, got stderr: {stderr}"
    );
    assert!(
        !vault_dir.join("vault.pq.json").exists(),
        "failed S4 init must not create vault.pq.json"
    );

    // 2. init succeeds when explicit --anchor-file is supplied (even with empty env!)
    let out_ok = Command::new(bin())
        .env_clear()
        .args([
            "init",
            "--dir",
            vault_dir.to_str().unwrap(),
            "--out-passphrase-file",
            pass_file.to_str().unwrap(),
            "--anchor-file",
            anchor_file.to_str().unwrap(),
            "--fast-kdf",
        ])
        .output()
        .unwrap();
    assert!(
        out_ok.status.success(),
        "init with --anchor-file should succeed: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );

    // 3. list (open) with cleared env and NO --anchor-file MUST ALSO fail closed!
    let list_fail = Command::new(bin())
        .env_clear()
        .args([
            "list",
            "--dir",
            vault_dir.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!list_fail.status.success(), "open without env vars or --anchor-file must fail closed");
    let list_stderr = String::from_utf8_lossy(&list_fail.stderr);
    assert!(list_stderr.contains("--anchor-file"), "stderr: {list_stderr}");

    // 4. list succeeds with explicit --anchor-file!
    let list_ok = Command::new(bin())
        .env_clear()
        .args([
            "list",
            "--dir",
            vault_dir.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--anchor-file",
            anchor_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        list_ok.status.success(),
        "list with --anchor-file should succeed: {}",
        String::from_utf8_lossy(&list_ok.stderr)
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test] // S5: CLI rejects --device-key-file inside vault dir (direct child, nested, symlink) BEFORE init/open/rekey!
fn cli_s5_rejects_device_key_file_inside_vault_dir_before_init_open_or_rekey() {
    let base = tmp_dir("s5");
    let vault_dir = base.join("vault");
    let outside = base.join("outside");
    let anchor_file = outside.join("vault.counter");
    let user_pass_file = outside.join("user.pass");
    std::fs::create_dir_all(&vault_dir).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(&user_pass_file, "device-bound-user-passphrase-123\n").unwrap();

    let key_bytes = [0x5Au8; 32];
    let direct_key = vault_dir.join("device.key");
    std::fs::write(&direct_key, key_bytes).unwrap();
    let nested_dir = vault_dir.join("nested").join("deep");
    std::fs::create_dir_all(&nested_dir).unwrap();
    let nested_key = nested_dir.join("device.key");
    std::fs::write(&nested_key, key_bytes).unwrap();

    let mut bad_paths = vec![vault_dir.clone(), direct_key.clone(), nested_key.clone()];
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_dir = outside.join("vault-link");
        symlink(&vault_dir, &sym_dir).unwrap();
        bad_paths.push(sym_dir.join("device.key"));

        let sym_file = outside.join("key-link");
        symlink(&direct_key, &sym_file).unwrap();
        bad_paths.push(sym_file);
    }

    // 1. `init` MUST reject every co-located path BEFORE creating `vault.pq.json`!
    for bad in &bad_paths {
        let out = Command::new(bin())
            .env_clear()
            .args([
                "init",
                "--dir",
                vault_dir.to_str().unwrap(),
                "--passphrase-file",
                user_pass_file.to_str().unwrap(),
                "--device-key-file",
                bad.to_str().unwrap(),
                "--anchor-file",
                anchor_file.to_str().unwrap(),
                "--fast-kdf",
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "S5: init must reject co-located device key {}",
            bad.display()
        );
        assert!(
            !vault_dir.join("vault.pq.json").exists(),
            "S5: rejected init must not create vault.pq.json for {}",
            bad.display()
        );
    }

    // 2. Initialize legitimately with an outside device key, then verify `list` & `rekey` reject co-located paths!
    let good_key = outside.join("good.device.key");
    std::fs::write(&good_key, key_bytes).unwrap();
    let init_ok = Command::new(bin())
        .env_clear()
        .args([
            "init",
            "--dir",
            vault_dir.to_str().unwrap(),
            "--passphrase-file",
            user_pass_file.to_str().unwrap(),
            "--device-key-file",
            good_key.to_str().unwrap(),
            "--anchor-file",
            anchor_file.to_str().unwrap(),
            "--fast-kdf",
        ])
        .output()
        .unwrap();
    assert!(
        init_ok.status.success(),
        "legitimate init failed: {}",
        String::from_utf8_lossy(&init_ok.stderr)
    );

    for bad in &bad_paths {
        let open_fail = Command::new(bin())
            .env_clear()
            .args([
                "list",
                "--dir",
                vault_dir.to_str().unwrap(),
                "--passphrase-file",
                user_pass_file.to_str().unwrap(),
                "--device-key-file",
                bad.to_str().unwrap(),
                "--anchor-file",
                anchor_file.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !open_fail.status.success(),
            "S5: open must reject co-located device key {}",
            bad.display()
        );

        let rekey_fail = Command::new(bin())
            .env_clear()
            .args([
                "rekey",
                "--dir",
                vault_dir.to_str().unwrap(),
                "--passphrase-file",
                user_pass_file.to_str().unwrap(),
                "--device-key-file",
                good_key.to_str().unwrap(),
                "--new-device-key-file",
                bad.to_str().unwrap(),
                "--keep-passphrase",
                "--anchor-file",
                anchor_file.to_str().unwrap(),
                "--fast-kdf",
            ])
            .output()
            .unwrap();
        assert!(
            !rekey_fail.status.success(),
            "S5: rekey must reject co-located --new-device-key-file {}",
            bad.display()
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test] // S6: CLI `decrypt-recipient` enforces persistent `--box-state-file` monotonic counter!
fn cli_s6_decrypt_recipient_enforces_box_state_file_monotonic_counter() {
    let base = tmp_dir("s6");
    let vault_dir = base.join("vault");
    let outside = base.join("outside");
    let state_dir = base.join("box-state");
    std::fs::create_dir_all(&outside).unwrap();
    let pass_file = outside.join("pass.txt");
    let anchor_file = outside.join("vault.counter");
    let box_pub = outside.join("box.pub.json");
    let box_sec = outside.join("box.sec.json");
    let trust_anchor_file = outside.join("trust_anchor.json");
    let box_state_file = state_dir.join("box.state.json");
    let snap_n_file = outside.join("snap_n.pq.json");

    // 1. Init vault, set v1, add box recipient for group `alpha`, export TrustAnchor at counter N
    let init = Command::new(bin())
        .env_clear()
        .args([
            "init",
            "--dir",
            vault_dir.to_str().unwrap(),
            "--out-passphrase-file",
            pass_file.to_str().unwrap(),
            "--anchor-file",
            anchor_file.to_str().unwrap(),
            "--fast-kdf",
        ])
        .output()
        .unwrap();
    assert!(init.status.success(), "init failed: {}", String::from_utf8_lossy(&init.stderr));

    let set_v1 = run_with_stdin(
        Command::new(bin()).env_clear().args([
            "set",
            "alpha/api_key",
            "--dest",
            "alpha.internal",
            "--dir",
            vault_dir.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--anchor-file",
            anchor_file.to_str().unwrap(),
        ]),
        b"v1_old_secret\n",
    );
    assert!(set_v1.status.success(), "set v1 failed: {}", String::from_utf8_lossy(&set_v1.stderr));

    let kg = Command::new(bin())
        .env_clear()
        .args([
            "keygen-recipient",
            "box-s6",
            "--out-pub",
            box_pub.to_str().unwrap(),
            "--out-sec",
            box_sec.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(kg.status.success());

    let add_r = Command::new(bin())
        .env_clear()
        .args([
            "add-recipient",
            box_pub.to_str().unwrap(),
            "--groups",
            "alpha",
            "--dir",
            vault_dir.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--anchor-file",
            anchor_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(add_r.status.success(), "add-recipient failed: {}", String::from_utf8_lossy(&add_r.stderr));

    let ta = Command::new(bin())
        .env_clear()
        .args([
            "trust-anchor",
            "--dir",
            vault_dir.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--anchor-file",
            anchor_file.to_str().unwrap(),
            "--out",
            trust_anchor_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ta.status.success());

    // Capture snapshot at counter N alongside TrustAnchor{min_counter: N}
    std::fs::copy(vault_dir.join("vault.pq.json"), &snap_n_file).unwrap();

    // 2. Advance vault to counter N + 1
    let set_v2 = run_with_stdin(
        Command::new(bin()).env_clear().args([
            "set",
            "alpha/api_key",
            "--dest",
            "alpha.internal",
            "--dir",
            vault_dir.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--anchor-file",
            anchor_file.to_str().unwrap(),
        ]),
        b"v2_fresh_secret\n",
    );
    assert!(set_v2.status.success());

    // 3. Box decrypts N + 1 using the STALE TrustAnchor{min_counter: N} -> succeeds & persists N + 1
    let dec_n1 = Command::new(bin())
        .env_clear()
        .args([
            "decrypt-recipient",
            "vault:alpha/api_key",
            "--pub-key",
            box_pub.to_str().unwrap(),
            "--sec-key",
            box_sec.to_str().unwrap(),
            "--trust-anchor",
            trust_anchor_file.to_str().unwrap(),
            "--dir",
            vault_dir.to_str().unwrap(),
            "--box-state-file",
            box_state_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        dec_n1.status.success(),
        "decrypt N+1 failed: {}",
        String::from_utf8_lossy(&dec_n1.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&dec_n1.stdout).trim(), "v2_fresh_secret");

    // 4. Replaying snap_n (counter N) with the SAME stale TrustAnchor{min_counter: N} MUST FAIL CLOSED!
    let replay_n = Command::new(bin())
        .env_clear()
        .args([
            "decrypt-recipient",
            "vault:alpha/api_key",
            "--pub-key",
            box_pub.to_str().unwrap(),
            "--sec-key",
            box_sec.to_str().unwrap(),
            "--trust-anchor",
            trust_anchor_file.to_str().unwrap(),
            "--vault-file",
            snap_n_file.to_str().unwrap(),
            "--box-state-file",
            box_state_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !replay_n.status.success(),
        "S6 CRITICAL: replayed counter N snapshot must be rejected after observing N+1!"
    );
    let replay_stderr = String::from_utf8_lossy(&replay_n.stderr);
    assert!(
        replay_stderr.contains("rollback detected"),
        "expected rollback error, got: {replay_stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&replay_n.stdout).contains("v1_old_secret"),
        "replayed secret must never be printed"
    );

    // 5. Box state file inside vault dir MUST be refused!
    let bad_state = Command::new(bin())
        .env_clear()
        .args([
            "decrypt-recipient",
            "vault:alpha/api_key",
            "--pub-key",
            box_pub.to_str().unwrap(),
            "--sec-key",
            box_sec.to_str().unwrap(),
            "--trust-anchor",
            trust_anchor_file.to_str().unwrap(),
            "--dir",
            vault_dir.to_str().unwrap(),
            "--box-state-file",
            vault_dir.join("box-state.json").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_state.status.success(), "box state inside vault dir must be rejected");

    let _ = std::fs::remove_dir_all(&base);
}

#[test] // S7: `alex-vault keygen-device-key` mode 0600, 32 bytes, zero stdout/stderr leakage, refuses overwrite & vault dir!
fn cli_s7_keygen_device_key_mode_0600_32_bytes_zero_leakage_and_guards() {
    let base = tmp_dir("s7");
    let vault_dir = base.join("vault");
    let keys_dir = base.join("keys");
    std::fs::create_dir_all(&vault_dir).unwrap();
    let key_path = keys_dir.join("device.key");

    // 1. Refuses placement inside --vault-dir (direct child, nested subdir, symlink into vault dir)
    let mut bad_outs = vec![
        vault_dir.join("device.key"),
        vault_dir.join("nested").join("device.key"),
    ];
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        std::fs::create_dir_all(&keys_dir).unwrap();
        let sym_in = keys_dir.join("link_vault");
        symlink(&vault_dir, &sym_in).unwrap();
        bad_outs.push(sym_in.join("device.key"));
    }
    for bad in &bad_outs {
        let out = Command::new(bin())
            .env_clear()
            .args([
                "keygen-device-key",
                "--out",
                bad.to_str().unwrap(),
                "--vault-dir",
                vault_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "S7: keygen-device-key must refuse output inside --vault-dir: {}",
            bad.display()
        );
        assert!(!bad.exists());
    }

    // 2. Generates 32-byte mode-0600 device key outside vault dir with ZERO raw/encoded key leakage!
    let gen1 = Command::new(bin())
        .env_clear()
        .args([
            "keygen-device-key",
            "--out",
            key_path.to_str().unwrap(),
            "--vault-dir",
            vault_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        gen1.status.success(),
        "keygen-device-key failed: {}",
        String::from_utf8_lossy(&gen1.stderr)
    );

    let key1 = std::fs::read(&key_path).unwrap();
    assert_eq!(key1.len(), 32, "device key must be exact 32 bytes");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "device key file mode must be 0600");
    }

    // Verify ZERO leakage of raw key bytes, hex, or base64 on stdout OR stderr!
    let key1_hex = hex_lower(&key1);
    let key1_hex_upper = key1_hex.to_ascii_uppercase();
    let key1_b64 = B64.encode(&key1);
    for (stream_name, bytes) in [("stdout", &gen1.stdout), ("stderr", &gen1.stderr)] {
        assert!(
            !bytes.windows(key1.len()).any(|w| w == key1.as_slice()),
            "S7 CRITICAL: raw device key bytes leaked to {stream_name}!"
        );
        let text = String::from_utf8_lossy(bytes);
        assert!(
            !text.contains(&key1_hex) && !text.contains(&key1_hex_upper) && !text.contains(&key1_b64),
            "S7 CRITICAL: encoded device key leaked to {stream_name}: {text}"
        );
    }

    // 3. Refuses overwrite without --force and leaves key1 intact!
    let no_force = Command::new(bin())
        .env_clear()
        .args([
            "keygen-device-key",
            "--out",
            key_path.to_str().unwrap(),
            "--vault-dir",
            vault_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!no_force.status.success(), "must refuse overwrite without --force");
    assert_eq!(std::fs::read(&key_path).unwrap(), key1);

    // 4. Overwrites cleanly with --force, stays 0600, 32 new bytes, zero leakage!
    let with_force = Command::new(bin())
        .env_clear()
        .args([
            "keygen-device-key",
            "--out",
            key_path.to_str().unwrap(),
            "--vault-dir",
            vault_dir.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(with_force.status.success());
    let key2 = std::fs::read(&key_path).unwrap();
    assert_eq!(key2.len(), 32);
    assert_ne!(key1, key2);
    let key2_hex = hex_lower(&key2);
    let key2_b64 = B64.encode(&key2);
    for bytes in [&with_force.stdout, &with_force.stderr] {
        assert!(!bytes.windows(key2.len()).any(|w| w == key2.as_slice()));
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains(&key2_hex) && !text.contains(&key2_b64));
    }

    // 5. End-to-end compatibility: generated device key works directly with `alex-vault init --device-key-file`!
    let user_pass = keys_dir.join("user.pass");
    let anchor_file = keys_dir.join("vault.counter");
    std::fs::write(&user_pass, "compatible-user-passphrase-1234\n").unwrap();
    let init_ok = Command::new(bin())
        .env_clear()
        .args([
            "init",
            "--dir",
            vault_dir.to_str().unwrap(),
            "--passphrase-file",
            user_pass.to_str().unwrap(),
            "--device-key-file",
            key_path.to_str().unwrap(),
            "--anchor-file",
            anchor_file.to_str().unwrap(),
            "--fast-kdf",
        ])
        .output()
        .unwrap();
    assert!(
        init_ok.status.success(),
        "init with generated device key failed: {}",
        String::from_utf8_lossy(&init_ok.stderr)
    );

    let _ = std::fs::remove_dir_all(&base);
}
