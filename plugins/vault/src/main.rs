//! `alex-vault` CLI & Alex Plugin binary (0 B added to `alex` Core).

use alex_vault::crypto::{
    HybridKemSecretBundle, HybridKemSecretKey, KdfParams, RecipientPublicKey, SUITE_V1,
    generate_hybrid_kem_keypair, generate_strong_passphrase, run_pqc_self_test,
};
use alex_vault::default_vault_dir;
use alex_vault::detect;
use alex_vault::store::{
    BoxDecryptOptions, RekeyPassphrase, ResolveOutcome, TrustAnchor, UnlockedVault, VaultFile,
    VaultOpenOptions, ensure_path_outside_vault_dir, generate_device_key_file,
    load_device_key_file, write_private_atomic,
};
use anyhow::{Context, Result, bail};
use serde_json::json;
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_help();
            Ok(())
        }
        Some("-V") | Some("--version") => {
            println!("alex-vault {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--alex-manifest") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": "vault",
                    "binary": "alex-vault",
                    "version": env!("CARGO_PKG_VERSION"),
                    "pqc_suite": SUITE_V1,
                    "subcommands": [
                        "keygen-passphrase", "keygen-device-key", "verify-pqc", "init", "status",
                        "trust-anchor", "set", "import-env", "list", "capture", "scrub",
                        "resolve", "approve", "keygen-recipient", "add-recipient",
                        "remove-recipient", "decrypt-recipient", "rekey", "audit-verify"
                    ],
                    "description": "Sovereign Post-Quantum secret vault & agent broker (alex-pqc-v1: FIPS 203 ML-KEM-1024 + X25519 SP 800-56C, FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256f, AES-256-GCM-SIV Merkle manifest)"
                }))?
            );
            Ok(())
        }
        Some("keygen-passphrase") => {
            let p = generate_strong_passphrase();
            println!("{}", p.as_str());
            Ok(())
        }
        Some("keygen-device-key") => cmd_keygen_device_key(&args[1..]),
        Some("verify-pqc") => {
            let report = run_pqc_self_test()?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.all_passed {
                bail!("one or more PQC self-tests failed");
            }
            Ok(())
        }
        Some("scrub") => {
            let text = read_stdin_or_arg(&args[1..])?;
            let (scrubbed, count) = detect::scrub(&text);
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "scrubbed": scrubbed, "redacted_count": count }))?
            );
            Ok(())
        }
        Some("init") => cmd_init(&args[1..]),
        Some("status") => cmd_status(&args[1..]),
        Some("trust-anchor") => cmd_trust_anchor(&args[1..]),
        Some("set") => cmd_set(&args[1..]),
        Some("import-env") => cmd_import_env(&args[1..]),
        Some("list") => cmd_list(&args[1..]),
        Some("capture") => cmd_capture(&args[1..]),
        Some("resolve") => cmd_resolve(&args[1..]),
        Some("approve") => cmd_approve(&args[1..]),
        Some("keygen-recipient") => cmd_keygen_recipient(&args[1..]),
        Some("add-recipient") => cmd_add_recipient(&args[1..]),
        Some("remove-recipient") => cmd_remove_recipient(&args[1..]),
        Some("decrypt-recipient") => cmd_decrypt_recipient(&args[1..]),
        Some("rekey") => cmd_rekey(&args[1..]),
        Some("audit-verify") => cmd_audit_verify(&args[1..]),
        Some(other) => bail!("unknown `alex-vault` subcommand `{other}` (run `alex-vault --help`)"),
    }
}

fn print_help() {
    println!(
        "alex-vault {} — Sovereign Post-Quantum Secret Vault (suite: {SUITE_V1})\n\n\
         USAGE:\n  \
           alex-vault keygen-passphrase                                       Generate unbiased ~184-bit OsRng passphrase\n  \
           alex-vault keygen-device-key --out PATH [--vault-dir DIR] [--force]\n  \
                                                                              Generate 32-byte OsRng device key atomically (0600, never printed)\n  \
           alex-vault verify-pqc                                              Run live FIPS 203/204/205/197/202 + SP 800-56C self-test\n  \
           alex-vault init [--dir PATH] --out-passphrase-file PATH [--fast-kdf]\n  \
                                                                              Init new PQ vault (generates ~184-bit passphrase to 0600 file;\n  \
                                                                              never prints passphrase to stdout/stderr; user-supplied requires device factor)\n  \
           alex-vault status [--dir PATH]                                     Inspect vault suite, epoch, counter, recipients & count\n  \
           alex-vault trust-anchor [--dir PATH] [--out PATH]                  Export box TrustAnchor (vault_id, signing_pks_hash, min_counter)\n  \
           alex-vault set <ns>/<key> [--group G] [--dest HOST]                Seal secret from stdin (or --value-env VAR)\n  \
           alex-vault import-env <ns> [--group G]                             One-paste .env importer from stdin (returns refs + hosts)\n  \
           alex-vault list                                                    List masked secret refs, groups & bound hosts\n  \
           alex-vault capture [--group G] [--source NAME]                     Scan stdin, capture secrets, print rewritten text\n  \
           alex-vault scrub                                                   Redact detected secrets from stdin (no unlock needed)\n  \
           alex-vault resolve <ref> --dest <HOST>                             Destination-bound secret resolution (fail-closed)\n  \
           alex-vault approve <ref> --dest <HOST> [--ref ID]                  Approve & AAD-lock host binding in Merkle manifest\n  \
           alex-vault keygen-recipient <LABEL> [--out-pub P] [--out-sec P]    Generate box Hybrid KEM identity (groups granted by owner)\n  \
           alex-vault add-recipient <PUBKEY_JSON> --groups <g1,g2>            Owner-grant least-privilege groups to recipient (no `*`)\n  \
           alex-vault remove-recipient <KEY_ID>                               Remove recipient from future writes (run `rekey` to revoke DEKs)\n  \
           alex-vault decrypt-recipient <ref> --pub-key P --sec-key P --trust-anchor P [--box-state-file P]\n  \
                                                                              Box-side PQ decapsulation with persistent monotonic counter state (S6)\n  \
           alex-vault rekey --out-passphrase-file PATH [--keep-passphrase] [--keep-signing-keys]\n  \
                                                                              Rotate KEM, signing keys, passphrase (0600 file) & readable DEKs (L3/B5)\n  \
           alex-vault audit-verify [--checkpoint]                             Verify SHA3-512 + ML-DSA-87 chain across signing rotations\n\n\
         AUTH & ROLLBACK ANCHOR:\n  \
           Passphrase: $ALEX_VAULT_PASSPHRASE or --passphrase-file <PATH>.\n  \
           External device factor (non-file static secret >= 16 bytes, MUST reside outside vault dir — S5;\n  \
           required for user-chosen passphrases):\n  \
             $ALEX_VAULT_DEVICE_KEY or --device-key-file <PATH>.\n  \
           External rollback anchor (stored outside vault dir; fails closed if missing or env unset — B4/S4):\n  \
             --counter-anchor-file / --anchor-file <PATH> / $ALEX_VAULT_COUNTER_ANCHOR (disaster recovery: --accept-missing-anchor).",
        env!("CARGO_PKG_VERSION")
    );
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn resolve_dir(args: &[String]) -> PathBuf {
    flag_val(args, "--dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_vault_dir)
}

fn resolve_anchor_override(args: &[String]) -> Option<PathBuf> {
    if let Some(p) = flag_val(args, "--counter-anchor-file")
        .or_else(|| flag_val(args, "--anchor-file"))
    {
        return Some(PathBuf::from(p));
    }
    std::env::var("ALEX_VAULT_COUNTER_ANCHOR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
}

fn resolve_open_options(args: &[String]) -> VaultOpenOptions {
    VaultOpenOptions {
        counter_anchor_path: resolve_anchor_override(args),
        accept_missing_anchor: has_flag(args, "--accept-missing-anchor"),
    }
}

fn read_passphrase_opt(args: &[String]) -> Result<Option<Zeroizing<String>>> {
    if let Some(p) = flag_val(args, "--passphrase-file") {
        let s = std::fs::read_to_string(&p)
            .with_context(|| format!("reading passphrase file {p}"))?;
        let trimmed = s.trim_end_matches(&['\r', '\n'][..]).to_string();
        if trimmed.is_empty() {
            bail!("passphrase file {p} is empty");
        }
        return Ok(Some(Zeroizing::new(trimmed)));
    }
    if let Ok(v) = std::env::var("ALEX_VAULT_PASSPHRASE")
        && !v.is_empty()
    {
        return Ok(Some(Zeroizing::new(v)));
    }
    Ok(None)
}

fn read_passphrase(args: &[String]) -> Result<Zeroizing<String>> {
    read_passphrase_opt(args)?.context(
        "missing vault passphrase: set ALEX_VAULT_PASSPHRASE or pass --passphrase-file <PATH>",
    )
}

fn read_device_factor(args: &[String], vault_dir: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if let Some(p) = flag_val(args, "--device-key-file") {
        // S5: Reject any device key path co-located inside (or equal to) the vault directory BEFORE opening/mutating!
        let b = load_device_key_file(vault_dir, Path::new(&p))?;
        return Ok(Some(b));
    }
    if let Ok(v) = std::env::var("ALEX_VAULT_DEVICE_KEY")
        && !v.is_empty()
    {
        if v.len() < 16 {
            bail!("ALEX_VAULT_DEVICE_KEY must be at least 16 bytes");
        }
        return Ok(Some(Zeroizing::new(v.into_bytes())));
    }
    Ok(None)
}

fn read_stdin_or_arg(args: &[String]) -> Result<String> {
    if let Some(v) = flag_val(args, "--text") {
        return Ok(v);
    }
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

fn open_vault(args: &[String]) -> Result<UnlockedVault> {
    let dir = resolve_dir(args);
    let df = read_device_factor(args, &dir)?;
    let pass = read_passphrase(args)?;
    let opts = resolve_open_options(args);
    Ok(UnlockedVault::open_with_options(
        &dir,
        &pass,
        df.as_deref().map(Vec::as_slice),
        opts,
    )?)
}

fn cmd_keygen_device_key(args: &[String]) -> Result<()> {
    let out_path = flag_val(args, "--out")
        .context("usage: alex-vault keygen-device-key --out <PATH> [--vault-dir <DIR>] [--force]")?;
    let vault_dir = flag_val(args, "--vault-dir")
        .or_else(|| flag_val(args, "--dir"))
        .map(PathBuf::from);
    let force = has_flag(args, "--force");

    // S7: Generates 32 OsRng bytes into Zeroizing buffer, writes atomically (0600),
    // refuses overwrite without --force, refuses placement inside --vault-dir,
    // and NEVER prints raw key bytes (or encodings thereof) to stdout/stderr!
    generate_device_key_file(Path::new(&out_path), vault_dir.as_deref(), force)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "generated": true,
            "path": out_path,
            "bytes": 32,
            "mode": "0600"
        }))?
    );
    Ok(())
}

fn cmd_init(args: &[String]) -> Result<()> {
    let dir = resolve_dir(args);
    let df = read_device_factor(args, &dir)?;
    let user_pass = read_passphrase_opt(args)?;
    let calibrate = !has_flag(args, "--fast-kdf");
    let anchor_override = resolve_anchor_override(args);

    // S1: When generating a passphrase, --out-passphrase-file is REQUIRED (outside vault dir,
    // atomic 0600 write; NEVER print generated_passphrase to stdout or stderr!).
    let out_pass_file = if user_pass.is_none() {
        let p = flag_val(args, "--out-passphrase-file").context(
            "--out-passphrase-file <PATH> is required when init generates a passphrase (passphrases are written atomically 0600 and never printed to stdout/stderr)",
        )?;
        ensure_path_outside_vault_dir(&dir, std::path::Path::new(&p), "passphrase output file")?;
        Some(p)
    } else {
        None
    };

    let (vault, generated_pass) = if let Some(pass) = user_pass {
        // B3: User-supplied passphrase requires a mandatory external device factor!
        let v = UnlockedVault::init_with_user_passphrase(
            &dir,
            &pass,
            df.as_deref().map(Vec::as_slice),
            calibrate,
            anchor_override,
        )?;
        (v, None)
    } else {
        // B3 default: auto-generate unbiased ~184-bit CSPRNG passphrase via OsRng!
        let (v, p) = UnlockedVault::init_generated(
            &dir,
            df.as_deref().map(Vec::as_slice),
            calibrate,
            anchor_override,
        )?;
        (v, Some(p))
    };

    let mut out = json!({
        "initialized": true,
        "dir": dir.display().to_string(),
        "vault_id": vault.vault_id(),
        "suite": vault.suite(),
        "epoch": vault.epoch(),
        "counter": vault.counter(),
        "anchor_path": vault.anchor_path().display().to_string(),
        "device_factor_bound": vault.device_factor_bound(),
        "kdf": vault.kdf(),
        "recipients": vault.recipients().len(),
        "trust_anchor": vault.trust_anchor(),
    });
    if let (Some(gen_pass), Some(out_file)) = (generated_pass, out_pass_file) {
        let out_path = std::path::Path::new(&out_file);
        if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut payload = Zeroizing::new(gen_pass.as_bytes().to_vec());
        payload.push(b'\n');
        write_private_atomic(out_path, &payload)?;
        out["passphrase_file"] = json!(out_file);
    }
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn cmd_status(args: &[String]) -> Result<()> {
    let dir = resolve_dir(args);
    let path = UnlockedVault::vault_path(&dir);
    if !path.exists() {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "initialized": false,
                "dir": dir.display().to_string(),
                "suite": SUITE_V1,
            }))?
        );
        return Ok(());
    }
    let raw = std::fs::read_to_string(&path)?;
    let file: alex_vault::store::VaultFile = serde_json::from_str(&raw)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "initialized": true,
            "dir": dir.display().to_string(),
            "vault_id": file.vault_id,
            "suite": file.suite,
            "epoch": file.epoch,
            "counter": file.counter,
            "device_factor_bound": file.device_factor_bound,
            "signing_pks_hash": file.signing_pks.canonical_hash_hex(),
            "kdf": file.kdf,
            "recipients": file.recipients.iter().map(|r| json!({
                "key_id": r.key_id,
                "label": r.label,
                "epoch": r.epoch,
                "allowed_groups": r.allowed_groups
            })).collect::<Vec<_>>(),
            "entry_count": file.entries.len(),
        }))?
    );
    Ok(())
}

fn cmd_trust_anchor(args: &[String]) -> Result<()> {
    let vault = open_vault(args)?;
    let anchor = vault.trust_anchor();
    let encoded = serde_json::to_string_pretty(&anchor)?;
    if let Some(out_path) = flag_val(args, "--out") {
        write_private_atomic(std::path::Path::new(&out_path), encoded.as_bytes())?;
    }
    println!("{encoded}");
    Ok(())
}

fn cmd_set(args: &[String]) -> Result<()> {
    let target = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .context("usage: alex-vault set <namespace>/<key> [--group G] [--dest HOST]")?;
    let (ns, key) = target
        .split_once('/')
        .context("target must be <namespace>/<key>")?;
    let dest = flag_val(args, "--dest");
    let group = flag_val(args, "--group");
    let kind = flag_val(args, "--kind").unwrap_or_else(|| "secret".into());

    let value = if let Some(var) = flag_val(args, "--value-env") {
        Zeroizing::new(std::env::var(&var).with_context(|| format!("env var {var} not set"))?)
    } else {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        Zeroizing::new(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
    };
    if value.is_empty() {
        bail!("secret value is empty (pipe value via stdin or --value-env VAR)");
    }

    let mut vault = open_vault(args)?;
    let meta = vault.set(ns, key, &value, dest.as_deref(), &kind, group.as_deref())?;
    println!("{}", serde_json::to_string_pretty(&meta)?);
    Ok(())
}

fn cmd_import_env(args: &[String]) -> Result<()> {
    let ns = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .context("usage: alex-vault import-env <namespace> [--group G]")?;
    let group = flag_val(args, "--group");
    let mut env_text = String::new();
    std::io::stdin().read_to_string(&mut env_text)?;
    let mut vault = open_vault(args)?;
    let res = vault.import_env(ns, &env_text, group.as_deref())?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

fn cmd_list(args: &[String]) -> Result<()> {
    let vault = open_vault(args)?;
    println!("{}", serde_json::to_string_pretty(&vault.list())?);
    Ok(())
}

fn cmd_capture(args: &[String]) -> Result<()> {
    let source = flag_val(args, "--source").unwrap_or_else(|| "cli".into());
    let group = flag_val(args, "--group").unwrap_or_else(|| "captured".into());
    let text = read_stdin_or_arg(args)?;
    let mut vault = open_vault(args)?;
    let res = vault.capture(&text, &source, &group)?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

fn cmd_resolve(args: &[String]) -> Result<()> {
    let reference = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .context("usage: alex-vault resolve <ref> --dest <HOST>")?;
    let dest = flag_val(args, "--dest").context("--dest <HOST> is required")?;
    let vault = open_vault(args)?;
    match vault.resolve(reference, &dest)? {
        ResolveOutcome::Resolved(val) => {
            println!("{}", val.as_str());
            Ok(())
        }
        ResolveOutcome::NeedsApproval {
            reference,
            proposed_dest,
        } => {
            eprintln!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "kind": "needs_approval",
                    "reference": reference,
                    "proposed_dest": proposed_dest
                }))?
            );
            std::process::exit(2);
        }
        ResolveOutcome::BindingViolation {
            reference,
            declared_dest,
            bound_dest,
        } => {
            eprintln!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "kind": "binding_violation",
                    "reference": reference,
                    "declared_dest": declared_dest,
                    "bound_dest": bound_dest
                }))?
            );
            std::process::exit(3);
        }
    }
}

fn cmd_approve(args: &[String]) -> Result<()> {
    let reference = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .context("usage: alex-vault approve <ref> --dest <HOST>")?;
    let dest = flag_val(args, "--dest").context("--dest <HOST> is required")?;
    let approval_ref = flag_val(args, "--ref").unwrap_or_else(|| "operator-cli".into());
    let mut vault = open_vault(args)?;
    let meta = vault.approve(reference, &dest, &approval_ref)?;
    println!("{}", serde_json::to_string_pretty(&meta)?);
    Ok(())
}

fn cmd_keygen_recipient(args: &[String]) -> Result<()> {
    let label = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .context("usage: alex-vault keygen-recipient <LABEL> [--out-pub PATH] [--out-sec PATH]")?;
    // B2: Boxes generate keypairs with EMPTY allowed_groups; the vault owner explicitly grants
    // groups via `alex-vault add-recipient <PUB> --groups g1,g2`!
    let (pk, sk) = generate_hybrid_kem_keypair(label, 1, Vec::new())?;
    if let Some(p) = flag_val(args, "--out-pub") {
        std::fs::write(&p, serde_json::to_vec_pretty(&pk)?)?;
    }
    if let Some(s) = flag_val(args, "--out-sec") {
        let bytes = Zeroizing::new(serde_json::to_vec_pretty(&sk.to_bundle())?);
        write_private_atomic(std::path::Path::new(&s), &bytes)?;
    }
    println!("{}", serde_json::to_string_pretty(&pk)?);
    Ok(())
}

fn cmd_add_recipient(args: &[String]) -> Result<()> {
    let pub_path = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .context("usage: alex-vault add-recipient <PUBKEY_JSON_PATH> --groups <g1,g2>")?;
    let granted_groups: Vec<String> = flag_val(args, "--groups")
        .context("--groups <g1,g2> is required and owner-specified (B2/L5)")?
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if granted_groups.is_empty() {
        bail!("--groups must specify at least one explicit non-wildcard access group");
    }
    let pk: RecipientPublicKey = serde_json::from_str(&std::fs::read_to_string(pub_path)?)?;
    let mut vault = open_vault(args)?;
    let wrapped = vault.add_recipient(pk.clone(), granted_groups.clone())?;
    let stored_groups = vault
        .recipients()
        .iter()
        .find(|r| r.key_id == pk.key_id)
        .map(|r| r.allowed_groups.clone())
        .unwrap_or(granted_groups);
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "added": true,
            "key_id": pk.key_id,
            "label": pk.label,
            "granted_groups": stored_groups,
            "wrapped_entries": wrapped
        }))?
    );
    Ok(())
}

fn cmd_remove_recipient(args: &[String]) -> Result<()> {
    let key_id = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .context("usage: alex-vault remove-recipient <KEY_ID>")?;
    let mut vault = open_vault(args)?;
    let removed = vault.remove_recipient(key_id)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "removed": removed,
            "key_id": key_id,
            "rekey_required_to_revoke_existing_deks": removed
        }))?
    );
    Ok(())
}

fn cmd_decrypt_recipient(args: &[String]) -> Result<()> {
    let reference = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .context("usage: alex-vault decrypt-recipient <ref> --pub-key <PATH> --sec-key <PATH> --trust-anchor <PATH> [--vault-file <PATH> | --dir <DIR>] [--box-state-file <PATH>]")?;
    let pub_path = flag_val(args, "--pub-key").context("--pub-key <PATH> is required")?;
    let sec_path = flag_val(args, "--sec-key").context("--sec-key <PATH> is required")?;
    let anchor_path =
        flag_val(args, "--trust-anchor").context("--trust-anchor <PATH> is required")?;

    let vault_file_path = if let Some(vf) = flag_val(args, "--vault-file") {
        PathBuf::from(vf)
    } else {
        UnlockedVault::vault_path(&resolve_dir(args))
    };
    let vault_dir_guard = flag_val(args, "--dir")
        .map(PathBuf::from)
        .or_else(|| {
            vault_file_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
        });
    let state_file = flag_val(args, "--box-state-file")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("ALEX_VAULT_BOX_STATE_FILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        });

    let file: VaultFile = serde_json::from_str(
        &std::fs::read_to_string(&vault_file_path)
            .with_context(|| format!("reading vault file {}", vault_file_path.display()))?,
    )?;
    let recipient_pub: RecipientPublicKey = serde_json::from_str(
        &std::fs::read_to_string(&pub_path)
            .with_context(|| format!("reading recipient public key {pub_path}"))?,
    )?;
    let sec_raw = Zeroizing::new(
        std::fs::read_to_string(&sec_path)
            .with_context(|| format!("reading recipient secret key {sec_path}"))?,
    );
    let sec_bundle: HybridKemSecretBundle = serde_json::from_str(&sec_raw)?;
    let recipient_sec = HybridKemSecretKey::from_bundle(&sec_bundle)?;
    let anchor: TrustAnchor = serde_json::from_str(
        &std::fs::read_to_string(&anchor_path)
            .with_context(|| format!("reading trust anchor {anchor_path}"))?,
    )?;

    let plaintext = UnlockedVault::decrypt_as_recipient_with_options(
        &file,
        reference,
        &recipient_pub,
        &recipient_sec,
        &anchor,
        BoxDecryptOptions {
            state_file,
            vault_dir: vault_dir_guard,
        },
    )?;
    println!("{}", plaintext.as_str());
    Ok(())
}

fn cmd_rekey(args: &[String]) -> Result<()> {
    let dir = resolve_dir(args);
    let old_df = read_device_factor(args, &dir)?;
    let old_pass = read_passphrase(args)?;
    let opts = resolve_open_options(args);

    let keep_pass = has_flag(args, "--keep-passphrase");
    let explicit_new_pass = if let Some(p) = flag_val(args, "--new-passphrase-file") {
        Some(Zeroizing::new(
            std::fs::read_to_string(&p)?
                .trim_end_matches(&['\r', '\n'][..])
                .to_string(),
        ))
    } else if let Ok(v) = std::env::var("ALEX_VAULT_NEW_PASSPHRASE")
        && !v.is_empty()
    {
        Some(Zeroizing::new(v))
    } else {
        None
    };

    if keep_pass && explicit_new_pass.is_some() {
        bail!("cannot combine --keep-passphrase with --new-passphrase-file / ALEX_VAULT_NEW_PASSPHRASE");
    }

    // S1: When rekey generates a new passphrase, --out-passphrase-file is REQUIRED BEFORE mutating
    // the vault (outside vault dir, atomic 0600 write; NEVER print passphrase to stdout/stderr!).
    let out_pass_file = if !keep_pass && explicit_new_pass.is_none() {
        let p = flag_val(args, "--out-passphrase-file").context(
            "--out-passphrase-file <PATH> is required when rekey generates a new passphrase (pass --keep-passphrase to retain current passphrase; passphrases are never printed to stdout/stderr)",
        )?;
        ensure_path_outside_vault_dir(&dir, std::path::Path::new(&p), "passphrase output file")?;
        Some(p)
    } else {
        None
    };

    let new_df = if has_flag(args, "--clear-device-factor") {
        None
    } else if let Some(p) = flag_val(args, "--new-device-key-file") {
        // S5: Reject new device key co-located inside (or equal to) the vault directory BEFORE mutating!
        let b = load_device_key_file(&dir, Path::new(&p))?;
        Some(b)
    } else {
        old_df.clone()
    };

    let kdf = if has_flag(args, "--fast-kdf") {
        KdfParams::floor()
    } else {
        KdfParams::calibrate(250)?
    };
    // B5: Rotate signing keys BY DEFAULT; `--keep-signing-keys` is explicit opt-out!
    let rotate_sig = !has_flag(args, "--keep-signing-keys");

    let mut vault =
        UnlockedVault::open_with_options(&dir, &old_pass, old_df.as_deref().map(Vec::as_slice), opts)?;

    let mode = if keep_pass {
        RekeyPassphrase::KeepCurrent {
            current_passphrase: &old_pass,
            current_device_factor: old_df.as_deref().map(Vec::as_slice),
        }
    } else if let Some(ref user_new) = explicit_new_pass {
        RekeyPassphrase::UserSupplied(user_new)
    } else {
        RekeyPassphrase::Generate
    };

    let (report, generated_pass) = vault.rekey(
        mode,
        new_df.as_deref().map(Vec::as_slice),
        kdf,
        rotate_sig,
    )?;

    let mut out = json!({
        "rekeyed": true,
        "report": report,
        "kdf": kdf,
        "trust_anchor": vault.trust_anchor(),
    });
    if let (Some(gen_pass), Some(out_file)) = (generated_pass, out_pass_file) {
        let out_path = std::path::Path::new(&out_file);
        if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut payload = Zeroizing::new(gen_pass.as_bytes().to_vec());
        payload.push(b'\n');
        write_private_atomic(out_path, &payload)?;
        out["passphrase_file"] = json!(out_file);
    }
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn cmd_audit_verify(args: &[String]) -> Result<()> {
    let vault = open_vault(args)?;
    let report = vault.verify_audit();
    if has_flag(args, "--checkpoint") && report.valid {
        let cp = vault.checkpoint_audit()?;
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "audit": report, "checkpoint": cp }))?
        );
    } else {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    if !report.valid {
        bail!("audit chain verification failed");
    }
    Ok(())
}
