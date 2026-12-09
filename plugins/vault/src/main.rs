//! `alex-vault` CLI & Alex Plugin binary (0 B added to `alex` Core).

use alex_vault::crypto::{
    KdfParams, RecipientPublicKey, SUITE_V1, generate_hybrid_kem_keypair, generate_strong_passphrase,
    run_pqc_self_test,
};
use alex_vault::default_vault_dir;
use alex_vault::detect;
use alex_vault::store::{ResolveOutcome, UnlockedVault, write_private_atomic};
use anyhow::{Context, Result, bail};
use serde_json::json;
use std::io::Read;
use std::path::PathBuf;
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
                        "keygen-passphrase", "verify-pqc", "init", "status",
                        "set", "import-env", "list", "capture", "scrub",
                        "resolve", "approve", "keygen-recipient", "add-recipient",
                        "rekey", "audit-verify"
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
        Some("set") => cmd_set(&args[1..]),
        Some("import-env") => cmd_import_env(&args[1..]),
        Some("list") => cmd_list(&args[1..]),
        Some("capture") => cmd_capture(&args[1..]),
        Some("resolve") => cmd_resolve(&args[1..]),
        Some("approve") => cmd_approve(&args[1..]),
        Some("keygen-recipient") => cmd_keygen_recipient(&args[1..]),
        Some("add-recipient") => cmd_add_recipient(&args[1..]),
        Some("rekey") => cmd_rekey(&args[1..]),
        Some("audit-verify") => cmd_audit_verify(&args[1..]),
        Some(other) => bail!("unknown `alex-vault` subcommand `{other}` (run `alex-vault --help`)"),
    }
}

fn print_help() {
    println!(
        "alex-vault {} — Sovereign Post-Quantum Secret Vault (suite: {SUITE_V1})\n\n\
         USAGE:\n  \
           alex-vault keygen-passphrase                           Generate high-entropy OsRng passphrase (L2)\n  \
           alex-vault verify-pqc                                  Run live FIPS 203/204/205/197/202 + SP 800-56C self-test\n  \
           alex-vault init [--dir PATH] [--fast-kdf]              Initialize new sovereign PQ vault\n  \
           alex-vault status [--dir PATH]                         Inspect vault suite, epoch, counter, recipients & count\n  \
           alex-vault set <ns>/<key> [--group G] [--dest HOST]    Seal secret from stdin (or --value-env VAR)\n  \
           alex-vault import-env <ns> [--group G]                 One-paste .env importer from stdin (returns refs + hosts)\n  \
           alex-vault list                                        List masked secret refs, groups & bound hosts\n  \
           alex-vault capture [--group G] [--source NAME]         Scan stdin, capture secrets, print rewritten text\n  \
           alex-vault scrub                                       Redact detected secrets from stdin (no unlock needed)\n  \
           alex-vault resolve <ref> --dest <HOST>                 Destination-bound secret resolution (fail-closed)\n  \
           alex-vault approve <ref> --dest <HOST> [--ref ID]      Approve & AAD-lock host binding in Merkle manifest\n  \
           alex-vault keygen-recipient <LABEL> --groups g1,g2     Generate least-privilege Hybrid KEM recipient keypair\n  \
           alex-vault add-recipient <PUBKEY_JSON_PATH>            Authorize Arca box / recovery PQ recipient\n  \
           alex-vault rekey [--rotate-signing-keys] [--fast-kdf]  Rotate owner KEM keypair, epoch & all DEKs (L3)\n  \
           alex-vault audit-verify [--checkpoint]                 Verify SHA3-512 + ML-DSA-87 audit receipt chain\n\n\
         AUTH:\n  \
           Passphrase: $ALEX_VAULT_PASSPHRASE or --passphrase-file <PATH> (enforces >=90-bit entropy floor).\n  \
           Optional device factor (FIDO2/TPM/SE): $ALEX_VAULT_DEVICE_KEY or --device-key-file <PATH>.",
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

fn read_passphrase(args: &[String]) -> Result<Zeroizing<String>> {
    if let Some(p) = flag_val(args, "--passphrase-file") {
        let s = std::fs::read_to_string(&p)
            .with_context(|| format!("reading passphrase file {p}"))?;
        let trimmed = s.trim_end_matches(&['\r', '\n'][..]).to_string();
        if trimmed.is_empty() {
            bail!("passphrase file {p} is empty");
        }
        return Ok(Zeroizing::new(trimmed));
    }
    if let Ok(v) = std::env::var("ALEX_VAULT_PASSPHRASE")
        && !v.is_empty()
    {
        return Ok(Zeroizing::new(v));
    }
    bail!("missing vault passphrase: set ALEX_VAULT_PASSPHRASE or pass --passphrase-file <PATH>");
}

fn read_device_factor(args: &[String]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if let Some(p) = flag_val(args, "--device-key-file") {
        let b = std::fs::read(&p).with_context(|| format!("reading device key file {p}"))?;
        if b.len() < 16 {
            bail!("device key file {p} must be at least 16 bytes");
        }
        return Ok(Some(Zeroizing::new(b)));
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

fn cmd_init(args: &[String]) -> Result<()> {
    let dir = resolve_dir(args);
    let pass = read_passphrase(args)?;
    let df = read_device_factor(args)?;
    let calibrate = !has_flag(args, "--fast-kdf");
    let vault = UnlockedVault::init(&dir, &pass, df.as_deref().map(Vec::as_slice), calibrate)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "initialized": true,
            "dir": dir.display().to_string(),
            "vault_id": vault.vault_id(),
            "suite": vault.suite(),
            "epoch": vault.epoch(),
            "counter": vault.counter(),
            "device_factor_bound": vault.device_factor_bound(),
            "kdf": vault.kdf(),
            "recipients": vault.recipients().len(),
        }))?
    );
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

fn cmd_set(args: &[String]) -> Result<()> {
    let target = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .context("usage: alex-vault set <namespace>/<key> [--group G] [--dest HOST]")?;
    let (ns, key) = target
        .split_once('/')
        .context("target must be <namespace>/<key>")?;
    let dir = resolve_dir(args);
    let pass = read_passphrase(args)?;
    let df = read_device_factor(args)?;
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

    let mut vault = UnlockedVault::open(&dir, &pass, df.as_deref().map(Vec::as_slice))?;
    let meta = vault.set(ns, key, &value, dest.as_deref(), &kind, group.as_deref())?;
    println!("{}", serde_json::to_string_pretty(&meta)?);
    Ok(())
}

fn cmd_import_env(args: &[String]) -> Result<()> {
    let ns = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .context("usage: alex-vault import-env <namespace> [--group G]")?;
    let dir = resolve_dir(args);
    let pass = read_passphrase(args)?;
    let df = read_device_factor(args)?;
    let group = flag_val(args, "--group");
    let mut env_text = String::new();
    std::io::stdin().read_to_string(&mut env_text)?;
    let mut vault = UnlockedVault::open(&dir, &pass, df.as_deref().map(Vec::as_slice))?;
    let res = vault.import_env(ns, &env_text, group.as_deref())?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

fn cmd_list(args: &[String]) -> Result<()> {
    let dir = resolve_dir(args);
    let pass = read_passphrase(args)?;
    let df = read_device_factor(args)?;
    let vault = UnlockedVault::open(&dir, &pass, df.as_deref().map(Vec::as_slice))?;
    println!("{}", serde_json::to_string_pretty(&vault.list())?);
    Ok(())
}

fn cmd_capture(args: &[String]) -> Result<()> {
    let dir = resolve_dir(args);
    let pass = read_passphrase(args)?;
    let df = read_device_factor(args)?;
    let source = flag_val(args, "--source").unwrap_or_else(|| "cli".into());
    let group = flag_val(args, "--group").unwrap_or_else(|| "captured".into());
    let text = read_stdin_or_arg(args)?;
    let mut vault = UnlockedVault::open(&dir, &pass, df.as_deref().map(Vec::as_slice))?;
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
    let dir = resolve_dir(args);
    let pass = read_passphrase(args)?;
    let df = read_device_factor(args)?;
    let vault = UnlockedVault::open(&dir, &pass, df.as_deref().map(Vec::as_slice))?;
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
    let dir = resolve_dir(args);
    let pass = read_passphrase(args)?;
    let df = read_device_factor(args)?;
    let mut vault = UnlockedVault::open(&dir, &pass, df.as_deref().map(Vec::as_slice))?;
    let meta = vault.approve(reference, &dest, &approval_ref)?;
    println!("{}", serde_json::to_string_pretty(&meta)?);
    Ok(())
}

fn cmd_keygen_recipient(args: &[String]) -> Result<()> {
    let label = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .context("usage: alex-vault keygen-recipient <LABEL> --groups g1,g2 [--out-pub PATH] [--out-sec PATH]")?;
    let groups: Vec<String> = flag_val(args, "--groups")
        .context("--groups <g1,g2> is required (L5 least privilege)")?
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if groups.is_empty() {
        bail!("--groups must list at least one access group");
    }
    let (pk, sk) = generate_hybrid_kem_keypair(label, 1, groups)?;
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
        .context("usage: alex-vault add-recipient <PUBKEY_JSON_PATH>")?;
    let dir = resolve_dir(args);
    let pass = read_passphrase(args)?;
    let df = read_device_factor(args)?;
    let pk: RecipientPublicKey = serde_json::from_str(&std::fs::read_to_string(pub_path)?)?;
    let mut vault = UnlockedVault::open(&dir, &pass, df.as_deref().map(Vec::as_slice))?;
    let wrapped = vault.add_recipient(pk.clone())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "added": true,
            "key_id": pk.key_id,
            "label": pk.label,
            "allowed_groups": pk.allowed_groups,
            "wrapped_entries": wrapped
        }))?
    );
    Ok(())
}

fn cmd_rekey(args: &[String]) -> Result<()> {
    let dir = resolve_dir(args);
    let old_pass = read_passphrase(args)?;
    let old_df = read_device_factor(args)?;
    let new_pass = if let Some(p) = flag_val(args, "--new-passphrase-file") {
        Zeroizing::new(
            std::fs::read_to_string(&p)?
                .trim_end_matches(&['\r', '\n'][..])
                .to_string(),
        )
    } else if let Ok(v) = std::env::var("ALEX_VAULT_NEW_PASSPHRASE")
        && !v.is_empty()
    {
        Zeroizing::new(v)
    } else {
        old_pass.clone()
    };
    let new_df = if let Some(p) = flag_val(args, "--new-device-key-file") {
        Some(Zeroizing::new(std::fs::read(&p)?))
    } else {
        old_df.clone()
    };
    let kdf = if has_flag(args, "--fast-kdf") {
        KdfParams::floor()
    } else {
        KdfParams::calibrate(250)?
    };
    let rotate_sig = has_flag(args, "--rotate-signing-keys");
    let mut vault = UnlockedVault::open(&dir, &old_pass, old_df.as_deref().map(Vec::as_slice))?;
    let count = vault.rekey(
        &new_pass,
        new_df.as_deref().map(Vec::as_slice),
        kdf,
        rotate_sig,
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "rekeyed": true,
            "epoch": vault.epoch(),
            "counter": vault.counter(),
            "entries": count,
            "rotated_kem": true,
            "rotated_signing_keys": rotate_sig,
            "kdf": kdf
        }))?
    );
    Ok(())
}

fn cmd_audit_verify(args: &[String]) -> Result<()> {
    let dir = resolve_dir(args);
    let pass = read_passphrase(args)?;
    let df = read_device_factor(args)?;
    let vault = UnlockedVault::open(&dir, &pass, df.as_deref().map(Vec::as_slice))?;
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
