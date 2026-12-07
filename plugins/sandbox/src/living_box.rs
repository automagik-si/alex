//! Tier 2 — Arca-Compatible Portable Living Box & Bundle Export/Import (RFC 0001 §8).
//!
//! Aligned 1:1 with `automagik-si/arca`:
//! - Strict immutable rootfs (`oci_image_ref` pinned by `@sha256:...`) + writable `/data` split
//!   (`AUTOMAGIK_HOME=/data`, `AUTOMAGIK_WORKSPACE=/data/workspace`).
//! - Portable bundle layout:
//!   `{ manifest.json, data.tar.zst (or data.tar.gz), SHA256SUMS.txt }`
//! - Fail-closed secret-hygiene scanner ensures secrets from `/run/arca-secrets/*`,
//!   `credentials.json`, SSH keys, or `.pem`/`.key` files NEVER leak into exported `/data` volumes.
//! - Fail-closed archive unpacker rejects absolute paths, `..`, device nodes, hardlinks, and
//!   symlinks escaping `/data`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub const LIVING_BOX_SCHEMA_VERSION: &str = "1.0";
pub const LIVING_BOX_FORMAT: &str = "arca-living-box-v1";
/// Default pinned base OCI image reference placeholder (replaced with published Cosign-signed image digest).
pub const DEFAULT_OCI_IMAGE_REF: &str =
    "ghcr.io/automagik-si/alex-box@sha256:0000000000000000000000000000000000000000000000000000000000000000";
/// Fail-closed uncompressed archive extraction cap (2 GiB).
const MAX_IMPORT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BoxTopology {
    Solo,
    Coworker,
    FractalCx,
}

impl BoxTopology {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "solo" => Ok(Self::Solo),
            "coworker" => Ok(Self::Coworker),
            "fractal-cx" | "fractal_cx" | "cx" => Ok(Self::FractalCx),
            other => bail!("unknown topology `{other}` (expected: solo, coworker, fractal-cx)"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BoxLifecycle {
    LivingBox,
    Meeseeks,
}

impl BoxLifecycle {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "living-box" | "living_box" | "permanent" => Ok(Self::LivingBox),
            "meeseeks" | "disposable" => Ok(Self::Meeseeks),
            other => bail!("unknown lifecycle `{other}` (expected: living-box, meeseeks)"),
        }
    }
}

/// Persistent metadata stored at `~/.alex/boxes/<name>/box.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoxMeta {
    pub schema_version: String,
    pub format: String,
    pub name: String,
    pub created_at: String,
    pub oci_image_ref: String,
    pub topology: BoxTopology,
    pub lifecycle: BoxLifecycle,
    pub plugins_locked: bool,
    pub policy_locked: bool,
}

/// Portable Arca Living Box bundle manifest (`manifest.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleManifest {
    pub schema_version: String,
    pub format: String,
    pub box_name: String,
    pub oci_image_ref: String,
    pub created_at: String,
    pub exported_at: String,
    pub data_archive: String,
    pub data_sha256: String,
    pub data_bytes: u64,
    pub topology: BoxTopology,
    pub lifecycle: BoxLifecycle,
    pub arca_env: BTreeMap<String, String>,
}

/// Resolve the local Living Boxes root directory: `$ALEX_BOXES_DIR`, else `$ALEX_HOME/boxes`,
/// else `~/.alex/boxes`.
pub fn boxes_root_dir() -> Result<PathBuf> {
    if let Some(d) = std::env::var_os("ALEX_BOXES_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(d));
    }
    if let Some(h) = std::env::var_os("ALEX_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(h).join("boxes"));
    }
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow!("HOME is not set; set ALEX_BOXES_DIR or ALEX_HOME"))?;
    Ok(PathBuf::from(home).join(".alex").join("boxes"))
}

/// Validate a Living Box name (`[a-z0-9][a-z0-9_-]{0,47}`).
pub fn validate_box_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 48 {
        bail!("invalid box name `{name}` (length must be 1..=48)");
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        bail!("invalid box name `{name}` (must start with lowercase letter or digit)");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        bail!("invalid box name `{name}` (allowed: lowercase letters, digits, '-' and '_')");
    }
    Ok(())
}

/// Validate an immutable pinned OCI image reference (`<repo>@sha256:<64-lowercase-hex>`).
pub fn validate_pinned_oci_ref(oci_ref: &str) -> Result<()> {
    let Some((repo, digest)) = oci_ref.split_once("@sha256:") else {
        bail!(
            "OCI image ref `{oci_ref}` must be pinned by digest (`<image>@sha256:<64-hex>`, matching Arca immutable rootfs contract)"
        );
    };
    if repo.trim().is_empty() || repo.contains(char::is_whitespace) {
        bail!("invalid OCI image repository in `{oci_ref}`");
    }
    if digest.len() != 64 || !digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        bail!("OCI image digest in `{oci_ref}` must be 64 lowercase hex characters");
    }
    Ok(())
}

pub fn box_dir_in(root: &Path, name: &str) -> Result<PathBuf> {
    validate_box_name(name)?;
    Ok(root.join(name))
}

/// Build the canonical Arca environment map for a Living Box (matching `arca-workspace-dsh.service`).
pub fn arca_env_for_meta(meta: &BoxMeta) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("AUTOMAGIK_HOME".into(), "/data".into());
    env.insert("AUTOMAGIK_WORKSPACE".into(), "/data/workspace".into());
    env.insert("ALEX_HOME".into(), "/data".into());
    env.insert(
        "ALEX_PLUGINS_LOCKED".into(),
        if meta.plugins_locked { "1" } else { "0" }.into(),
    );
    env.insert(
        "ALEX_POLICY_LOCKED".into(),
        if meta.policy_locked { "1" } else { "0" }.into(),
    );
    env
}

/// Initialize a new local Living Box at `<root>/<name>/`.
pub fn init_box(
    root: &Path,
    name: &str,
    oci_image_ref: &str,
    topology: BoxTopology,
    lifecycle: BoxLifecycle,
    plugins_locked: Option<bool>,
    policy_locked: Option<bool>,
) -> Result<BoxMeta> {
    validate_box_name(name)?;
    validate_pinned_oci_ref(oci_image_ref)?;
    let dir = root.join(name);
    if dir.exists() {
        bail!("Living Box `{name}` already exists at {}", dir.display());
    }

    let default_locked = topology == BoxTopology::FractalCx;
    let meta = BoxMeta {
        schema_version: LIVING_BOX_SCHEMA_VERSION.into(),
        format: LIVING_BOX_FORMAT.into(),
        name: name.to_string(),
        created_at: utc_now_rfc3339(),
        oci_image_ref: oci_image_ref.to_string(),
        topology,
        lifecycle,
        plugins_locked: plugins_locked.unwrap_or(default_locked),
        policy_locked: policy_locked.unwrap_or(default_locked),
    };

    let data_dir = dir.join("data");
    fs::create_dir_all(data_dir.join("workspace"))?;
    fs::create_dir_all(data_dir.join("tasks"))?;
    fs::create_dir_all(data_dir.join("sessions"))?;

    let starter_system = format!(
        "# Alex Living Box: {name}\n\nYou are Alex running inside the `{name}` Living Box.\n\
         Persistent state lives under `/data` (workspace at `/data/workspace`).\n\
         Never copy secrets from `/run/arca-secrets/*` into `/data`.\n"
    );
    write_atomic(&data_dir.join("SYSTEM.md"), starter_system.as_bytes())?;
    write_atomic(
        &dir.join("box.json"),
        serde_json::to_string_pretty(&meta)?.as_bytes(),
    )?;
    Ok(meta)
}

pub fn load_box_meta(root: &Path, name: &str) -> Result<BoxMeta> {
    let dir = box_dir_in(root, name)?;
    let raw = fs::read_to_string(dir.join("box.json"))
        .with_context(|| format!("Living Box `{name}` not found in {}", root.display()))?;
    let meta: BoxMeta = serde_json::from_str(&raw).context("parsing box.json")?;
    Ok(meta)
}

pub fn list_boxes(root: &Path) -> Result<Vec<BoxMeta>> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(root) else {
        return Ok(out);
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let meta_path = p.join("box.json");
        if let Ok(raw) = fs::read_to_string(&meta_path)
            && let Ok(meta) = serde_json::from_str::<BoxMeta>(&raw)
        {
            out.push(meta);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn remove_box(root: &Path, name: &str) -> Result<PathBuf> {
    let dir = box_dir_in(root, name)?;
    if !dir.is_dir() {
        bail!("Living Box `{name}` does not exist at {}", dir.display());
    }
    fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
    Ok(dir)
}

/// Fail-closed secret-hygiene scanner over a Living Box `/data` directory.
/// Refuses to export or import if any prohibited credential file or escaping symlink exists.
pub fn scan_dir_for_prohibited_secrets(data_root: &Path) -> Result<()> {
    let mut violations = Vec::new();
    scan_recursive(data_root, data_root, &mut violations)?;
    if !violations.is_empty() {
        bail!(
            "Living Box secret-hygiene check FAILED (fail-closed): prohibited credential/unsafe entries inside /data:\n  - {}\nRemove secrets from /data (inside Arca, mount secrets strictly under /run/arca-secrets/*).",
            violations.join("\n  - ")
        );
    }
    Ok(())
}

fn scan_recursive(root: &Path, current: &Path, violations: &mut Vec<String>) -> Result<()> {
    let rd = fs::read_dir(current).with_context(|| format!("reading {}", current.display()))?;
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();

    for path in entries {
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("stat {}", path.display()))?;
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");

        if meta.file_type().is_symlink() {
            let target = fs::read_link(&path)?;
            if target.is_absolute()
                || target.components().any(|c| matches!(c, Component::ParentDir))
            {
                violations.push(format!(
                    "{rel} (unsafe symlink target `{}` escapes /data)",
                    target.display()
                ));
            }
            continue;
        }

        if is_prohibited_secret_relpath(&rel) {
            violations.push(format!("{rel} (prohibited credential file/dir)"));
        }

        if meta.is_dir() {
            scan_recursive(root, &path, violations)?;
        }
    }
    Ok(())
}

fn is_prohibited_secret_relpath(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);

    if matches!(
        file_name,
        "credentials.json"
            | ".netrc"
            | ".git-credentials"
            | ".env.secrets"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
    ) {
        return true;
    }
    if lower == "arca-secrets"
        || lower.starts_with("arca-secrets/")
        || lower.contains("/arca-secrets/")
        || lower.ends_with("/arca-secrets")
    {
        return true;
    }
    if file_name.ends_with(".pem") || file_name.ends_with(".key") || file_name.ends_with(".secret")
    {
        return true;
    }
    if lower.contains(".ssh/id_") {
        return true;
    }
    false
}

/// Export a Living Box into a portable Arca bundle directory (`manifest.json`, `data.tar.zst` or
/// `data.tar.gz`, `SHA256SUMS.txt`).
pub fn export_box(
    root: &Path,
    name: &str,
    out_dir: &Path,
    force_gzip: bool,
) -> Result<BundleManifest> {
    let meta = load_box_meta(root, name)?;
    validate_pinned_oci_ref(&meta.oci_image_ref)?;
    let data_dir = root.join(name).join("data");
    if !data_dir.is_dir() {
        bail!("Living Box `{name}` is missing its /data directory at {}", data_dir.display());
    }

    // Fail-closed secret hygiene BEFORE touching the output bundle.
    scan_dir_for_prohibited_secrets(&data_dir)?;

    fs::create_dir_all(out_dir)
        .with_context(|| format!("creating bundle output dir {}", out_dir.display()))?;

    let use_zstd = !force_gzip && has_zstd_cli();
    let archive_name = if use_zstd { "data.tar.zst" } else { "data.tar.gz" };
    let archive_path = out_dir.join(archive_name);

    let archive_bytes = if use_zstd {
        pack_tar_zst(&data_dir)?
    } else {
        pack_tar_gz(&data_dir)?
    };
    write_atomic(&archive_path, &archive_bytes)?;

    let data_sha256 = sha256_hex(&archive_bytes);
    let manifest = BundleManifest {
        schema_version: LIVING_BOX_SCHEMA_VERSION.into(),
        format: LIVING_BOX_FORMAT.into(),
        box_name: meta.name.clone(),
        oci_image_ref: meta.oci_image_ref.clone(),
        created_at: meta.created_at.clone(),
        exported_at: utc_now_rfc3339(),
        data_archive: archive_name.into(),
        data_sha256,
        data_bytes: archive_bytes.len() as u64,
        topology: meta.topology,
        lifecycle: meta.lifecycle,
        arca_env: arca_env_for_meta(&meta),
    };

    let manifest_bytes = format!("{}\n", serde_json::to_string_pretty(&manifest)?).into_bytes();
    write_atomic(&out_dir.join("manifest.json"), &manifest_bytes)?;

    let manifest_sha = sha256_hex(&manifest_bytes);
    let sums = format!(
        "{}  {}\n{}  manifest.json\n",
        manifest.data_sha256, manifest.data_archive, manifest_sha
    );
    write_atomic(&out_dir.join("SHA256SUMS.txt"), sums.as_bytes())?;

    Ok(manifest)
}

/// Verify an exported Arca Living Box bundle (`SHA256SUMS.txt` + `manifest.json` + OCI digest pin).
pub fn verify_bundle(bundle_dir: &Path) -> Result<BundleManifest> {
    let manifest_path = bundle_dir.join("manifest.json");
    let sums_path = bundle_dir.join("SHA256SUMS.txt");

    let manifest_bytes = fs::read(&manifest_path)
        .with_context(|| format!("missing manifest.json in {}", bundle_dir.display()))?;
    let sums_text = fs::read_to_string(&sums_path)
        .with_context(|| format!("missing SHA256SUMS.txt in {}", bundle_dir.display()))?;

    let manifest: BundleManifest =
        serde_json::from_slice(&manifest_bytes).context("parsing bundle manifest.json")?;
    if manifest.format != LIVING_BOX_FORMAT {
        bail!(
            "unsupported bundle format `{}` (expected `{LIVING_BOX_FORMAT}`)",
            manifest.format
        );
    }
    if manifest.schema_version != LIVING_BOX_SCHEMA_VERSION {
        bail!(
            "unsupported bundle schema_version `{}` (expected `{LIVING_BOX_SCHEMA_VERSION}`)",
            manifest.schema_version
        );
    }
    validate_box_name(&manifest.box_name)?;
    validate_pinned_oci_ref(&manifest.oci_image_ref)?;

    if !matches!(manifest.data_archive.as_str(), "data.tar.zst" | "data.tar.gz") {
        bail!(
            "unsupported bundle data_archive `{}` (expected data.tar.zst or data.tar.gz)",
            manifest.data_archive
        );
    }

    let expected_manifest_sha = lookup_sum(&sums_text, "manifest.json")
        .ok_or_else(|| anyhow!("manifest.json entry missing from SHA256SUMS.txt"))?;
    let actual_manifest_sha = sha256_hex(&manifest_bytes);
    if actual_manifest_sha != expected_manifest_sha {
        bail!(
            "SHA-256 mismatch for manifest.json: expected {expected_manifest_sha}, got {actual_manifest_sha}"
        );
    }

    let archive_path = bundle_dir.join(&manifest.data_archive);
    let archive_bytes = fs::read(&archive_path)
        .with_context(|| format!("missing {} in {}", manifest.data_archive, bundle_dir.display()))?;
    let actual_data_sha = sha256_hex(&archive_bytes);
    let expected_sum_data_sha = lookup_sum(&sums_text, &manifest.data_archive)
        .ok_or_else(|| anyhow!("{} entry missing from SHA256SUMS.txt", manifest.data_archive))?;

    if actual_data_sha != expected_sum_data_sha || actual_data_sha != manifest.data_sha256 {
        bail!(
            "SHA-256 mismatch for {}: sums={expected_sum_data_sha} manifest={} actual={actual_data_sha}",
            manifest.data_archive,
            manifest.data_sha256
        );
    }
    if archive_bytes.len() as u64 != manifest.data_bytes {
        bail!(
            "byte length mismatch for {}: manifest={} actual={}",
            manifest.data_archive,
            manifest.data_bytes,
            archive_bytes.len()
        );
    }

    Ok(manifest)
}

/// Fail-closed verified import of an Arca Living Box bundle into `<root>/<target_name>/`.
pub fn import_box(
    root: &Path,
    bundle_dir: &Path,
    rename_to: Option<&str>,
    force: bool,
) -> Result<BoxMeta> {
    let manifest = verify_bundle(bundle_dir)?;
    let target_name = rename_to.unwrap_or(&manifest.box_name);
    validate_box_name(target_name)?;

    fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
    let dst_dir = root.join(target_name);
    if dst_dir.exists() && !force {
        bail!(
            "Living Box `{target_name}` already exists at {} (pass --force to overwrite)",
            dst_dir.display()
        );
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = root.join(format!(".import.tmp.{}.{seq}", std::process::id()));
    let stage_data = stage_dir.join("data");
    fs::create_dir_all(&stage_data)?;

    let import_res = (|| -> Result<BoxMeta> {
        let archive_path = bundle_dir.join(&manifest.data_archive);
        if manifest.data_archive.ends_with(".zst") {
            unpack_tar_zst_safe(&archive_path, &stage_data)?;
        } else {
            unpack_tar_gz_safe(&archive_path, &stage_data)?;
        }

        // Re-verify secret hygiene on the unpacked `/data` tree!
        scan_dir_for_prohibited_secrets(&stage_data)?;

        let plugins_locked = manifest
            .arca_env
            .get("ALEX_PLUGINS_LOCKED")
            .map(|v| v == "1")
            .unwrap_or(manifest.topology == BoxTopology::FractalCx);
        let policy_locked = manifest
            .arca_env
            .get("ALEX_POLICY_LOCKED")
            .map(|v| v == "1")
            .unwrap_or(manifest.topology == BoxTopology::FractalCx);

        let meta = BoxMeta {
            schema_version: LIVING_BOX_SCHEMA_VERSION.into(),
            format: LIVING_BOX_FORMAT.into(),
            name: target_name.to_string(),
            created_at: manifest.created_at.clone(),
            oci_image_ref: manifest.oci_image_ref.clone(),
            topology: manifest.topology,
            lifecycle: manifest.lifecycle,
            plugins_locked,
            policy_locked,
        };
        write_atomic(
            &stage_dir.join("box.json"),
            serde_json::to_string_pretty(&meta)?.as_bytes(),
        )?;

        if dst_dir.exists() && force {
            fs::remove_dir_all(&dst_dir)?;
        }
        fs::rename(&stage_dir, &dst_dir)?;
        Ok(meta)
    })();

    if import_res.is_err() {
        let _ = fs::remove_dir_all(&stage_dir);
    }
    import_res
}

pub fn has_zstd_cli() -> bool {
    Command::new("zstd")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn write_deterministic_tar<W: Write>(data_dir: &Path, writer: W) -> Result<W> {
    let mut builder = tar::Builder::new(writer);
    builder.follow_symlinks(false);
    append_dir_sorted(&mut builder, data_dir, data_dir)?;
    builder.into_inner().context("finalizing tar stream")
}

fn append_dir_sorted<W: Write>(
    builder: &mut tar::Builder<W>,
    root: &Path,
    current: &Path,
) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(current)?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();

    for path in entries {
        let rel = path
            .strip_prefix(root)
            .with_context(|| format!("stripping prefix {}", root.display()))?;
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_cksum();
            builder.append_data(&mut header, rel, io::empty())?;
            append_dir_sorted(builder, root, &path)?;
        } else if meta.is_file() {
            let mut f = File::open(&path)?;
            let mut header = tar::Header::new_gnu();
            header.set_size(meta.len());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                header.set_mode(meta.permissions().mode() & 0o777);
            }
            #[cfg(not(unix))]
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_cksum();
            builder.append_data(&mut header, rel, &mut f)?;
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&path)?;
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            builder.append_link(&mut header, rel, &target)?;
        }
    }
    Ok(())
}

fn pack_tar_gz(data_dir: &Path) -> Result<Vec<u8>> {
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let encoder = write_deterministic_tar(data_dir, encoder)?;
    encoder.finish().context("finishing gzip stream")
}

fn pack_tar_zst(data_dir: &Path) -> Result<Vec<u8>> {
    let mut child = Command::new("zstd")
        .args(["-q", "-3", "-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning `zstd` for data.tar.zst compression")?;

    let mut stdin = child.stdin.take().ok_or_else(|| anyhow!("zstd stdin unavailable"))?;
    let (write_res, output) = std::thread::scope(|s| {
        let handle = s.spawn(move || {
            let res = write_deterministic_tar(data_dir, &mut stdin).map(|_| ());
            drop(stdin);
            res
        });
        let output = child.wait_with_output().context("waiting for zstd");
        let write_res = handle
            .join()
            .map_err(|_| anyhow!("tar writer thread panicked"))
            .and_then(|r| r);
        (write_res, output)
    });
    let output = output?;
    write_res?;
    if !output.status.success() {
        bail!(
            "zstd compression failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.stdout)
}

fn unpack_tar_gz_safe(archive_path: &Path, dst_dir: &Path) -> Result<()> {
    let f = File::open(archive_path)?;
    let dec = GzDecoder::new(f);
    unpack_tar_reader_safe(dec, dst_dir)
}

fn unpack_tar_zst_safe(archive_path: &Path, dst_dir: &Path) -> Result<()> {
    if !has_zstd_cli() {
        bail!("bundle uses `data.tar.zst`, but `zstd` binary is not installed on PATH");
    }
    let mut child = Command::new("zstd")
        .args(["-q", "-d", "-c"])
        .arg(archive_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning `zstd -d -c` for data.tar.zst decompression")?;

    let stdout = child.stdout.take().ok_or_else(|| anyhow!("zstd stdout unavailable"))?;
    let unpack_res = unpack_tar_reader_safe(stdout, dst_dir);
    if unpack_res.is_err() {
        let _ = child.kill();
    }
    let status = child.wait_with_output().context("waiting for zstd -d")?;
    unpack_res?;
    if !status.status.success() {
        bail!(
            "zstd decompression failed: {}",
            String::from_utf8_lossy(&status.stderr).trim()
        );
    }
    Ok(())
}

/// Safe streaming tar extractor:
/// - Rejects absolute paths, `..`, prefixes, device nodes, FIFOs, and hardlinks.
/// - Rejects symlinks with absolute or `..` targets.
/// - Enforces total extracted byte budget (`MAX_IMPORT_BYTES`).
fn unpack_tar_reader_safe<R: Read>(reader: R, dst_dir: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(reader);
    let mut total_bytes = 0u64;

    for entry_res in archive.entries().context("reading tar entries")? {
        let mut entry = entry_res.context("reading tar entry")?;
        let rel = entry.path().context("tar entry path")?.into_owned();
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
        {
            bail!("unsafe tar entry path `{}` (fail-closed refusal)", rel.display());
        }

        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if is_prohibited_secret_relpath(&rel_str) {
            bail!("prohibited secret entry `{rel_str}` inside bundle archive (fail-closed refusal)");
        }

        let entry_type = entry.header().entry_type();
        // Reject traversing through any symlinked ancestor component inside dst_dir.
        let mut cursor = dst_dir.to_path_buf();
        if let Some(parent_rel) = rel.parent() {
            for comp in parent_rel.components() {
                if let Component::Normal(part) = comp {
                    cursor.push(part);
                    if let Ok(m) = fs::symlink_metadata(&cursor)
                        && m.file_type().is_symlink()
                    {
                        bail!(
                            "tar entry `{}` traverses symlinked ancestor `{}` (fail-closed refusal)",
                            rel.display(),
                            cursor.display()
                        );
                    }
                }
            }
        }
        let target_path = dst_dir.join(&rel);
        if let Ok(existing) = fs::symlink_metadata(&target_path)
            && existing.file_type().is_symlink()
        {
            bail!(
                "tar entry `{}` attempts to overwrite symlink `{}` (fail-closed refusal)",
                rel.display(),
                rel.display()
            );
        }
        match entry_type {
            tar::EntryType::Directory => {
                fs::create_dir_all(&target_path)?;
            }
            tar::EntryType::Regular => {
                let sz = entry.size();
                total_bytes = total_bytes.saturating_add(sz);
                if total_bytes > MAX_IMPORT_BYTES {
                    bail!("archive exceeds maximum import size ({MAX_IMPORT_BYTES} bytes)");
                }
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut out = File::create(&target_path)?;
                let copied = io::copy(&mut entry, &mut out)?;
                if copied != sz {
                    bail!("short read extracting `{}`", rel.display());
                }
                #[cfg(unix)]
                if let Ok(mode) = entry.header().mode() {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&target_path, fs::Permissions::from_mode(mode & 0o777));
                }
            }
            tar::EntryType::Symlink => {
                let link_target = entry
                    .link_name()
                    .context("reading symlink target")?
                    .ok_or_else(|| anyhow!("symlink entry missing target"))?
                    .into_owned();
                if link_target.is_absolute()
                    || link_target
                        .components()
                        .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
                {
                    bail!(
                        "unsafe symlink `{}` -> `{}` escapes /data (fail-closed refusal)",
                        rel.display(),
                        link_target.display()
                    );
                }
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                #[cfg(unix)]
                std::os::unix::fs::symlink(&link_target, &target_path)?;
            }
            other => {
                bail!(
                    "unsupported tar entry type `{other:?}` for `{}` (fail-closed refusal)",
                    rel.display()
                );
            }
        }
    }
    Ok(())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn lookup_sum(sums_text: &str, filename: &str) -> Option<String> {
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if name == filename && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("invalid file path {}", path.display()))?;
    fs::create_dir_all(parent)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".box.tmp.{}.{seq}", std::process::id()));
    let res = (|| -> Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Civil date from Unix days (Howard Hinnant's algorithm, zero external deps).
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_root(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "alex-sandbox-{tag}-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn living_box_export_verify_and_import_roundtrip_and_tamper_detection() {
        let root = tmp_root("roundtrip");
        let boxes = root.join("boxes");
        let bundle = root.join("bundle");

        let pinned =
            "ghcr.io/automagik-si/alex-box@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let meta = init_box(
            &boxes,
            "cx-customer-42",
            pinned,
            BoxTopology::FractalCx,
            BoxLifecycle::LivingBox,
            None,
            None,
        )
        .unwrap();
        assert!(meta.plugins_locked && meta.policy_locked, "Fractal CX must lock fail-closed");

        fs::write(boxes.join("cx-customer-42/data/workspace/hello.txt"), "hello arca").unwrap();

        let manifest = export_box(&boxes, "cx-customer-42", &bundle, false).unwrap();
        assert_eq!(manifest.format, LIVING_BOX_FORMAT);
        assert_eq!(manifest.arca_env["AUTOMAGIK_HOME"], "/data");
        assert_eq!(manifest.arca_env["ALEX_PLUGINS_LOCKED"], "1");
        assert!(bundle.join("SHA256SUMS.txt").is_file());

        // Verify passes cleanly.
        let verified = verify_bundle(&bundle).unwrap();
        assert_eq!(verified.data_sha256, manifest.data_sha256);

        // Import under a new name restores workspace verbatim.
        let imported = import_box(&boxes, &bundle, Some("cx-restored"), false).unwrap();
        assert_eq!(imported.name, "cx-restored");
        assert!(imported.plugins_locked && imported.policy_locked);
        assert_eq!(
            fs::read_to_string(boxes.join("cx-restored/data/workspace/hello.txt")).unwrap(),
            "hello arca"
        );

        // Tampering with archive fails closed!
        let arch = bundle.join(&manifest.data_archive);
        let mut tampered = fs::read(&arch).unwrap();
        tampered[0] ^= 0xff;
        fs::write(&arch, tampered).unwrap();
        assert!(verify_bundle(&bundle).is_err());
        assert!(import_box(&boxes, &bundle, Some("cx-bad"), false).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn secret_hygiene_blocks_export_when_credentials_exist_in_data() {
        let root = tmp_root("secret-hygiene");
        let boxes = root.join("boxes");
        let bundle = root.join("bundle");

        init_box(
            &boxes,
            "my-box",
            DEFAULT_OCI_IMAGE_REF,
            BoxTopology::Solo,
            BoxLifecycle::LivingBox,
            None,
            None,
        )
        .unwrap();
        fs::write(boxes.join("my-box/data/credentials.json"), r#"{"api_key":"leak"}"#).unwrap();

        let err = export_box(&boxes, "my-box", &bundle, true).unwrap_err();
        assert!(err.to_string().contains("secret-hygiene check FAILED"), "{err:#}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn oci_digest_pinning_and_box_name_validation_fail_closed() {
        assert!(validate_pinned_oci_ref("ghcr.io/automagik-si/alex:latest").is_err());
        assert!(validate_pinned_oci_ref("ghcr.io/automagik-si/alex@sha256:short").is_err());
        assert!(validate_pinned_oci_ref(DEFAULT_OCI_IMAGE_REF).is_ok());

        assert!(validate_box_name("../escape").is_err());
        assert!(validate_box_name("Upper").is_err());
        assert!(validate_box_name("solo-box_01").is_ok());
    }

    #[test]
    fn tar_unpacker_rejects_traversal_and_symlink_ancestor_writes() {
        let root = tmp_root("tar-evil");
        let mut buf = Vec::new();
        {
            let mut b = tar::Builder::new(&mut buf);
            let mut link_hdr = tar::Header::new_gnu();
            link_hdr.set_entry_type(tar::EntryType::Symlink);
            link_hdr.set_size(0);
            b.append_link(&mut link_hdr, "alias", "workspace").unwrap();

            let data = b"pwn";
            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_size(data.len() as u64);
            file_hdr.set_mode(0o644);
            file_hdr.set_cksum();
            b.append_data(&mut file_hdr, "alias/file.txt", &data[..]).unwrap();
            b.finish().unwrap();
        }
        let err = unpack_tar_reader_safe(&buf[..], &root.join("out")).unwrap_err();
        assert!(err.to_string().contains("traverses symlinked ancestor"), "{err:#}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn export_tar_gz_archive_is_bit_for_bit_deterministic() {
        let root = tmp_root("deterministic");
        let boxes = root.join("boxes");
        init_box(
            &boxes,
            "repro",
            DEFAULT_OCI_IMAGE_REF,
            BoxTopology::Solo,
            BoxLifecycle::LivingBox,
            None,
            None,
        )
        .unwrap();
        fs::write(boxes.join("repro/data/workspace/a.txt"), "deterministic").unwrap();

        let m1 = export_box(&boxes, "repro", &root.join("b1"), true).unwrap();
        let m2 = export_box(&boxes, "repro", &root.join("b2"), true).unwrap();
        assert_eq!(m1.data_sha256, m2.data_sha256);

        let _ = fs::remove_dir_all(&root);
    }
}
