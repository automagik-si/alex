//! Private bearer token file helper (`0600`, 32 random bytes hex) shared by local control sockets.

use std::io::{Read, Write};
use std::path::Path;

use anyhow::Result;

/// Read an existing bearer token (at least 32 chars) or create a fresh 64-hex-char secret at `path` (mode `0600`).
pub fn load_or_create_token(path: &Path) -> Result<String> {
    if let Ok(t) = std::fs::read_to_string(path) {
        let t = t.trim().to_string();
        if t.len() >= 32 {
            return Ok(t);
        }
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut bytes = [0u8; 32];
    fill_random_bytes(&mut bytes)?;
    let t: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(t.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        f.write_all(t.as_bytes())?;
        f.sync_all()?;
    }
    Ok(t)
}

#[cfg(unix)]
fn fill_random_bytes(buf: &mut [u8]) -> std::io::Result<()> {
    let mut f = std::fs::File::open("/dev/urandom")?;
    f.read_exact(buf)
}

#[cfg(not(unix))]
fn fill_random_bytes(buf: &mut [u8]) -> std::io::Result<()> {
    use sha2::{Digest, Sha256};
    let seed = format!(
        "{:?}-{}-{}",
        std::time::SystemTime::now(),
        std::process::id(),
        buf.len()
    );
    let digest = Sha256::digest(seed.as_bytes());
    buf.copy_from_slice(&digest[..buf.len()]);
    Ok(())
}
