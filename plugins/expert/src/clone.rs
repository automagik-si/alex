//! Copy-on-write shard cloning (`clonefile` on macOS, `FICLONE` on Linux) with fail-closed
//! `NoReflink` error and explicit `--allow-copy` fallback.
//!
//! Zero silent copy fallback: unless `ClonePolicy::AllowCopy` is explicitly requested,
//! filesystems without reflink support return `Err(CloneError::NoReflink)`.

use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Policy governing behavior when CoW reflink is unavailable on the filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClonePolicy {
    /// Fail closed with [`CloneError::NoReflink`] if reflink is unsupported.
    ReflinkOnly,
    /// Explicitly permit falling back to `std::fs::copy` (touched shards) or `hard_link` / copy
    /// (untouched shards), printing exact bytes to copy.
    AllowCopy,
}

/// How a shard file was materialized into the staging directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CloneOutcome {
    Reflinked,
    HardLinked,
    Copied { bytes: u64 },
}

#[derive(Debug, Error)]
pub enum CloneError {
    #[error(
        "reflink clone not supported from `{src}` to `{dst}` ({io_err}); pass `--allow-copy` to permit explicit full copy"
    )]
    NoReflink {
        src: PathBuf,
        dst: PathBuf,
        io_err: std::io::Error,
    },
    #[error("I/O error cloning `{src}` -> `{dst}`: {io_err}")]
    Io {
        src: PathBuf,
        dst: PathBuf,
        io_err: std::io::Error,
    },
    #[error("invalid path for clone: {0}")]
    InvalidPath(String),
}

#[cfg(target_os = "linux")]
const _: () = assert!(libc::FICLONE as u32 == 0x4004_9409);

/// Clone `src` to a brand-new file `dst` using OS copy-on-write reflink ONLY.
///
/// - **macOS:** `libc::clonefile(src, dst, 0)`
/// - **Linux:** `libc::ioctl(dst_fd, libc::FICLONE, src_fd)` (`0x4004_9409`)
/// - **Other platforms / non-reflink filesystems:** returns `Err(CloneError::NoReflink)` and
///   never performs a silent byte copy.
pub fn clone_file(src: &Path, dst: &Path) -> Result<(), CloneError> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let src_c = CString::new(src.as_os_str().as_bytes())
            .map_err(|_| CloneError::InvalidPath(src.display().to_string()))?;
        let dst_c = CString::new(dst.as_os_str().as_bytes())
            .map_err(|_| CloneError::InvalidPath(dst.display().to_string()))?;

        // SAFETY: `src_c` and `dst_c` are valid NUL-terminated C strings.
        let rc = unsafe { libc::clonefile(src_c.as_ptr(), dst_c.as_ptr(), 0) };
        if rc == 0 {
            return Ok(());
        }
        let io_err = std::io::Error::last_os_error();
        if is_no_reflink_errno(io_err.raw_os_error()) {
            return Err(CloneError::NoReflink {
                src: src.to_path_buf(),
                dst: dst.to_path_buf(),
                io_err,
            });
        }
        Err(CloneError::Io {
            src: src.to_path_buf(),
            dst: dst.to_path_buf(),
            io_err,
        })
    }

    #[cfg(target_os = "linux")]
    {
        use std::fs::{File, OpenOptions};
        use std::os::fd::AsRawFd;

        let src_file = File::open(src).map_err(|io_err| CloneError::Io {
            src: src.to_path_buf(),
            dst: dst.to_path_buf(),
            io_err,
        })?;
        let dst_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dst)
            .map_err(|io_err| CloneError::Io {
                src: src.to_path_buf(),
                dst: dst.to_path_buf(),
                io_err,
            })?;

        // SAFETY: `dst_file` and `src_file` are valid open file descriptors; Linux `FICLONE`
        // (`0x4004_9409`) takes `src_fd` as an integer argument.
        let rc = unsafe {
            libc::ioctl(
                dst_file.as_raw_fd(),
                libc::FICLONE,
                src_file.as_raw_fd() as libc::c_int,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let io_err = std::io::Error::last_os_error();
        drop(dst_file);
        let _ = fs::remove_file(dst);
        if is_no_reflink_errno(io_err.raw_os_error()) {
            return Err(CloneError::NoReflink {
                src: src.to_path_buf(),
                dst: dst.to_path_buf(),
                io_err,
            });
        }
        Err(CloneError::Io {
            src: src.to_path_buf(),
            dst: dst.to_path_buf(),
            io_err,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(CloneError::NoReflink {
            src: src.to_path_buf(),
            dst: dst.to_path_buf(),
            io_err: std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "reflink cloning is only supported on Linux (FICLONE) and macOS (clonefile)",
            ),
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_no_reflink_errno(errno: Option<i32>) -> bool {
    matches!(
        errno,
        Some(libc::EOPNOTSUPP) | Some(libc::EXDEV) | Some(libc::ENOSYS) | Some(libc::EINVAL)
    ) || cfg!(target_os = "macos") && matches!(errno, Some(libc::ENOTSUP))
}

/// Stage a **touched** shard (one that will receive `pwrite` updates) from `src` to `dst`.
///
/// Ensures `dst` is owner-writable so subsequent `pwrite` succeeds even if `src` is `0444`.
pub fn stage_touched_shard(
    src: &Path,
    dst: &Path,
    policy: ClonePolicy,
) -> Result<CloneOutcome, CloneError> {
    match clone_file(src, dst) {
        Ok(()) => {
            make_owner_writable(dst).map_err(|io_err| CloneError::Io {
                src: src.to_path_buf(),
                dst: dst.to_path_buf(),
                io_err,
            })?;
            Ok(CloneOutcome::Reflinked)
        }
        Err(err @ CloneError::NoReflink { .. }) => match policy {
            ClonePolicy::ReflinkOnly => Err(err),
            ClonePolicy::AllowCopy => {
                let bytes = fs::metadata(src)
                    .map_err(|io_err| CloneError::Io {
                        src: src.to_path_buf(),
                        dst: dst.to_path_buf(),
                        io_err,
                    })?
                    .len();
                eprintln!(
                    "[alex-expert] reflink unavailable; copying touched shard `{}` ({bytes} bytes) under --allow-copy",
                    src.file_name().and_then(|n| n.to_str()).unwrap_or("shard")
                );
                fs::copy(src, dst).map_err(|io_err| CloneError::Io {
                    src: src.to_path_buf(),
                    dst: dst.to_path_buf(),
                    io_err,
                })?;
                make_owner_writable(dst).map_err(|io_err| CloneError::Io {
                    src: src.to_path_buf(),
                    dst: dst.to_path_buf(),
                    io_err,
                })?;
                Ok(CloneOutcome::Copied { bytes })
            }
        },
        Err(other) => Err(other),
    }
}

/// Stage an **untouched** shard (never written to) from `src` to `dst`.
///
/// Uses `clone_file` when reflink is available; under `ClonePolicy::AllowCopy`, prefers
/// zero-copy `hard_link` and falls back to explicit copy only if hard-linking fails (e.g. `EXDEV`).
pub fn stage_untouched_shard(
    src: &Path,
    dst: &Path,
    policy: ClonePolicy,
) -> Result<CloneOutcome, CloneError> {
    match clone_file(src, dst) {
        Ok(()) => Ok(CloneOutcome::Reflinked),
        Err(err @ CloneError::NoReflink { .. }) => match policy {
            ClonePolicy::ReflinkOnly => Err(err),
            ClonePolicy::AllowCopy => {
                if fs::hard_link(src, dst).is_ok() {
                    return Ok(CloneOutcome::HardLinked);
                }
                let bytes = fs::metadata(src)
                    .map_err(|io_err| CloneError::Io {
                        src: src.to_path_buf(),
                        dst: dst.to_path_buf(),
                        io_err,
                    })?
                    .len();
                eprintln!(
                    "[alex-expert] reflink/hardlink unavailable; copying untouched shard `{}` ({bytes} bytes) under --allow-copy",
                    src.file_name().and_then(|n| n.to_str()).unwrap_or("shard")
                );
                fs::copy(src, dst).map_err(|io_err| CloneError::Io {
                    src: src.to_path_buf(),
                    dst: dst.to_path_buf(),
                    io_err,
                })?;
                Ok(CloneOutcome::Copied { bytes })
            }
        },
        Err(other) => Err(other),
    }
}

fn make_owner_writable(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path)?;
        let mode = meta.permissions().mode();
        if mode & 0o200 == 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o600))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(path)?.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            fs::set_permissions(path, perms)?;
        }
        Ok(())
    }
}

/// Query available filesystem free bytes at `path` via `statvfs` (for P7 clone-space verification).
#[cfg(unix)]
pub fn available_bytes(path: &Path) -> Result<u64, std::io::Error> {
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;

    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior NUL byte"))?;
    let mut stat = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `cpath` is valid NUL-terminated C string; `stat` is valid writable memory.
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), stat.as_mut_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `statvfs` succeeded and initialized `stat`.
    let stat = unsafe { stat.assume_init() };
    // `f_frsize`, `f_bsize`, and `f_bavail` vary in width between Linux (`u64`) and macOS (`u32`/`u64`).
    #[allow(clippy::unnecessary_cast)]
    let frag = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    Ok((stat.f_bavail as u64).saturating_mul(frag))
}

#[cfg(not(unix))]
pub fn available_bytes(_path: &Path) -> Result<u64, std::io::Error> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "statvfs is only available on Unix platforms",
    ))
}
