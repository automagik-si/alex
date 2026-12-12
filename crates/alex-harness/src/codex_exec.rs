//! Battle-tested non-hanging shell execution engine vendored and adapted from
//! `openai/codex` (`codex-rs/core/src/exec.rs`, `codex-rs/core/src/spawn.rs`, and
//! `codex-rs/utils/pty/src/process_group.rs` @ `57a86aa4a619b4df16421777106c529f88d16776`,
//! Apache-2.0).
//!
//! Eliminates every classic terminal-agent bash hang:
//! 1. **Non-login `bash -c` + `Stdio::null()` stdin:** never sources slow/interactive
//!    `.bash_profile`/keychain hooks and never blocks waiting for TTY stdin (`cat`, `rg`, `ssh`).
//! 2. **Isolated session & process group (`setsid()` / `setpgid(0, 0)`) + Linux `PR_SET_PDEATHSIG`:**
//!    completely detached from the controlling TTY; every child & grandchild shares a single PGID.
//! 3. **RAII `ProcessGroupGuard` (`killpg(pgid, SIGKILL)`):** timeout, cancellation (`Ctrl+C`/`Esc`),
//!    or future drop terminates the *entire* process tree (`bash` + `find` + `grep` + `sleep` + servers)
//!    within milliseconds — zero leaked orphan processes.
//! 4. **Bounded concurrent stdout/stderr readers (1 MiB cap) + `IO_DRAIN_TIMEOUT` (2s):**
//!    runaway output never OOMs the harness, backgrounded grandchildren that hold stdout/stderr FDs
//!    open cannot hang completion, and timeouts **preserve all partial stdout/stderr captured so far**.
//! 5. **Non-interactive env hygiene:** sets `PAGER=cat`, `GIT_PAGER=cat`, `GIT_TERMINAL_PROMPT=0`,
//!    `NO_COLOR=1`, `TERM=dumb`, `DEBIAN_FRONTEND=noninteractive`.

use std::io;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, BufReader};
use tokio::process::Command;

/// Default shell command timeout (30s; callers may pass explicit `timeout_secs` up to 600s for builds/tests).
pub const DEFAULT_SHELL_TIMEOUT_SECS: u64 = 30;
/// Maximum allowed shell command timeout.
pub const MAX_SHELL_TIMEOUT_SECS: u64 = 600;
/// Conventional timeout exit code (`timeout(1)` / Codex `EXEC_TIMEOUT_EXIT_CODE`).
pub const EXEC_TIMEOUT_EXIT_CODE: i32 = 124;
/// Hard per-stream memory cap (1 MiB, mirrors Codex `DEFAULT_OUTPUT_BYTES_CAP`).
pub const EXEC_OUTPUT_MAX_BYTES: usize = 1024 * 1024;
/// Post-exit pipe drain deadline so orphan grandchildren holding FDs never hang completion.
pub const IO_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const READ_CHUNK_SIZE: usize = 8192;

#[derive(Debug, Clone)]
pub struct ShellExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub pipes_forced_closed: bool,
    pub duration: Duration,
}

/// RAII guard that kills the entire spawned Unix process group if dropped before disarmed
/// (e.g., when a turn is cancelled via `tokio::select!` / `Ctrl+C` / `Esc`).
struct ProcessGroupGuard {
    pgid: Option<u32>,
}

impl ProcessGroupGuard {
    fn new(pgid: Option<u32>) -> Self {
        Self { pgid }
    }

    fn kill_now(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            let _ = kill_process_group(pgid);
        }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

/// Execute a shell command with Codex's non-hanging process-group & bounded-pipe engine.
pub async fn run_shell_command(
    command: &str,
    cwd: &Path,
    timeout: Duration,
) -> Result<ShellExecOutput> {
    let started = Instant::now();
    let mut cmd = Command::new("bash");
    cmd.arg("-c")
        .arg(command)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Non-interactive env hygiene so pagers, git auth prompts, and apt never hang waiting on a TTY.
    cmd.env("PAGER", "cat")
        .env("GIT_PAGER", "cat")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("ALEX_SCRATCH_DIR", cwd.join(".alex-scratch"));
    if std::env::var_os("CI").is_none() {
        cmd.env("CI", "1");
    }

    #[cfg(unix)]
    unsafe {
        #[cfg(target_os = "linux")]
        let parent_pid = libc::getpid();
        cmd.pre_exec(move || {
            detach_from_tty()?;
            #[cfg(target_os = "linux")]
            set_parent_death_signal(parent_pid)?;
            Ok(())
        });
    }

    let mut child = cmd.spawn().with_context(|| format!("spawning bash in {}", cwd.display()))?;
    let pgid = child.id();
    let mut pg_guard = ProcessGroupGuard::new(pgid);

    let stdout_pipe = child.stdout.take().context("stdout pipe unavailable")?;
    let stderr_pipe = child.stderr.take().context("stderr pipe unavailable")?;

    let stdout_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let stderr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));

    let mut stdout_task = tokio::spawn(read_capped_into(
        BufReader::new(stdout_pipe),
        Arc::clone(&stdout_buf),
        EXEC_OUTPUT_MAX_BYTES,
    ));
    let mut stderr_task = tokio::spawn(read_capped_into(
        BufReader::new(stderr_pipe),
        Arc::clone(&stderr_buf),
        EXEC_OUTPUT_MAX_BYTES,
    ));

    let (exit_code, timed_out) = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(wait_res) => {
            let status = wait_res.context("waiting for bash child")?;
            let code = exit_code_from_status(status);
            (code, false)
        }
        Err(_) => {
            // Hard timeout: terminate the ENTIRE process group so grandchildren die immediately.
            pg_guard.kill_now();
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_millis(250), child.wait()).await;
            (EXEC_TIMEOUT_EXIT_CODE, true)
        }
    };

    // Wait briefly for stdout/stderr pipes to flush and reach EOF; abort if an orphaned
    // grandchild kept the pipe FDs open past `IO_DRAIN_TIMEOUT`.
    let drain_budget = if timed_out {
        Duration::from_millis(250)
    } else {
        IO_DRAIN_TIMEOUT
    };
    let mut pipes_forced_closed = false;

    if tokio::time::timeout(drain_budget, &mut stdout_task).await.is_err() {
        pipes_forced_closed = true;
        stdout_task.abort();
    }
    if tokio::time::timeout(drain_budget, &mut stderr_task).await.is_err() {
        pipes_forced_closed = true;
        stderr_task.abort();
    }

    if pipes_forced_closed || timed_out {
        // Ensure no backgrounded orphan that held our pipe FDs survives.
        pg_guard.kill_now();
    } else {
        pg_guard.disarm();
    }

    let stdout_bytes = stdout_buf.lock().map(|g| g.clone()).unwrap_or_default();
    let stderr_bytes = stderr_buf.lock().map(|g| g.clone()).unwrap_or_default();

    Ok(ShellExecOutput {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        timed_out,
        pipes_forced_closed,
        duration: started.elapsed(),
    })
}

async fn read_capped_into<R: AsyncRead + Unpin>(
    mut reader: R,
    dst: Arc<Mutex<Vec<u8>>>,
    max_bytes: usize,
) -> io::Result<()> {
    let mut chunk = [0u8; READ_CHUNK_SIZE];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if let Ok(mut buf) = dst.lock()
            && buf.len() < max_bytes
        {
            let take = (max_bytes - buf.len()).min(n);
            buf.extend_from_slice(&chunk[..take]);
        }
    }
    Ok(())
}

fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    -1
}

/// Detach from the controlling TTY by starting a new session (`setsid`, fallback `setpgid`).
#[cfg(unix)]
pub fn detach_from_tty() -> io::Result<()> {
    let result = unsafe { libc::setsid() };
    if result == -1 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EPERM) {
            let pg = unsafe { libc::setpgid(0, 0) };
            if pg == -1 {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

/// Linux-only: arrange for child to receive `SIGTERM` if original parent exits (with race check).
#[cfg(target_os = "linux")]
pub fn set_parent_death_signal(parent_pid: libc::pid_t) -> io::Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) } == -1 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::getppid() } != parent_pid {
        unsafe {
            libc::raise(libc::SIGTERM);
        }
    }
    Ok(())
}

/// Send `SIGKILL` to the entire Unix process group (best-effort, handles `ESRCH` and macOS `EPERM`).
#[cfg(unix)]
pub fn kill_process_group(pgid: u32) -> io::Result<()> {
    let pg = pgid as libc::pid_t;
    let res = unsafe { libc::killpg(pg, libc::SIGKILL) };
    if res == -1 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        // Fallback: on macOS `killpg` can return EPERM for specific group transitions; kill leader directly.
        let _ = unsafe { libc::kill(pg, libc::SIGKILL) };
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn kill_process_group(_pgid: u32) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exec_captures_stdout_stderr_and_exit_code() {
        let out = run_shell_command(
            "echo hello-out; echo hello-err >&2; exit 7",
            Path::new("/tmp"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(out.exit_code, 7);
        assert!(!out.timed_out);
        assert!(out.stdout.contains("hello-out"));
        assert!(out.stderr.contains("hello-err"));
    }

    #[tokio::test]
    async fn exec_does_not_hang_on_stdin_read() {
        let t0 = Instant::now();
        let out = run_shell_command("cat", Path::new("/tmp"), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert!(!out.timed_out);
        assert!(t0.elapsed() < Duration::from_secs(2), "cat must exit immediately with Stdio::null");
    }

    #[tokio::test]
    async fn exec_kills_entire_process_group_on_timeout_and_preserves_partial_output() {
        let pid_file = std::env::temp_dir().join(format!("alex-pgid-timeout-{}.pid", std::process::id()));
        let _ = std::fs::remove_file(&pid_file);
        let cmd = format!(
            "echo partial-marker-line; sleep 60 & echo $! > {}; wait",
            pid_file.display()
        );
        let out = run_shell_command(&cmd, Path::new("/tmp"), Duration::from_millis(400))
            .await
            .unwrap();
        assert!(out.timed_out, "expected command to time out");
        assert_eq!(out.exit_code, EXEC_TIMEOUT_EXIT_CODE);
        assert!(
            out.stdout.contains("partial-marker-line"),
            "partial stdout must be preserved on timeout, got: {:?}",
            out.stdout
        );

        // Verify the grandchild `sleep 60` was killed along with the process group!
        if let Ok(pid_str) = std::fs::read_to_string(&pid_file)
            && let Ok(gpid) = pid_str.trim().parse::<i32>()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
            #[cfg(unix)]
            {
                let alive = unsafe { libc::kill(gpid, 0) } == 0;
                assert!(!alive, "grandchild PID {gpid} survived process-group kill!");
            }
        }
        let _ = std::fs::remove_file(&pid_file);
    }

    #[tokio::test]
    async fn exec_never_hangs_when_background_grandchild_holds_stdout_open() {
        let t0 = Instant::now();
        let out = run_shell_command(
            "echo fast-done; (sleep 30) &",
            Path::new("/tmp"),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert!(!out.timed_out);
        assert!(out.stdout.contains("fast-done"));
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "must drain within IO_DRAIN_TIMEOUT instead of hanging 30s (took {:?})",
            t0.elapsed()
        );
    }

    #[tokio::test]
    async fn exec_cancelling_future_immediately_kills_process_group_tree() {
        let pid_file = std::env::temp_dir().join(format!("alex-pgid-cancel-{}.pid", std::process::id()));
        let _ = std::fs::remove_file(&pid_file);
        let cmd = format!("sleep 60 & echo $! > {}; wait", pid_file.display());

        let handle = tokio::spawn(async move {
            let _ = run_shell_command(&cmd, Path::new("/tmp"), Duration::from_secs(30)).await;
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        handle.abort();
        let _ = handle.await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        if let Ok(pid_str) = std::fs::read_to_string(&pid_file)
            && let Ok(gpid) = pid_str.trim().parse::<i32>()
        {
            #[cfg(unix)]
            {
                let alive = unsafe { libc::kill(gpid, 0) } == 0;
                assert!(!alive, "grandchild PID {gpid} survived future cancellation!");
            }
        }
        let _ = std::fs::remove_file(&pid_file);
    }
}
