//! Stateful Unix PTY session engine (`bash(pty=true)` + `bash_input` + `<bg_exit>`, Lab Job 37 P1-1).
//!
//! Zero external crates beyond `libc` (already linked by `tokio`): uses POSIX `posix_openpt` /
//! `grantpt` / `unlockpt` / `ptsname` so it compiles identically on static `x86_64-unknown-linux-musl`,
//! glibc Linux, and macOS Apple Silicon without `-lutil`.
//!
//! Guarantees:
//! - Real controlling TTY (`setsid` + `TIOCSCTTY`) so interactive CLIs (`python3 -i`, `gdb`, `ssh`,
//!   REPLs, installers) work cleanly and `isatty()` returns true.
//! - Dedicated OS reader thread drains master PTY into a bounded 1 MiB buffer with clean incremental
//!   reads (`send_input` returns only newly arrived output).
//! - Max 8 concurrent live sessions; oldest idle/finished session evicted cleanly.
//! - RAII `Drop` on `PtySessionRegistry` sends `killpg(SIGKILL)` to every live session process group
//!   on run exit, cancellation, or panic — zero leaked servers or orphan processes.
//! - ANSI/OSC escape stripping + carriage-return line collapse + secret-prompt detection.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};

use crate::codex_exec::EXEC_OUTPUT_MAX_BYTES;

pub const MAX_LIVE_PTY_SESSIONS: usize = 8;
pub const DEFAULT_PTY_START_YIELD_MS: u64 = 5_000;
pub const DEFAULT_PTY_INPUT_YIELD_MS: u64 = 2_000;
pub const MAX_PTY_YIELD_MS: u64 = 120_000;
pub const DEFAULT_PTY_COLS: u16 = 120;
pub const DEFAULT_PTY_ROWS: u16 = 32;

#[derive(Debug, Clone)]
pub struct PtyPollOutput {
    pub session_id: String,
    pub status: &'static str, // "running" | "exited" | "killed"
    pub exit_code: Option<i32>,
    pub output: String,
    pub awaiting_secret: bool,
    pub duration: Duration,
}

#[derive(Debug, Clone)]
pub struct BackgroundExitNotice {
    pub session_id: String,
    pub exit_code: i32,
    pub tail: String,
}

struct PtySharedState {
    buf: Vec<u8>,
    read_cursor: usize,
    exited: bool,
    exit_code: Option<i32>,
    exit_reported: bool,
    last_activity: Instant,
}

impl PtySharedState {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            read_cursor: 0,
            exited: false,
            exit_code: None,
            exit_reported: false,
            last_activity: Instant::now(),
        }
    }

    fn append_bytes(&mut self, data: &[u8]) {
        self.last_activity = Instant::now();
        if self.buf.len() + data.len() > EXEC_OUTPUT_MAX_BYTES {
            let overflow = (self.buf.len() + data.len()).saturating_sub(EXEC_OUTPUT_MAX_BYTES);
            let drop_n = overflow.min(self.buf.len());
            self.buf.drain(..drop_n);
            self.read_cursor = self.read_cursor.saturating_sub(drop_n);
        }
        let room = EXEC_OUTPUT_MAX_BYTES.saturating_sub(self.buf.len());
        let take = data.len().min(room);
        self.buf.extend_from_slice(&data[..take]);
    }

    fn take_unread(&mut self) -> Vec<u8> {
        if self.read_cursor >= self.buf.len() {
            return Vec::new();
        }
        let out = self.buf[self.read_cursor..].to_vec();
        self.read_cursor = self.buf.len();
        out
    }
}

#[cfg(unix)]
struct PtySession {
    id: String,
    pgid: u32,
    writer: Mutex<std::fs::File>,
    state: Arc<Mutex<PtySharedState>>,
    killed: Arc<AtomicBool>,
}

#[cfg(unix)]
impl PtySession {
    fn kill_tree(&self) {
        self.killed.store(true, Ordering::Release);
        let _ = crate::codex_exec::kill_process_group(self.pgid);
    }
}

#[cfg(unix)]
impl Drop for PtySession {
    fn drop(&mut self) {
        let already_exited = self.state.lock().map(|s| s.exited).unwrap_or(false);
        if !already_exited {
            self.kill_tree();
        }
    }
}

#[cfg(not(unix))]
struct PtySession {
    id: String,
    state: Arc<Mutex<PtySharedState>>,
}

/// Process-lifetime registry of live interactive / background PTY sessions.
/// Dropping the registry terminates every still-running session process group immediately.
pub struct PtySessionRegistry {
    next_id: AtomicU64,
    sessions: Mutex<HashMap<String, Arc<PtySession>>>,
}

impl Default for PtySessionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PtySessionRegistry {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Start a new PTY session running `bash -c <command>` and wait up to `yield_ms`
    /// for completion or initial output.
    pub async fn start_session(
        &self,
        command: &str,
        cwd: &Path,
        yield_ms: u64,
        cols: u16,
        rows: u16,
    ) -> Result<PtyPollOutput> {
        #[cfg(not(unix))]
        {
            let _ = (command, cwd, yield_ms, cols, rows);
            anyhow::bail!("PTY sessions are only supported on Unix hosts");
        }

        #[cfg(unix)]
        {
            self.evict_if_full();
            let id_num = self.next_id.fetch_add(1, Ordering::Relaxed);
            let session_id = format!("pty-{id_num}");
            let session = spawn_unix_pty_session(&session_id, command, cwd, cols, rows)?;
            {
                let mut guard = self.sessions.lock().map_err(|_| anyhow!("pty registry lock poisoned"))?;
                guard.insert(session_id.clone(), Arc::clone(&session));
            }
            let wait_dur = Duration::from_millis(yield_ms.clamp(100, MAX_PTY_YIELD_MS));
            let res = self.poll_session_arc(&session, wait_dur).await;
            if res.status != "running"
                && let Ok(mut guard) = self.sessions.lock()
            {
                guard.remove(&session_id);
            }
            Ok(res)
        }
    }

    /// Send input bytes (or poll output with empty `chars`, or kill with `kill=true`) to a live session.
    pub async fn interact(
        &self,
        session_id: &str,
        chars: &str,
        yield_ms: u64,
        kill: bool,
    ) -> Result<PtyPollOutput> {
        #[cfg(not(unix))]
        {
            let _ = (session_id, chars, yield_ms, kill);
            anyhow::bail!("PTY sessions are only supported on Unix hosts");
        }

        #[cfg(unix)]
        {
            let session = {
                let guard = self.sessions.lock().map_err(|_| anyhow!("pty registry lock poisoned"))?;
                guard
                    .get(session_id)
                    .cloned()
                    .with_context(|| format!("unknown or already-closed PTY session {session_id:?}"))?
            };

            if kill {
                let started = Instant::now();
                session.kill_tree();
                tokio::time::sleep(Duration::from_millis(80)).await;
                let raw = session.state.lock().map(|mut s| {
                    s.exited = true;
                    s.exit_reported = true;
                    s.take_unread()
                }).unwrap_or_default();
                if let Ok(mut guard) = self.sessions.lock() {
                    guard.remove(session_id);
                }
                let cleaned = clean_pty_output(&raw);
                return Ok(PtyPollOutput {
                    session_id: session_id.to_string(),
                    status: "killed",
                    exit_code: Some(137),
                    awaiting_secret: detect_secret_prompt(&cleaned),
                    output: cleaned,
                    duration: started.elapsed(),
                });
            }

            if !chars.is_empty() {
                use std::io::Write;
                let bytes = chars.as_bytes().to_vec();
                let sess_w = Arc::clone(&session);
                tokio::task::spawn_blocking(move || -> Result<()> {
                    let mut w = sess_w.writer.lock().map_err(|_| anyhow!("pty writer lock poisoned"))?;
                    w.write_all(&bytes).context("writing to PTY stdin")?;
                    w.flush().context("flushing PTY stdin")?;
                    Ok(())
                })
                .await
                .context("PTY write join error")??;
            }

            let wait_dur = Duration::from_millis(yield_ms.clamp(100, MAX_PTY_YIELD_MS));
            let res = self.poll_session_arc(&session, wait_dur).await;
            if res.status != "running"
                && let Ok(mut guard) = self.sessions.lock()
            {
                guard.remove(session_id);
            }
            Ok(res)
        }
    }

    /// Drain notifications for any background sessions that exited between turns so the agent loop
    /// can append compact `<bg_exit>` notices without wasting polling turns.
    pub fn drain_background_exits(&self) -> Vec<BackgroundExitNotice> {
        let mut notices = Vec::new();
        let mut remove_ids = Vec::new();
        let Ok(mut guard) = self.sessions.lock() else {
            return notices;
        };
        for (id, sess) in guard.iter() {
            if let Ok(mut st) = sess.state.lock()
                && st.exited
                && !st.exit_reported
            {
                st.exit_reported = true;
                let unread = st.take_unread();
                let cleaned = clean_pty_output(&unread);
                let tail: String = if cleaned.len() > 600 {
                    let start = cleaned.len() - 600;
                    let mut s = start;
                    while s < cleaned.len() && !cleaned.is_char_boundary(s) {
                        s += 1;
                    }
                    format!("…{}", &cleaned[s..])
                } else {
                    cleaned
                };
                notices.push(BackgroundExitNotice {
                    session_id: id.clone(),
                    exit_code: st.exit_code.unwrap_or(-1),
                    tail,
                });
                remove_ids.push(id.clone());
            }
        }
        for id in remove_ids {
            guard.remove(&id);
        }
        notices
    }

    pub fn kill_all(&self) {
        #[cfg(unix)]
        if let Ok(mut guard) = self.sessions.lock() {
            for (_, sess) in guard.drain() {
                sess.kill_tree();
            }
        }
    }

    #[cfg(unix)]
    fn evict_if_full(&self) {
        let Ok(mut guard) = self.sessions.lock() else {
            return;
        };
        // First prune already-exited and reported sessions.
        guard.retain(|_, s| {
            s.state
                .lock()
                .map(|st| !(st.exited && st.exit_reported))
                .unwrap_or(false)
        });
        while guard.len() >= MAX_LIVE_PTY_SESSIONS {
            let oldest = guard
                .iter()
                .min_by_key(|(_, s)| s.state.lock().map(|st| st.last_activity).unwrap_or_else(|_| Instant::now()))
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                if let Some(removed) = guard.remove(&k) {
                    removed.kill_tree();
                }
            } else {
                break;
            }
        }
    }

    #[cfg(unix)]
    async fn poll_session_arc(&self, session: &Arc<PtySession>, wait_dur: Duration) -> PtyPollOutput {
        let started = Instant::now();
        let deadline = started + wait_dur;
        let quiet_settle = Duration::from_millis(120);

        loop {
            let (exited, has_unread, last_act) = session
                .state
                .lock()
                .map(|s| (s.exited, s.read_cursor < s.buf.len(), s.last_activity))
                .unwrap_or((true, false, started));

            if exited {
                // Brief drain so final bytes emitted right before exit land in buffer.
                tokio::time::sleep(Duration::from_millis(60)).await;
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            // If we already received output and the PTY has gone quiet for 120ms after at least
            // 250ms elapsed, yield promptly instead of forcing full multi-second waits on REPL prompts!
            if has_unread && now.duration_since(started) >= Duration::from_millis(250) && now.duration_since(last_act) >= quiet_settle {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let (exited, exit_code, raw) = session
            .state
            .lock()
            .map(|mut s| {
                if s.exited {
                    s.exit_reported = true;
                }
                (s.exited, s.exit_code, s.take_unread())
            })
            .unwrap_or((true, None, Vec::new()));

        let cleaned = clean_pty_output(&raw);
        let awaiting_secret = !exited && detect_secret_prompt(&cleaned);
        let status = if exited {
            if session.killed.load(Ordering::Acquire) { "killed" } else { "exited" }
        } else {
            "running"
        };

        PtyPollOutput {
            session_id: session.id.clone(),
            status,
            exit_code,
            output: cleaned,
            awaiting_secret,
            duration: started.elapsed(),
        }
    }
}

impl Drop for PtySessionRegistry {
    fn drop(&mut self) {
        self.kill_all();
    }
}

#[cfg(unix)]
fn spawn_unix_pty_session(
    session_id: &str,
    command: &str,
    cwd: &Path,
    cols: u16,
    rows: u16,
) -> Result<Arc<PtySession>> {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;

    let (master_fd, slave_fd) = open_posix_pty(cols, rows)?;

    // Duplicate master_fd so reader thread and writer mutex own independent FDs.
    let writer_fd = unsafe { libc::dup(master_fd) };
    if writer_fd < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(master_fd);
            libc::close(slave_fd);
        }
        return Err(err).context("duplicating PTY master FD");
    }
    set_cloexec(master_fd);
    set_cloexec(writer_fd);

    let mut cmd = std::process::Command::new("bash");
    cmd.arg("-c")
        .arg(command)
        .current_dir(cwd)
        .env("TERM", "xterm-256color")
        .env("PAGER", "cat")
        .env("GIT_PAGER", "cat")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("ALEX_SCRATCH_DIR", cwd.join(crate::tools::ALEX_SCRATCH_DIR_NAME));

    #[cfg(target_os = "linux")]
    let parent_pid = unsafe { libc::getpid() };

    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::dup2(slave_fd, 0) == -1
                || libc::dup2(slave_fd, 1) == -1
                || libc::dup2(slave_fd, 2) == -1
            {
                return Err(std::io::Error::last_os_error());
            }
            if slave_fd > 2 {
                libc::close(slave_fd);
            }
            #[cfg(target_os = "linux")]
            crate::codex_exec::set_parent_death_signal(parent_pid)?;
            Ok(())
        });
    }

    let spawn_res = cmd.spawn();
    // Always close slave FD in parent so master sees EOF/EIO when child exits.
    unsafe {
        libc::close(slave_fd);
    }

    let mut child = match spawn_res {
        Ok(c) => c,
        Err(e) => {
            unsafe {
                libc::close(master_fd);
                libc::close(writer_fd);
            }
            return Err(e).with_context(|| format!("spawning PTY bash in {}", cwd.display()));
        }
    };

    let pgid = child.id();
    let state = Arc::new(Mutex::new(PtySharedState::new()));
    let killed = Arc::new(AtomicBool::new(false));

    let mut reader_file = unsafe { std::fs::File::from_raw_fd(master_fd) };
    let writer_file = unsafe { std::fs::File::from_raw_fd(writer_fd) };

    // Dedicated OS reader thread drains master PTY until EOF/EIO.
    let state_reader = Arc::clone(&state);
    std::thread::Builder::new()
        .name(format!("alex-pty-read-{session_id}"))
        .spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader_file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Ok(mut st) = state_reader.lock() {
                            st.append_bytes(&buf[..n]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    // On Linux, master PTY returns EIO once all slave FDs close.
                    Err(_) => break,
                }
            }
        })
        .context("spawning PTY reader thread")?;

    // Dedicated OS waiter thread captures exit code immediately when child terminates.
    let state_waiter = Arc::clone(&state);
    std::thread::Builder::new()
        .name(format!("alex-pty-wait-{session_id}"))
        .spawn(move || {
            let code = match child.wait() {
                Ok(status) => {
                    use std::os::unix::process::ExitStatusExt;
                    status.code().or_else(|| status.signal().map(|s| 128 + s)).unwrap_or(-1)
                }
                Err(_) => -1,
            };
            if let Ok(mut st) = state_waiter.lock() {
                st.exited = true;
                st.exit_code = Some(code);
                st.last_activity = Instant::now();
            }
        })
        .context("spawning PTY waiter thread")?;

    Ok(Arc::new(PtySession {
        id: session_id.to_string(),
        pgid,
        writer: Mutex::new(writer_file),
        state,
        killed,
    }))
}

#[cfg(unix)]
fn set_cloexec(fd: std::os::fd::RawFd) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

#[cfg(unix)]
fn open_posix_pty(cols: u16, rows: u16) -> Result<(std::os::fd::RawFd, std::os::fd::RawFd)> {
    use std::ffi::CString;

    let master_fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    if master_fd < 0 {
        return Err(std::io::Error::last_os_error()).context("posix_openpt failed");
    }

    if unsafe { libc::grantpt(master_fd) } != 0 || unsafe { libc::unlockpt(master_fd) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(master_fd) };
        return Err(err).context("grantpt/unlockpt failed");
    }

    let slave_path: CString = {
        #[cfg(target_os = "linux")]
        {
            let mut buf = [0 as libc::c_char; 256];
            if unsafe { libc::ptsname_r(master_fd, buf.as_mut_ptr(), buf.len()) } != 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(master_fd) };
                return Err(err).context("ptsname_r failed");
            }
            unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_owned()
        }
        #[cfg(not(target_os = "linux"))]
        {
            static PTSNAME_LOCK: Mutex<()> = Mutex::new(());
            let _lk = PTSNAME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let ptr = unsafe { libc::ptsname(master_fd) };
            if ptr.is_null() {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(master_fd) };
                return Err(err).context("ptsname failed");
            }
            unsafe { std::ffi::CStr::from_ptr(ptr) }.to_owned()
        }
    };

    let slave_fd = unsafe { libc::open(slave_path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY) };
    if slave_fd < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(master_fd) };
        return Err(err).context("opening PTY slave device failed");
    }

    let ws = libc::winsize {
        ws_row: rows.max(8),
        ws_col: cols.max(40),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        let _ = libc::ioctl(master_fd, libc::TIOCSWINSZ as _, &ws);
    }

    Ok((master_fd, slave_fd))
}

/// Strip ANSI CSI / OSC / DCS escape sequences and normalize `\r\n` + single-line `\r` overwrites.
pub fn clean_pty_output(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let stripped = strip_ansi_escapes(&text);
    normalize_carriage_returns(&stripped)
}

pub fn strip_ansi_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            if i + 1 >= bytes.len() {
                break;
            }
            match bytes[i + 1] {
                b'[' => {
                    // CSI sequence: ESC [ ... final byte 0x40..=0x7E
                    i += 2;
                    while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                }
                b']' => {
                    // OSC sequence: ESC ] ... BEL (0x07) or ST (ESC \)
                    i += 2;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                b'(' | b')' | b'*' | b'+' => {
                    i = (i + 3).min(bytes.len());
                }
                _ => {
                    i = (i + 2).min(bytes.len());
                }
            }
        } else if bytes[i] == 0x08 {
            // Backspace
            out.pop();
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize_carriage_returns(s: &str) -> String {
    let lf = s.replace("\r\n", "\n");
    let mut out_lines = Vec::new();
    for line in lf.split('\n') {
        if let Some((_, last)) = line.rsplit_once('\r') {
            out_lines.push(last);
        } else {
            out_lines.push(line);
        }
    }
    out_lines.join("\n")
}

/// Detect interactive password/passphrase prompts so the model never attempts to type secrets.
pub fn detect_secret_prompt(output: &str) -> bool {
    let tail = output
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .to_ascii_lowercase();
    tail.contains("[sudo] password")
        || tail.ends_with("password:")
        || tail.contains("enter passphrase")
        || tail.contains("verification code:")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_and_progress_bar_carriage_returns_cleanly() {
        let raw = b"\x1b[32mhello\x1b[0m \x1b]0;window title\x07world\r\n10%\r50%\r100% done\r\n";
        let cleaned = clean_pty_output(raw);
        assert_eq!(cleaned, "hello world\n100% done\n");
        assert!(detect_secret_prompt("[sudo] password for root: "));
        assert!(detect_secret_prompt("Enter passphrase for key '/root/.ssh/id_ed25519': "));
        assert!(!detect_secret_prompt(">>> "));
    }

    /// Send `chars`, then keep polling until `done` accepts the last poll and everything printed
    /// since. One `interact` call may return as soon as the terminal goes quiet, which can be
    /// right after the echo of the input.
    async fn interact_until(reg: &PtySessionRegistry, id: &str, chars: &str, done: impl Fn(&PtyPollOutput, &str) -> bool) -> PtyPollOutput {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut seen = String::new();
        let mut chars = chars;
        loop {
            let poll = reg.interact(id, chars, 2_000, false).await.unwrap();
            seen.push_str(&poll.output);
            if done(&poll, &seen) {
                return poll;
            }
            assert_eq!(poll.status, "running", "session ended early: {seen}");
            assert!(Instant::now() < deadline, "timed out: {seen}");
            chars = "";
        }
    }

    #[tokio::test]
    async fn interactive_python_repl_roundtrip_and_clean_exit() {
        let reg = PtySessionRegistry::new();
        let cwd = std::env::temp_dir();
        let start = reg
            .start_session("python3 -i -q", &cwd, 3_000, 100, 24)
            .await
            .unwrap();
        assert_eq!(start.status, "running", "output: {}", start.output);

        let eval = interact_until(&reg, &start.session_id, "print(6 * 7)\n", |_, seen| seen.contains("42")).await;
        assert_eq!(eval.status, "running", "output: {}", eval.output);

        let done = interact_until(&reg, &start.session_id, "exit(0)\n", |poll, _| poll.status == "exited").await;
        assert_eq!(done.exit_code, Some(0));
    }

    #[tokio::test]
    async fn background_session_emits_bg_exit_notice_when_finished_between_turns() {
        let reg = PtySessionRegistry::new();
        let cwd = std::env::temp_dir();
        let start = reg
            .start_session("sleep 0.35 && echo BG_DONE_MARKER", &cwd, 150, 100, 24)
            .await
            .unwrap();
        assert_eq!(start.status, "running", "expected running after 150ms yield: {}", start.output);

        tokio::time::sleep(Duration::from_millis(550)).await;
        let exits = reg.drain_background_exits();
        assert_eq!(exits.len(), 1, "expected 1 background exit notice: {exits:?}");
        assert_eq!(exits[0].session_id, start.session_id);
        assert_eq!(exits[0].exit_code, 0);
        assert!(exits[0].tail.contains("BG_DONE_MARKER"), "{exits:?}");
        // Draining again returns empty (reported exactly once).
        assert!(reg.drain_background_exits().is_empty());
    }

    #[tokio::test]
    async fn kill_terminates_long_running_pty_session_cleanly() {
        let reg = PtySessionRegistry::new();
        let cwd = std::env::temp_dir();
        let start = reg
            .start_session("sleep 60", &cwd, 200, 100, 24)
            .await
            .unwrap();
        assert_eq!(start.status, "running");

        let killed = reg.interact(&start.session_id, "", 500, true).await.unwrap();
        assert_eq!(killed.status, "killed");
        assert!(reg.interact(&start.session_id, "", 200, false).await.is_err());
    }
}
