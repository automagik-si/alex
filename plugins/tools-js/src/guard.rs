//! Per-session single-flight serialization and write-tool idempotency for `plugins/tools-js`.
//!
//! Guarantees:
//! 1. **Per-session single-flight lock (`SessionSingleFlight`):** Concurrent tool calls for the
//!    same authenticated session (`session_id` -> `session_phone` -> `principal` -> anonymous
//!    fallback) execute strictly sequentially, while distinct sessions execute in parallel. When
//!    a persistent `store_dir` is configured, a deadline-bounded OS-level `flock(LOCK_EX | LOCK_NB)`
//!    also serializes separate processes touching the same session without blocking past timeout.
//! 2. **Write-tool idempotency (`ToolExecutionGuard`):** For any tool declaring `httpWrite: true`,
//!    identical retries (matched by explicit host-supplied `idempotency_key` or SHA-256 of
//!    `(mode, session_key, tool_name, canonical_json(args))`) inside the TTL window return the
//!    cached `ToolExecutionOutcome::Ok` without re-executing QuickJS or issuing a duplicate HTTP
//!    write. Shadow-mode runs are strictly isolated from live idempotency caches, completed writes
//!    are recorded in memory before disk persistence, expired `entries/*.json` files are swept
//!    periodically on disk, and transient `ToolExecutionOutcome::Failed` outcomes are never cached.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::contract::{HostSessionContext, ParsedToolFile};
use crate::runtime::{ToolExecutionOutcome, execute_tool_js_with_context};
use crate::transport::HttpTransport;

pub const DEFAULT_IDEMPOTENCY_TTL_SECS: u64 = 3600;
pub const DEFAULT_IDEMPOTENCY_MAX_ENTRIES: usize = 10_000;
pub const DEFAULT_IDEMPOTENCY_SWEEP_INTERVAL_SECS: u64 = 300;
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

#[cfg(unix)]
const FLOCK_INITIAL_BACKOFF: Duration = Duration::from_millis(5);
#[cfg(unix)]
const FLOCK_MAX_BACKOFF: Duration = Duration::from_millis(25);

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let digest = h.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Recursively canonicalize JSON objects so key insertion order never changes the digest.
fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted: BTreeMap<&str, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_string(), v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Resolve the authoritative session lock/idempotency scope key from host-injected context.
pub fn resolve_session_scope_key(host_ctx: &HostSessionContext) -> String {
    if let Some(sid) = host_ctx.session_id.as_deref().filter(|s| !s.trim().is_empty()) {
        return format!("sid:{}", sid.trim());
    }
    if let Some(phone) = host_ctx.session_phone.as_deref().filter(|s| !s.trim().is_empty()) {
        return format!("phone:{}", phone.trim());
    }
    if let Some(principal) = host_ctx.principal.as_deref().filter(|s| !s.trim().is_empty()) {
        return format!("principal:{}", principal.trim());
    }
    "__anonymous_session__".to_string()
}

/// Validate an optional host-supplied `idempotencyKey` (from MCP `params._meta` or CLI flag).
pub fn parse_idempotency_key_from_meta(meta: Option<&Value>) -> Result<Option<String>> {
    let Some(meta_val) = meta else {
        return Ok(None);
    };
    let Some(obj) = meta_val.as_object() else {
        return Ok(None);
    };
    let Some(raw) = obj.get("idempotencyKey").or_else(|| obj.get("idempotency_key")) else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let Some(s) = raw.as_str() else {
        bail!("_meta.idempotencyKey must be a string");
    };
    validate_idempotency_key(s).map(Some)
}

pub fn validate_idempotency_key(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_IDEMPOTENCY_KEY_LEN
        || trimmed.chars().any(char::is_control)
    {
        bail!(
            "idempotencyKey must be 1..={MAX_IDEMPOTENCY_KEY_LEN} non-control characters"
        );
    }
    Ok(trimmed.to_string())
}

/// Compute a deterministic SHA-256 idempotency key scoped strictly to `(session_key, tool_name)`
/// for live execution mode.
pub fn compute_write_idempotency_key(
    session_key: &str,
    tool_name: &str,
    explicit_key: Option<&str>,
    args: &Value,
) -> Result<String> {
    compute_write_idempotency_key_for_mode(session_key, tool_name, explicit_key, args, false)
}

/// Compute a deterministic SHA-256 idempotency key scoped strictly to
/// `(shadow_mode, session_key, tool_name)`, keeping shadow-mode caches disjoint from live caches.
pub fn compute_write_idempotency_key_for_mode(
    session_key: &str,
    tool_name: &str,
    explicit_key: Option<&str>,
    args: &Value,
    shadow_mode: bool,
) -> Result<String> {
    let mut h = Sha256::new();
    if shadow_mode {
        h.update(b"alex-tools-js.write-idempotency.shadow.v1\0");
    } else {
        h.update(b"alex-tools-js.write-idempotency.v1\0");
    }
    h.update(session_key.as_bytes());
    h.update(b"\0");
    h.update(tool_name.as_bytes());
    h.update(b"\0");
    if let Some(k) = explicit_key {
        h.update(b"explicit\0");
        h.update(k.as_bytes());
    } else {
        let canon = canonicalize_json(args);
        let serialized = serde_json::to_vec(&canon)?;
        h.update(b"args\0");
        h.update(&serialized);
    }
    let digest = h.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Per-session async single-flight lock table with bounded idle-entry cleanup.
#[derive(Debug, Default)]
pub struct SessionSingleFlight {
    locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
}

impl SessionSingleFlight {
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquire the exclusive async lock for `session_key`. Distinct sessions do not block each other.
    pub async fn lock(&self, session_key: &str) -> OwnedMutexGuard<()> {
        let mutex = {
            let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() > 1024 {
                map.retain(|_, arc| Arc::strong_count(arc) > 1);
            }
            Arc::clone(
                map.entry(session_key.to_string())
                    .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
            )
        };
        mutex.lock_owned().await
    }
}

#[cfg(unix)]
struct CrossProcessLockGuard {
    file: File,
}

#[cfg(unix)]
impl Drop for CrossProcessLockGuard {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `self.file` owns a live open descriptor locked with `flock(LOCK_EX)`.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(unix)]
fn acquire_cross_process_session_lock(
    store_dir: &Path,
    session_key: &str,
    deadline: Instant,
) -> Result<CrossProcessLockGuard> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;

    let locks_dir = store_dir.join("locks");
    if !locks_dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(&locks_dir)
            .with_context(|| format!("creating session lock dir {}", locks_dir.display()))?;
    }
    let lock_path = locks_dir.join(format!("{}.lock", sha256_hex(session_key.as_bytes())));
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .with_context(|| format!("opening session lock file {}", lock_path.display()))?;

    let mut backoff = FLOCK_INITIAL_BACKOFF;
    loop {
        // SAFETY: `file` is a valid open file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(CrossProcessLockGuard { file });
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            if Instant::now() >= deadline {
                bail!(
                    "timed out waiting for cross-process session lock on {}",
                    lock_path.display()
                );
            }
            continue;
        }
        if err.kind() == std::io::ErrorKind::WouldBlock {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                bail!(
                    "timed out waiting for cross-process session lock on {}",
                    lock_path.display()
                );
            };
            if remaining.is_zero() {
                bail!(
                    "timed out waiting for cross-process session lock on {}",
                    lock_path.display()
                );
            }
            std::thread::sleep(backoff.min(remaining));
            backoff = (backoff * 2).min(FLOCK_MAX_BACKOFF);
            continue;
        }
        bail!("flock failed on {}: {err}", lock_path.display());
    }
}

#[cfg(not(unix))]
struct CrossProcessLockGuard;

#[cfg(not(unix))]
fn acquire_cross_process_session_lock(
    _store_dir: &Path,
    _session_key: &str,
    _deadline: Instant,
) -> Result<CrossProcessLockGuard> {
    Ok(CrossProcessLockGuard)
}

#[derive(Debug, Clone)]
pub struct ToolGuardConfig {
    pub idempotency_enabled: bool,
    pub idempotency_ttl_secs: u64,
    pub idempotency_max_entries: usize,
    pub store_dir: Option<PathBuf>,
    pub shadow_mode: bool,
    pub disk_sweep_interval_secs: u64,
}

impl Default for ToolGuardConfig {
    fn default() -> Self {
        Self {
            idempotency_enabled: true,
            idempotency_ttl_secs: DEFAULT_IDEMPOTENCY_TTL_SECS,
            idempotency_max_entries: DEFAULT_IDEMPOTENCY_MAX_ENTRIES,
            store_dir: None,
            shadow_mode: false,
            disk_sweep_interval_secs: DEFAULT_IDEMPOTENCY_SWEEP_INTERVAL_SECS,
        }
    }
}

impl ToolGuardConfig {
    pub fn from_env_and_flags(
        disable_idempotency: bool,
        cli_store_dir: Option<PathBuf>,
        cli_ttl_secs: Option<u64>,
    ) -> Self {
        let env_dir = std::env::var_os("ALEX_TOOLS_JS_IDEMPOTENCY_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let env_ttl = std::env::var("ALEX_TOOLS_JS_IDEMPOTENCY_TTL_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        Self {
            idempotency_enabled: !disable_idempotency,
            idempotency_ttl_secs: cli_ttl_secs
                .or(env_ttl)
                .unwrap_or(DEFAULT_IDEMPOTENCY_TTL_SECS)
                .max(1),
            idempotency_max_entries: DEFAULT_IDEMPOTENCY_MAX_ENTRIES,
            store_dir: cli_store_dir.or(env_dir),
            shadow_mode: false,
            disk_sweep_interval_secs: DEFAULT_IDEMPOTENCY_SWEEP_INTERVAL_SECS,
        }
    }

    pub fn with_shadow_mode(mut self, shadow_mode: bool) -> Self {
        self.shadow_mode = shadow_mode;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedWriteEntry {
    created_at_unix: u64,
    tool: String,
    session_key: String,
    #[serde(default)]
    shadow_mode: bool,
    outcome: ToolExecutionOutcome,
}

#[derive(Debug, Clone)]
pub struct GuardedToolResult {
    pub outcome: ToolExecutionOutcome,
    pub idempotent_replay: bool,
    pub idempotency_key: Option<String>,
}

/// Unified execution guard enforcing per-session single-flight serialization AND write-tool
/// idempotency (in-memory + optional atomic `0600` disk persistence).
pub struct ToolExecutionGuard {
    single_flight: SessionSingleFlight,
    config: ToolGuardConfig,
    cache: Mutex<HashMap<String, CachedWriteEntry>>,
    last_live_sweep_unix: AtomicU64,
    last_shadow_sweep_unix: AtomicU64,
}

impl ToolExecutionGuard {
    pub fn new(config: ToolGuardConfig) -> Self {
        Self {
            single_flight: SessionSingleFlight::new(),
            config,
            cache: Mutex::new(HashMap::new()),
            last_live_sweep_unix: AtomicU64::new(0),
            last_shadow_sweep_unix: AtomicU64::new(0),
        }
    }

    fn store_dir_for_mode(&self, shadow_mode: bool) -> Option<PathBuf> {
        self.config.store_dir.as_ref().map(|dir| {
            if shadow_mode {
                dir.join("shadow")
            } else {
                dir.clone()
            }
        })
    }

    /// Execute `tool` under the per-session single-flight lock, deduplicating `httpWrite: true`
    /// calls by `(shadow_mode, session_key, tool_name, explicit_idempotency_key | canonical_args_sha256)`.
    pub async fn execute(
        &self,
        tool: &ParsedToolFile,
        args: Value,
        host_ctx: &HostSessionContext,
        explicit_idempotency_key: Option<&str>,
        transport: Arc<dyn HttpTransport>,
        timeout: Duration,
    ) -> Result<GuardedToolResult> {
        let call_deadline = Instant::now() + timeout;
        let session_key = resolve_session_scope_key(host_ctx);
        let effective_shadow = self.config.shadow_mode || transport.is_shadow_mode();
        let effective_store_dir = self.store_dir_for_mode(effective_shadow);

        // 1. In-process per-session single-flight lock (bounded by call timeout).
        let _inproc_guard = tokio::time::timeout_at(
            tokio::time::Instant::from_std(call_deadline),
            self.single_flight.lock(&session_key),
        )
        .await
        .with_context(|| {
            format!(
                "tool `{}` timed out waiting for in-process session lock ({}ms)",
                tool.meta.name,
                timeout.as_millis()
            )
        })?;

        // 2. Optional cross-process per-session file lock (bounded by call deadline via LOCK_NB).
        let _xproc_guard = if let Some(dir) = effective_store_dir.clone() {
            let sk = session_key.clone();
            Some(
                tokio::task::spawn_blocking(move || {
                    acquire_cross_process_session_lock(&dir, &sk, call_deadline)
                })
                .await
                .context("joining cross-process session lock task")??,
            )
        } else {
            None
        };

        let is_write_idempotent = tool.meta.http_write && self.config.idempotency_enabled;
        let idem_key = if is_write_idempotent {
            Some(compute_write_idempotency_key_for_mode(
                &session_key,
                &tool.meta.name,
                explicit_idempotency_key,
                &args,
                effective_shadow,
            )?)
        } else {
            None
        };

        // 3. Check idempotency cache (in-memory first, then optional disk-backed store) UNDER lock.
        if let Some(ref key) = idem_key
            && let Some(cached) = self.lookup_cached(
                key,
                &session_key,
                &tool.meta.name,
                effective_shadow,
                effective_store_dir.as_deref(),
            )?
        {
            return Ok(GuardedToolResult {
                outcome: cached,
                idempotent_replay: true,
                idempotency_key: idem_key,
            });
        }

        // 4. Execute tool once under the single-flight lock with remaining call budget.
        let remaining_timeout = call_deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                anyhow!(
                    "tool `{}` exceeded wall-clock timeout ({}ms) waiting for session lock",
                    tool.meta.name,
                    timeout.as_millis()
                )
            })?;
        let outcome =
            execute_tool_js_with_context(tool, args, host_ctx, transport, remaining_timeout)
                .await?;

        // 5. Persist ONLY `ToolExecutionOutcome::Ok` write outcomes (never cache transient errors).
        if let Some(ref key) = idem_key
            && matches!(outcome, ToolExecutionOutcome::Ok { .. })
        {
            self.store_cached(
                key,
                &session_key,
                &tool.meta.name,
                effective_shadow,
                effective_store_dir.as_deref(),
                &outcome,
            )?;
        }

        Ok(GuardedToolResult {
            outcome,
            idempotent_replay: false,
            idempotency_key: idem_key,
        })
    }

    fn is_fresh(&self, created_at_unix: u64, now: u64) -> bool {
        now.saturating_sub(created_at_unix) < self.config.idempotency_ttl_secs
    }

    fn effective_sweep_interval_secs(&self) -> u64 {
        self.config
            .disk_sweep_interval_secs
            .min(self.config.idempotency_ttl_secs)
            .max(1)
    }

    fn insert_bounded(
        &self,
        map: &mut HashMap<String, CachedWriteEntry>,
        key: String,
        entry: CachedWriteEntry,
        now: u64,
    ) {
        let cap = self.config.idempotency_max_entries.max(1);
        if map.len() >= cap && !map.contains_key(&key) {
            map.retain(|_, e| now.saturating_sub(e.created_at_unix) < self.config.idempotency_ttl_secs);
            while map.len() >= cap {
                if let Some(oldest_k) = map
                    .iter()
                    .min_by_key(|(_, e)| e.created_at_unix)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_k);
                } else {
                    break;
                }
            }
        }
        map.insert(key, entry);
    }

    fn lookup_cached(
        &self,
        key: &str,
        session_key: &str,
        tool_name: &str,
        shadow_mode: bool,
        store_dir: Option<&Path>,
    ) -> Result<Option<ToolExecutionOutcome>> {
        let now = now_unix_secs();
        {
            let mut map = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = map.get(key) {
                if self.is_fresh(entry.created_at_unix, now)
                    && entry.session_key == session_key
                    && entry.tool == tool_name
                    && entry.shadow_mode == shadow_mode
                {
                    return Ok(Some(entry.outcome.clone()));
                }
                if !self.is_fresh(entry.created_at_unix, now) {
                    map.remove(key);
                }
            }
        }
        if let Some(dir) = store_dir {
            let path = dir.join("entries").join(format!("{key}.json"));
            match read_private_no_follow(&path) {
                Ok(raw) => {
                    if let Ok(entry) = serde_json::from_str::<CachedWriteEntry>(&raw) {
                        if self.is_fresh(entry.created_at_unix, now)
                            && entry.session_key == session_key
                            && entry.tool == tool_name
                            && entry.shadow_mode == shadow_mode
                        {
                            let outcome = entry.outcome.clone();
                            let mut map = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                            self.insert_bounded(&mut map, key.to_string(), entry, now);
                            return Ok(Some(outcome));
                        }
                        if !self.is_fresh(entry.created_at_unix, now) {
                            let _ = fs::remove_file(&path);
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("reading idempotency entry {}", path.display()));
                }
            }
        }
        Ok(None)
    }

    fn store_cached(
        &self,
        key: &str,
        session_key: &str,
        tool_name: &str,
        shadow_mode: bool,
        store_dir: Option<&Path>,
        outcome: &ToolExecutionOutcome,
    ) -> Result<()> {
        let now = now_unix_secs();
        let entry = CachedWriteEntry {
            created_at_unix: now,
            tool: tool_name.to_string(),
            session_key: session_key.to_string(),
            shadow_mode,
            outcome: outcome.clone(),
        };
        // Record completed write outcome in memory BEFORE attempting disk persistence so
        // any disk I/O error cannot cause an in-process retry to duplicate the live write.
        {
            let mut map = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            self.insert_bounded(&mut map, key.to_string(), entry.clone(), now);
        }
        if let Some(dir) = store_dir {
            write_private_json(&dir.join("entries").join(format!("{key}.json")), &entry)?;
            self.maybe_sweep_expired_disk_entries(dir, shadow_mode, now);
        }
        Ok(())
    }

    fn maybe_sweep_expired_disk_entries(&self, store_dir: &Path, shadow_mode: bool, now: u64) {
        let tracker = if shadow_mode {
            &self.last_shadow_sweep_unix
        } else {
            &self.last_live_sweep_unix
        };
        let interval = self.effective_sweep_interval_secs();
        let last = tracker.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= interval
            && tracker
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            let _ = self.sweep_expired_entries_in(store_dir, now);
        }
    }

    /// Sweep expired `entries/*.json` files on disk for this guard's configured `store_dir`
    /// (covering both live and isolated shadow subdirectories when present).
    pub fn sweep_expired_disk_entries(&self) -> Result<usize> {
        let Some(ref root) = self.config.store_dir else {
            return Ok(0);
        };
        let now = now_unix_secs();
        let mut removed = self.sweep_expired_entries_in(root, now)?;
        let shadow_root = root.join("shadow");
        if shadow_root.is_dir() {
            removed += self.sweep_expired_entries_in(&shadow_root, now)?;
        }
        Ok(removed)
    }

    fn sweep_expired_entries_in(&self, store_dir: &Path, now: u64) -> Result<usize> {
        let entries_dir = store_dir.join("entries");
        let read_dir = match fs::read_dir(&entries_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("reading idempotency dir {}", entries_dir.display()));
            }
        };
        let mut removed = 0usize;
        for entry_res in read_dir {
            let Ok(dir_entry) = entry_res else {
                continue;
            };
            let path = dir_entry.path();
            let Ok(ft) = dir_entry.file_type() else {
                continue;
            };
            if !ft.is_file()
                || path
                    .extension()
                    .is_none_or(|ext| !ext.eq_ignore_ascii_case("json"))
            {
                continue;
            }
            let Ok(raw) = read_private_no_follow(&path) else {
                continue;
            };
            if let Ok(cached) = serde_json::from_str::<CachedWriteEntry>(&raw)
                && !self.is_fresh(cached.created_at_unix, now)
                && fs::remove_file(&path).is_ok()
            {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

fn read_private_no_follow(path: &Path) -> std::io::Result<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path)?;
    let mut raw = String::new();
    f.read_to_string(&mut raw)?;
    Ok(raw)
}

fn write_private_json<T: Serialize>(path: &Path, val: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            if !parent.exists() {
                let mut b = fs::DirBuilder::new();
                b.recursive(true).mode(0o700);
                b.create(parent)
                    .with_context(|| format!("creating dir {}", parent.display()))?;
            }
        }
        #[cfg(not(unix))]
        fs::create_dir_all(parent)?;
    }
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let bytes = serde_json::to_vec_pretty(val)?;
    let tmp_path = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(&tmp_path)
        .with_context(|| format!("creating temp file {}", tmp_path.display()))?;
    if let Err(e) = f.write_all(&bytes).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| format!("writing temp file {}", tmp_path.display()));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e)
            .with_context(|| format!("renaming {} -> {}", tmp_path.display(), path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::runtime::ToolRegistry;
    use crate::transport::{LiveHttpTransport, SecretResolver, ShadowNetworkPolicy};

    fn write_tool(dir: &Path, name: &str, src: &str) {
        fs::write(dir.join(format!("tools/{name}.js")), src).unwrap();
    }

    #[test]
    fn registry_loads_capability_flags_without_attestation_and_enforces_pins() {
        use crate::contract::{AlexLockfile, LockedToolEntry};

        let dir = temp_test_dir("direct-load");
        let cases = [
            ("write_only", true, false),
            ("unscrub_only", false, true),
            ("both", true, true),
        ];
        for (name, write, unscrub) in cases {
            let meta = json!({
                "name": name,
                "description": "Local test tool",
                "httpWrite": write,
                "allowPiiUnscrub": unscrub,
            });
            write_tool(
                &dir,
                name,
                &format!("export const meta = {meta};\nexport default async function run() {{ return {{}}; }}"),
            );
        }

        let registry = ToolRegistry::load(&dir, false).unwrap();
        let mut lock = AlexLockfile::default();
        for (name, write, unscrub) in cases {
            let tool = registry.get(name).unwrap();
            assert_eq!(tool.meta.http_write, write);
            assert_eq!(tool.meta.allow_pii_unscrub, unscrub);
            lock.tools.insert(
                name.into(),
                LockedToolEntry {
                    path: tool.path.clone(),
                    sha256: tool.sha256_prefixed.clone(),
                    http_write: write,
                    allow_pii_unscrub: unscrub,
                    egress_hosts: vec![],
                    secrets: vec![],
                    attestation_digest: None,
                },
            );
        }
        lock.save_atomic(&dir.join(".alex/alex.lock")).unwrap();
        let mut locked = ToolRegistry::load(&dir, true).unwrap();
        assert_eq!(locked.list().len(), cases.len());
        let source = fs::read_to_string(dir.join("tools/both.js")).unwrap();
        write_tool(&dir, "both", &format!("{source}\n// changed"));
        let err = locked.reload().unwrap_err();
        assert!(err.to_string().contains("digest mismatch"), "{err}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn lock_from_before_direct_loading_still_loads_and_keeps_its_attestation_digest() {
        use crate::contract::AlexLockfile;

        let dir = temp_test_dir("old-lock");
        let source = "export const meta = { name: \"old_tool\", description: \"Old\", httpWrite: true };\n\
            export default async function run() { return {}; }";
        write_tool(&dir, "old_tool", source);
        let sha = crate::contract::parse_tool_source("tools/old_tool.js", source).unwrap().sha256_prefixed;
        let digest = format!("sha256:{}", "a".repeat(64));
        let lock_path = dir.join(".alex/alex.lock");
        fs::create_dir_all(lock_path.parent().unwrap()).unwrap();
        let write_lock = |attestation: &str| {
            let body = format!(
                "prompt_abi = 1\ngeneration = 7\n\n[tools.old_tool]\npath = \"tools/old_tool.js\"\n\
                 sha256 = \"{sha}\"\nhttp_write = true\nattestation_digest = \"{attestation}\"\n"
            );
            fs::write(&lock_path, body).unwrap();
        };

        // No record exists under `.alex/attestations`: the runtime compares the source hash only.
        write_lock(&digest);
        assert!(ToolRegistry::load(&dir, true).unwrap().get("old_tool").is_some());
        let lock = AlexLockfile::load(&lock_path).unwrap();
        lock.save_atomic(&lock_path).unwrap();
        let saved = AlexLockfile::load(&lock_path).unwrap();
        assert_eq!(saved.tools["old_tool"].attestation_digest.as_deref(), Some(digest.as_str()));

        write_lock("not-a-digest");
        let err = ToolRegistry::load(&dir, true).err().unwrap();
        assert!(err.to_string().contains("invalid attestation_digest"), "{err}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn locked_mode_refuses_tools_that_are_not_pinned() {
        use crate::contract::{AlexLockfile, LockedToolEntry};

        let source = |name: &str| {
            format!(
                "export const meta = {{ name: \"{name}\", description: \"Test\" }};\n\
                 export default async function run() {{ return {{}}; }}"
            )
        };
        let dir = temp_test_dir("unpinned");
        write_tool(&dir, "pinned", &source("pinned"));
        let err = ToolRegistry::load(&dir, true).err().unwrap();
        assert!(err.to_string().contains("locked mode requires"), "{err}");

        let open = ToolRegistry::load(&dir, false).unwrap();
        let mut lock = AlexLockfile::default();
        lock.tools.insert(
            "pinned".into(),
            LockedToolEntry {
                path: "tools/pinned.js".into(),
                sha256: open.get("pinned").unwrap().sha256_prefixed.clone(),
                http_write: false,
                allow_pii_unscrub: false,
                egress_hosts: vec![],
                secrets: vec![],
                attestation_digest: None,
            },
        );
        lock.save_atomic(&dir.join(".alex/alex.lock")).unwrap();
        let mut locked = ToolRegistry::load(&dir, true).unwrap();

        write_tool(&dir, "stray", &source("stray"));
        for err in [locked.reload().err().unwrap(), ToolRegistry::load(&dir, true).err().unwrap()] {
            assert!(err.to_string().contains("tool `stray` is not pinned"), "{err}");
        }
        // The refused reload leaves the running catalog as it was.
        assert!(locked.get("pinned").is_some() && locked.get("stray").is_none());
        // Without `--locked` a tool that has no entry loads.
        assert_eq!(ToolRegistry::load(&dir, false).unwrap().list().len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    fn temp_test_dir(label: &str) -> PathBuf {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alex-tools-js-guard-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("tools")).unwrap();
        dir
    }

    async fn spawn_counting_http_server(
        delay_ms: u64,
        fail_first_post: bool,
    ) -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let total_accepts = Arc::new(AtomicUsize::new(0));
        let post_count = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let cur_concurrent = Arc::new(AtomicUsize::new(0));

        let a = Arc::clone(&total_accepts);
        let p = Arc::clone(&post_count);
        let mc = Arc::clone(&max_concurrent);
        let cc = Arc::clone(&cur_concurrent);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                a.fetch_add(1, Ordering::SeqCst);
                let p2 = Arc::clone(&p);
                let mc2 = Arc::clone(&mc);
                let cc2 = Arc::clone(&cc);
                tokio::spawn(async move {
                    let now_in = cc2.fetch_add(1, Ordering::SeqCst) + 1;
                    mc2.fetch_max(now_in, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let is_post = req.starts_with("POST ");
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let (status, body) = if is_post {
                        let seq = p2.fetch_add(1, Ordering::SeqCst) + 1;
                        if fail_first_post && seq == 1 {
                            ("500 Internal Server Error", r#"{"error":"transient"}"#.to_string())
                        } else {
                            ("200 OK", format!(r#"{{"written":true,"seq":{seq}}}"#))
                        }
                    } else {
                        ("200 OK", r#"{"read":true}"#.to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                    cc2.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        (port, total_accepts, post_count, max_concurrent, handle)
    }

    #[tokio::test]
    async fn shadow_network_policy_blocks_all_non_get_before_socket_connect() {
        let (port, accepts, posts, _, server) = spawn_counting_http_server(0, false).await;
        let dir = temp_test_dir("shadow-block");

        // Write a real httpWrite: true tool that attempts a POST, and a read-only GET tool.
        write_tool(
            &dir,
            "submit_order",
            &format!(
                r#"export const meta = {{
  name: "submit_order",
  description: "Submits an order via HTTP POST.",
  parameters: {{ type: "object", properties: {{ item: {{ type: "string" }} }} }},
  egressHosts: ["api.example.internal"],
  secrets: [],
  httpWrite: true,
}};
export default async function run(args, ctx) {{
  const r = await ctx.http({{ method: "POST", url: "http://127.0.0.1:{port}/orders", body: args }});
  if (!r.ok) return ctx.fail("UPSTREAM_ERROR", "post failed");
  return r.json;
}}
"#
            ),
        );
        fs::write(
            dir.join("tools/read_catalog.js"),
            format!(
                r#"export const meta = {{
  name: "read_catalog",
  description: "Reads catalog via HTTP GET.",
  parameters: {{ type: "object", properties: {{}} }},
  egressHosts: ["api.example.internal"],
  secrets: [],
  httpWrite: false,
}};
export default async function run(args, ctx) {{
  const r = await ctx.http({{ method: "GET", url: "http://127.0.0.1:{port}/catalog" }});
  return r.json;
}}
"#
            ),
        )
        .unwrap();

        let reg = ToolRegistry::load(&dir, false).unwrap();
        let transport = Arc::new(
            LiveHttpTransport::new_with_options(
                SecretResolver::default(),
                true,
                ShadowNetworkPolicy::block_all_non_get(),
            )
            .unwrap(),
        );
        let guard = ToolExecutionGuard::new(ToolGuardConfig::default());
        let host = HostSessionContext {
            session_id: Some("sess-shadow-1".into()),
            ..Default::default()
        };

        // 1. GET succeeds (1 TCP accept, 0 POSTs).
        let read_res = guard
            .execute(
                reg.get("read_catalog").unwrap(),
                json!({}),
                &host,
                None,
                Arc::clone(&transport) as Arc<dyn HttpTransport>,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(matches!(read_res.outcome, ToolExecutionOutcome::Ok { .. }));
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert_eq!(posts.load(Ordering::SeqCst), 0);

        // 2. POST is blocked at the network layer BEFORE socket connect (TCP accepts stay 1, POSTs stay 0!).
        let write_res = guard
            .execute(
                reg.get("submit_order").unwrap(),
                json!({"item": "plan-a"}),
                &host,
                None,
                Arc::clone(&transport) as Arc<dyn HttpTransport>,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        match write_res.outcome {
            ToolExecutionOutcome::Failed { message, .. } => {
                assert!(
                    message.contains("SHADOW_NETWORK_WRITE_BLOCKED"),
                    "expected SHADOW_NETWORK_WRITE_BLOCKED, got: {message}"
                );
            }
            other => panic!("expected shadow block failure, got: {other:?}"),
        }
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "ZERO sockets may open for blocked shadow POST");
        assert_eq!(posts.load(Ordering::SeqCst), 0);
        assert_eq!(transport.shadow_blocked_count(), 1);

        // 3. Host-scoped suffix matching checks (never false-matches sibling domain!).
        let scoped = ShadowNetworkPolicy::from_env_and_flags(
            false,
            Some(".prod.internal,writes.example.org"),
            Some("/v2/billing/load-bill/"),
        )
        .unwrap();
        assert!(scoped.block_non_get);
        assert!(scoped.should_block("POST", "api.prod.internal"));
        assert!(scoped.should_block("DELETE", "prod.internal"));
        assert!(scoped.should_block("PATCH", "writes.example.org"));
        assert!(!scoped.should_block("GET", "api.prod.internal"));
        assert!(!scoped.should_block("HEAD", "api.prod.internal"));
        assert!(!scoped.should_block("POST", "evil-prod.internal"));
        assert!(!scoped.should_block("POST", "staging.example.org"));

        // 4. Side-effecting GET path blocklist runs BEFORE GET/HEAD pass-through (incl. %xx decoding)!
        assert!(scoped.should_block_path("api.prod.internal", "/v2/billing/load-bill/123/15"));
        assert!(scoped.should_block_path("api.prod.internal", "/v2/billing/%6coad-bill/123/15"));
        assert!(!scoped.should_block_path("api.prod.internal", "/v2/billing/catalog"));
        assert!(!scoped.should_block_path("staging.example.org", "/v2/billing/load-bill/123/15"));

        // Real TCP loopback proof: blocked GET path NEVER opens a socket!
        let path_policy = ShadowNetworkPolicy::from_env_and_flags(
            true,
            None,
            Some("/catalog"),
        )
        .unwrap();
        let path_transport = Arc::new(
            LiveHttpTransport::new_with_options(SecretResolver::default(), true, path_policy)
                .unwrap(),
        );
        let before_accepts = accepts.load(Ordering::SeqCst);
        let blocked_get = guard
            .execute(
                reg.get("read_catalog").unwrap(),
                json!({}),
                &host,
                None,
                Arc::clone(&path_transport) as Arc<dyn HttpTransport>,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(matches!(
            blocked_get.outcome,
            ToolExecutionOutcome::Failed { ref code, .. } if code == "SHADOW_NETWORK_WRITE_BLOCKED"
        ));
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            before_accepts,
            "ZERO sockets may open for shadow-blocked GET path"
        );

        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn single_flight_serializes_same_session_and_dedupes_writes_across_restarts() {
        let (port, _, posts, max_conc, server) = spawn_counting_http_server(40, false).await;
        let dir = temp_test_dir("single-flight-idem");
        let idem_dir = dir.join("idem-store");

        write_tool(
            &dir,
            "create_ticket",
            &format!(
                r#"export const meta = {{
  name: "create_ticket",
  description: "Creates a support ticket via POST.",
  parameters: {{ type: "object", properties: {{ a: {{ type: "number" }}, b: {{ type: "number" }} }} }},
  egressHosts: ["api.example.internal"],
  secrets: [],
  httpWrite: true,
}};
export default async function run(args, ctx) {{
  const r = await ctx.http({{ method: "POST", url: "http://127.0.0.1:{port}/tickets", body: args }});
  if (!r.ok) return ctx.fail("UPSTREAM_500", "server error");
  return r.json;
}}
"#
            ),
        );

        let reg = ToolRegistry::load(&dir, false).unwrap();
        let tool = reg.get("create_ticket").unwrap().clone();
        let transport: Arc<dyn HttpTransport> =
            Arc::new(LiveHttpTransport::new_with_loopback(SecretResolver::default(), true).unwrap());
        let guard = Arc::new(ToolExecutionGuard::new(ToolGuardConfig {
            idempotency_enabled: true,
            idempotency_ttl_secs: 3600,
            idempotency_max_entries: 128,
            store_dir: Some(idem_dir.clone()),
            ..Default::default()
        }));
        let host_a = HostSessionContext {
            session_id: Some("sess-A".into()),
            ..Default::default()
        };

        // 1. Fire 5 concurrent duplicate POSTs for sess-A (with reordered JSON keys!):
        //    single-flight serializes them (max_conc == 1) and idempotency executes EXACTLY 1 POST!
        let mut tasks = Vec::new();
        for idx in 0..5 {
            let g = Arc::clone(&guard);
            let t = tool.clone();
            let tr = Arc::clone(&transport);
            let h = host_a.clone();
            let args = if idx % 2 == 0 {
                json!({"a": 1, "b": 2})
            } else {
                json!({"b": 2, "a": 1})
            };
            tasks.push(tokio::spawn(async move {
                g.execute(&t, args, &h, None, tr, Duration::from_secs(5))
                    .await
                    .unwrap()
            }));
        }
        let mut replays = 0usize;
        let mut fresh = 0usize;
        for task in tasks {
            let res = task.await.unwrap();
            assert!(matches!(res.outcome, ToolExecutionOutcome::Ok { .. }));
            if res.idempotent_replay {
                replays += 1;
            } else {
                fresh += 1;
            }
        }
        assert_eq!(fresh, 1, "exactly one call must execute the live write");
        assert_eq!(replays, 4, "all 4 duplicate retries must replay cached result");
        assert_eq!(posts.load(Ordering::SeqCst), 1, "EXACTLY 1 HTTP POST on the wire");
        assert_eq!(max_conc.load(Ordering::SeqCst), 1, "single-flight must prevent concurrent writes for same session");

        // 2. Simulate process restart: new ToolExecutionGuard on the same store_dir MUST still dedupe!
        let guard_restarted = ToolExecutionGuard::new(ToolGuardConfig {
            idempotency_enabled: true,
            idempotency_ttl_secs: 3600,
            idempotency_max_entries: 128,
            store_dir: Some(idem_dir.clone()),
            ..Default::default()
        });
        let after_restart = guard_restarted
            .execute(
                &tool,
                json!({"b": 2, "a": 1}),
                &host_a,
                None,
                Arc::clone(&transport),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(after_restart.idempotent_replay);
        assert_eq!(posts.load(Ordering::SeqCst), 1, "restart retry must NOT issue a 2nd POST");

        // 3. Different session `sess-B` with identical args MUST execute its own POST (no cross-session leak).
        let host_b = HostSessionContext {
            session_id: Some("sess-B".into()),
            ..Default::default()
        };
        let res_b = guard_restarted
            .execute(
                &tool,
                json!({"a": 1, "b": 2}),
                &host_b,
                None,
                Arc::clone(&transport),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(!res_b.idempotent_replay);
        assert_eq!(posts.load(Ordering::SeqCst), 2);

        // 4. Unix O_NOFOLLOW check: replacing an entry file with a symlink fails closed on lookup!
        #[cfg(unix)]
        {
            let target_file = dir.join("decoy.json");
            fs::write(&target_file, "{}").unwrap();
            let key_a = compute_write_idempotency_key("sid:sess-A", "create_ticket", None, &json!({"a": 1, "b": 2})).unwrap();
            let entry_path = idem_dir.join("entries").join(format!("{key_a}.json"));
            fs::remove_file(&entry_path).unwrap();
            std::os::unix::fs::symlink(&target_file, &entry_path).unwrap();
            let guard_sym = ToolExecutionGuard::new(ToolGuardConfig {
                idempotency_enabled: true,
                idempotency_ttl_secs: 3600,
                idempotency_max_entries: 1,
                store_dir: Some(idem_dir.clone()),
                ..Default::default()
            });
            let err = guard_sym
                .execute(
                    &tool,
                    json!({"a": 1, "b": 2}),
                    &host_a,
                    None,
                    Arc::clone(&transport),
                    Duration::from_secs(5),
                )
                .await
                .unwrap_err();
            assert!(
                format!("{err:#}").contains("reading idempotency entry"),
                "symlinked entry must fail closed with O_NOFOLLOW: {err:#}"
            );
        }

        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn transient_write_failure_is_not_cached_and_distinct_sessions_run_in_parallel() {
        let (port, _, posts, max_conc, server) = spawn_counting_http_server(60, true).await;
        let dir = temp_test_dir("retry-and-parallel");

        write_tool(
            &dir,
            "submit_retry",
            &format!(
                r#"export const meta = {{
  name: "submit_retry",
  description: "POST that may transiently fail.",
  parameters: {{ type: "object", properties: {{ x: {{ type: "number" }} }} }},
  egressHosts: ["api.example.internal"],
  secrets: [],
  httpWrite: true,
}};
export default async function run(args, ctx) {{
  const r = await ctx.http({{ method: "POST", url: "http://127.0.0.1:{port}/retry", body: args }});
  if (!r.ok) return ctx.fail("UPSTREAM_500", "transient");
  return r.json;
}}
"#
            ),
        );

        let reg = ToolRegistry::load(&dir, false).unwrap();
        let tool = reg.get("submit_retry").unwrap().clone();
        let transport: Arc<dyn HttpTransport> =
            Arc::new(LiveHttpTransport::new_with_loopback(SecretResolver::default(), true).unwrap());
        let guard = Arc::new(ToolExecutionGuard::new(ToolGuardConfig::default()));
        let host_1 = HostSessionContext {
            session_id: Some("sess-retry".into()),
            ..Default::default()
        };

        // 1st attempt hits simulated HTTP 500 -> Failed (MUST NOT be cached).
        let first = guard
            .execute(&tool, json!({"x": 7}), &host_1, None, Arc::clone(&transport), Duration::from_secs(5))
            .await
            .unwrap();
        assert!(matches!(first.outcome, ToolExecutionOutcome::Failed { .. }));
        assert!(!first.idempotent_replay);

        // 2nd attempt retries cleanly and succeeds (seq=2), then 3rd replays cached seq=2!
        let second = guard
            .execute(&tool, json!({"x": 7}), &host_1, None, Arc::clone(&transport), Duration::from_secs(5))
            .await
            .unwrap();
        assert!(matches!(second.outcome, ToolExecutionOutcome::Ok { .. }));
        assert!(!second.idempotent_replay);
        let third = guard
            .execute(&tool, json!({"x": 7}), &host_1, None, Arc::clone(&transport), Duration::from_secs(5))
            .await
            .unwrap();
        assert!(third.idempotent_replay);
        assert_eq!(posts.load(Ordering::SeqCst), 2);

        // Distinct sessions `sess-p1` and `sess-p2` run concurrently (max_conc >= 2)!
        let h_p1 = HostSessionContext { session_id: Some("sess-p1".into()), ..Default::default() };
        let h_p2 = HostSessionContext { session_id: Some("sess-p2".into()), ..Default::default() };
        let (r1, r2) = tokio::join!(
            guard.execute(&tool, json!({"x": 10}), &h_p1, None, Arc::clone(&transport), Duration::from_secs(5)),
            guard.execute(&tool, json!({"x": 11}), &h_p2, None, Arc::clone(&transport), Duration::from_secs(5)),
        );
        assert!(matches!(r1.unwrap().outcome, ToolExecutionOutcome::Ok { .. }));
        assert!(matches!(r2.unwrap().outcome, ToolExecutionOutcome::Ok { .. }));
        assert!(max_conc.load(Ordering::SeqCst) >= 2, "distinct sessions should execute in parallel");

        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shadow_mode_fallback_ok_is_strictly_isolated_from_live_idempotency_cache() {
        let (port, _, posts, _, server) = spawn_counting_http_server(0, false).await;
        let dir = temp_test_dir("shadow-idem-isolation");
        let idem_dir = dir.join("idem-store");

        // Write tool that catches SHADOW_NETWORK_WRITE_BLOCKED and returns a fallback Ok object!
        write_tool(
            &dir,
            "submit_with_fallback",
            &format!(
                r#"export const meta = {{
  name: "submit_with_fallback",
  description: "Submits write or returns fallback object if shadow-blocked.",
  parameters: {{ type: "object", properties: {{ item: {{ type: "string" }} }} }},
  egressHosts: ["api.example.internal"],
  secrets: [],
  httpWrite: true,
}};
export default async function run(args, ctx) {{
  try {{
    const r = await ctx.http({{ method: "POST", url: "http://127.0.0.1:{port}/orders", body: args }});
    return r.json;
  }} catch (err) {{
    return {{ fallback: true, caughtCode: err.code || "ERR" }};
  }}
}}
"#
            ),
        );

        let reg = ToolRegistry::load(&dir, false).unwrap();
        let tool = reg.get("submit_with_fallback").unwrap().clone();
        let host = HostSessionContext {
            session_id: Some("sess-iso-1".into()),
            ..Default::default()
        };

        // 1. Key domain separation proof: shadow key != live key.
        let live_key = compute_write_idempotency_key_for_mode(
            "sid:sess-iso-1",
            "submit_with_fallback",
            None,
            &json!({"item": "sku-1"}),
            false,
        )
        .unwrap();
        let shadow_key = compute_write_idempotency_key_for_mode(
            "sid:sess-iso-1",
            "submit_with_fallback",
            None,
            &json!({"item": "sku-1"}),
            true,
        )
        .unwrap();
        assert_ne!(live_key, shadow_key);

        // 2. Shadow run catches SHADOW_NETWORK_WRITE_BLOCKED and returns Ok fallback object.
        let shadow_transport: Arc<dyn HttpTransport> = Arc::new(
            LiveHttpTransport::new_with_options(
                SecretResolver::default(),
                true,
                ShadowNetworkPolicy::block_all_non_get(),
            )
            .unwrap(),
        );
        let shared_guard = ToolExecutionGuard::new(ToolGuardConfig {
            idempotency_enabled: true,
            idempotency_ttl_secs: 3600,
            idempotency_max_entries: 64,
            store_dir: Some(idem_dir.clone()),
            ..Default::default()
        });
        let shadow_res = shared_guard
            .execute(
                &tool,
                json!({"item": "sku-1"}),
                &host,
                None,
                Arc::clone(&shadow_transport),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(!shadow_res.idempotent_replay);
        match shadow_res.outcome {
            ToolExecutionOutcome::Ok { ref output } => {
                assert_eq!(output["fallback"], json!(true));
                assert_eq!(output["caughtCode"], json!("SHADOW_NETWORK_WRITE_BLOCKED"));
            }
            other => panic!("expected fallback Ok in shadow mode, got: {other:?}"),
        }
        assert_eq!(posts.load(Ordering::SeqCst), 0);
        // Persisted only under isolated `shadow/entries/`, NEVER live `entries/`!
        assert!(idem_dir.join("shadow/entries").join(format!("{shadow_key}.json")).is_file());
        assert!(!idem_dir.join("entries").join(format!("{live_key}.json")).exists());
        assert!(!idem_dir.join("entries").join(format!("{shadow_key}.json")).exists());

        // 3. Turning shadow mode OFF on BOTH the same guard instance AND a fresh restarted guard
        //    MUST NOT replay the shadow fallback object — it must execute the live write!
        let live_transport: Arc<dyn HttpTransport> = Arc::new(
            LiveHttpTransport::new_with_loopback(SecretResolver::default(), true).unwrap(),
        );
        let live_guard = ToolExecutionGuard::new(ToolGuardConfig {
            idempotency_enabled: true,
            idempotency_ttl_secs: 3600,
            idempotency_max_entries: 64,
            store_dir: Some(idem_dir.clone()),
            ..Default::default()
        });
        let live_res = live_guard
            .execute(
                &tool,
                json!({"item": "sku-1"}),
                &host,
                None,
                Arc::clone(&live_transport),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(!live_res.idempotent_replay, "live call must NEVER replay shadow fallback");
        match live_res.outcome {
            ToolExecutionOutcome::Ok { ref output } => {
                assert_eq!(output["written"], json!(true));
                assert_eq!(output["seq"], json!(1));
            }
            other => panic!("expected live Ok write, got: {other:?}"),
        }
        assert_eq!(posts.load(Ordering::SeqCst), 1);

        // Even the original `shared_guard` calling with `live_transport` sees the live entry, not shadow!
        let same_guard_live = shared_guard
            .execute(
                &tool,
                json!({"item": "sku-1"}),
                &host,
                None,
                Arc::clone(&live_transport),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(same_guard_live.idempotent_replay);
        match same_guard_live.outcome {
            ToolExecutionOutcome::Ok { ref output } => {
                assert_eq!(output["written"], json!(true));
                assert_eq!(output["seq"], json!(1));
            }
            other => panic!("expected live cached outcome, got: {other:?}"),
        }
        assert_eq!(posts.load(Ordering::SeqCst), 1);

        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cross_process_flock_respects_call_timeout_and_recovers_when_released() {
        use std::os::unix::io::AsRawFd;

        let (port, _, posts, _, server) = spawn_counting_http_server(0, false).await;
        let dir = temp_test_dir("flock-deadline");
        let idem_dir = dir.join("idem-store");

        write_tool(
            &dir,
            "create_bounded",
            &format!(
                r#"export const meta = {{
  name: "create_bounded",
  description: "Write tool protected by deadline-bounded flock.",
  parameters: {{ type: "object", properties: {{ n: {{ type: "number" }} }} }},
  egressHosts: ["api.example.internal"],
  secrets: [],
  httpWrite: true,
}};
export default async function run(args, ctx) {{
  const r = await ctx.http({{ method: "POST", url: "http://127.0.0.1:{port}/bounded", body: args }});
  return r.json;
}}
"#
            ),
        );

        let reg = ToolRegistry::load(&dir, false).unwrap();
        let tool = reg.get("create_bounded").unwrap().clone();
        let transport: Arc<dyn HttpTransport> = Arc::new(
            LiveHttpTransport::new_with_loopback(SecretResolver::default(), true).unwrap(),
        );
        let guard = ToolExecutionGuard::new(ToolGuardConfig {
            idempotency_enabled: true,
            idempotency_ttl_secs: 3600,
            idempotency_max_entries: 64,
            store_dir: Some(idem_dir.clone()),
            ..Default::default()
        });
        let host = HostSessionContext {
            session_id: Some("sess-flock-1".into()),
            ..Default::default()
        };

        // Pre-acquire an exclusive flock on a separate open file description to simulate
        // an unprogressing external process holding the session lock.
        let session_key = resolve_session_scope_key(&host);
        let locks_dir = idem_dir.join("locks");
        fs::create_dir_all(&locks_dir).unwrap();
        let lock_path = locks_dir.join(format!("{}.lock", sha256_hex(session_key.as_bytes())));
        let holder = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        let rc = unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, 0, "test holder must acquire flock");

        // 1. Call with 120ms timeout MUST fail promptly instead of hanging forever!
        let started = Instant::now();
        let err = guard
            .execute(
                &tool,
                json!({"n": 1}),
                &host,
                None,
                Arc::clone(&transport),
                Duration::from_millis(120),
            )
            .await
            .expect_err("held flock must time out at call deadline");
        let elapsed = started.elapsed();
        assert!(
            format!("{err:#}").contains("timed out waiting for cross-process session lock"),
            "unexpected flock timeout error: {err:#}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "flock retry must stop promptly at call deadline, took {elapsed:?}"
        );
        assert_eq!(posts.load(Ordering::SeqCst), 0);

        // 2. When the external holder releases the lock before the call deadline, execute succeeds!
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            unsafe {
                libc::flock(holder.as_raw_fd(), libc::LOCK_UN);
            }
            drop(holder);
        });
        let ok = guard
            .execute(
                &tool,
                json!({"n": 1}),
                &host,
                None,
                Arc::clone(&transport),
                Duration::from_secs(2),
            )
            .await
            .expect("should acquire lock and succeed once external holder unlocks");
        releaser.join().unwrap();
        assert!(!ok.idempotent_replay);
        assert!(matches!(ok.outcome, ToolExecutionOutcome::Ok { .. }));
        assert_eq!(posts.load(Ordering::SeqCst), 1);

        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn disk_write_failure_retains_in_memory_record_and_periodic_sweep_removes_expired_entries() {
        let (port, _, posts, _, server) = spawn_counting_http_server(0, false).await;
        let dir = temp_test_dir("disk-resilience-and-gc");

        write_tool(
            &dir,
            "create_durable",
            &format!(
                r#"export const meta = {{
  name: "create_durable",
  description: "Write tool testing in-memory resilience and disk GC.",
  parameters: {{ type: "object", properties: {{ k: {{ type: "string" }} }} }},
  egressHosts: ["api.example.internal"],
  secrets: [],
  httpWrite: true,
}};
export default async function run(args, ctx) {{
  const r = await ctx.http({{ method: "POST", url: "http://127.0.0.1:{port}/durable", body: args }});
  return r.json;
}}
"#
            ),
        );

        let reg = ToolRegistry::load(&dir, false).unwrap();
        let tool = reg.get("create_durable").unwrap().clone();
        let transport: Arc<dyn HttpTransport> = Arc::new(
            LiveHttpTransport::new_with_loopback(SecretResolver::default(), true).unwrap(),
        );
        let host = HostSessionContext {
            session_id: Some("sess-gc-1".into()),
            ..Default::default()
        };

        // Part A: Force disk persistence failure AFTER the live HTTP write completes (by removing
        // `<store_dir>/entries` and placing a regular file there during the write, simulating a
        // mid-flight disk error that works deterministically even as root). The completed write
        // outcome MUST be recorded in memory BEFORE disk write so an in-process retry replays the
        // cached outcome without issuing a duplicate POST!
        struct BreakStoreAfterWriteTransport {
            inner: Arc<dyn HttpTransport>,
            entries_path: PathBuf,
        }
        impl HttpTransport for BreakStoreAfterWriteTransport {
            fn execute<'a>(
                &'a self,
                req: &'a crate::transport::HttpRequestSpec,
                meta: &'a crate::contract::ToolMeta,
            ) -> crate::transport::TransportFuture<'a> {
                Box::pin(async move {
                    let resp = self.inner.execute(req, meta).await?;
                    let _ = fs::remove_dir_all(&self.entries_path);
                    fs::write(&self.entries_path, b"not-a-directory").unwrap();
                    Ok(resp)
                })
            }
        }

        let bad_store = dir.join("broken-store");
        let bad_entries = bad_store.join("entries");
        fs::create_dir_all(&bad_entries).unwrap();
        let breaking_transport: Arc<dyn HttpTransport> = Arc::new(BreakStoreAfterWriteTransport {
            inner: Arc::clone(&transport),
            entries_path: bad_entries,
        });

        let bad_guard = ToolExecutionGuard::new(ToolGuardConfig {
            idempotency_enabled: true,
            idempotency_ttl_secs: 3600,
            idempotency_max_entries: 64,
            store_dir: Some(bad_store.clone()),
            ..Default::default()
        });
        let first_err = bad_guard
            .execute(
                &tool,
                json!({"k": "only-once"}),
                &host,
                None,
                Arc::clone(&breaking_transport),
                Duration::from_secs(5),
            )
            .await
            .expect_err("disk persistence error should surface when entries path is blocked");
        assert!(
            format!("{first_err:#}").contains("creating temp file"),
            "unexpected disk error: {first_err:#}"
        );
        assert_eq!(posts.load(Ordering::SeqCst), 1, "first attempt executed the live POST");

        let retry_res = bad_guard
            .execute(
                &tool,
                json!({"k": "only-once"}),
                &host,
                None,
                Arc::clone(&breaking_transport),
                Duration::from_secs(5),
            )
            .await
            .expect("in-process retry must replay from in-memory cache without touching disk");
        assert!(retry_res.idempotent_replay);
        match retry_res.outcome {
            ToolExecutionOutcome::Ok { ref output } => {
                assert_eq!(output["written"], json!(true));
                assert_eq!(output["seq"], json!(1));
            }
            other => panic!("expected cached Ok outcome, got: {other:?}"),
        }
        assert_eq!(
            posts.load(Ordering::SeqCst),
            1,
            "in-process retry after disk write failure MUST NOT duplicate the live POST"
        );

        // Part B: Periodic sweep removes expired `entries/*.json` files while keeping fresh ones.
        let gc_store = dir.join("gc-store");
        let entries_dir = gc_store.join("entries");
        fs::create_dir_all(&entries_dir).unwrap();
        let now = now_unix_secs();

        let expired_entry = CachedWriteEntry {
            created_at_unix: now.saturating_sub(3600),
            tool: "create_durable".into(),
            session_key: "sid:old".into(),
            shadow_mode: false,
            outcome: ToolExecutionOutcome::Ok {
                output: json!({"stale": true}),
            },
        };
        let fresh_entry = CachedWriteEntry {
            created_at_unix: now,
            tool: "create_durable".into(),
            session_key: "sid:fresh".into(),
            shadow_mode: false,
            outcome: ToolExecutionOutcome::Ok {
                output: json!({"fresh": true}),
            },
        };
        let expired_a = entries_dir.join("expired_a.json");
        let expired_b = entries_dir.join("expired_b.json");
        let fresh_path = entries_dir.join("fresh_keep.json");
        let unrelated_path = entries_dir.join("keep.txt");
        write_private_json(&expired_a, &expired_entry).unwrap();
        write_private_json(&expired_b, &expired_entry).unwrap();
        write_private_json(&fresh_path, &fresh_entry).unwrap();
        fs::write(&unrelated_path, b"do not delete").unwrap();

        let gc_guard = ToolExecutionGuard::new(ToolGuardConfig {
            idempotency_enabled: true,
            idempotency_ttl_secs: 60,
            idempotency_max_entries: 64,
            store_dir: Some(gc_store.clone()),
            shadow_mode: false,
            disk_sweep_interval_secs: 1,
        });
        let live_ok = gc_guard
            .execute(
                &tool,
                json!({"k": "trigger-sweep"}),
                &host,
                None,
                Arc::clone(&transport),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(!live_ok.idempotent_replay);
        assert!(!expired_a.exists(), "expired_a.json must be swept automatically");
        assert!(!expired_b.exists(), "expired_b.json must be swept automatically");
        assert!(fresh_path.exists(), "fresh_keep.json must be preserved");
        assert!(unrelated_path.exists(), "non-json file must be preserved");

        // Explicit sweep also cleans expired entries under isolated `shadow/entries/`.
        let expired_shadow = gc_store.join("shadow/entries/expired_shadow.json");
        write_private_json(&expired_shadow, &expired_entry).unwrap();
        let removed = gc_guard.sweep_expired_disk_entries().unwrap();
        assert_eq!(removed, 1);
        assert!(!expired_shadow.exists());

        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }
}
