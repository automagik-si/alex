//! Per-session single-flight serialization and write-tool idempotency for `plugins/tools-js`.
//!
//! Guarantees:
//! 1. **Per-session single-flight lock (`SessionSingleFlight`):** Concurrent tool calls for the
//!    same authenticated session (`session_id` -> `session_phone` -> `principal` -> anonymous
//!    fallback) execute strictly sequentially, while distinct sessions execute in parallel. When
//!    a persistent `store_dir` is configured, an OS-level `flock(LOCK_EX)` also serializes
//!    separate processes touching the same session.
//! 2. **Write-tool idempotency (`ToolExecutionGuard`):** For any tool declaring `httpWrite: true`,
//!    identical retries (matched by explicit host-supplied `idempotency_key` or SHA-256 of
//!    `(session_key, tool_name, canonical_json(args))`) inside the TTL window return the cached
//!    `ToolExecutionOutcome::Ok` without re-executing QuickJS or issuing a duplicate HTTP write.
//!    Transient `ToolExecutionOutcome::Failed` outcomes are never cached so real retries succeed.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::contract::{HostSessionContext, ParsedToolFile};
use crate::runtime::{ToolExecutionOutcome, execute_tool_js_with_context};
use crate::transport::HttpTransport;

pub const DEFAULT_IDEMPOTENCY_TTL_SECS: u64 = 3600;
pub const DEFAULT_IDEMPOTENCY_MAX_ENTRIES: usize = 10_000;
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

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

/// Compute a deterministic SHA-256 idempotency key scoped strictly to `(session_key, tool_name)`.
pub fn compute_write_idempotency_key(
    session_key: &str,
    tool_name: &str,
    explicit_key: Option<&str>,
    args: &Value,
) -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"alex-tools-js.write-idempotency.v1\0");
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
    // SAFETY: `file` is a valid open file descriptor.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        bail!(
            "flock failed on {}: {}",
            lock_path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(CrossProcessLockGuard { file })
}

#[cfg(not(unix))]
struct CrossProcessLockGuard;

#[cfg(not(unix))]
fn acquire_cross_process_session_lock(
    _store_dir: &Path,
    _session_key: &str,
) -> Result<CrossProcessLockGuard> {
    Ok(CrossProcessLockGuard)
}

#[derive(Debug, Clone)]
pub struct ToolGuardConfig {
    pub idempotency_enabled: bool,
    pub idempotency_ttl_secs: u64,
    pub idempotency_max_entries: usize,
    pub store_dir: Option<PathBuf>,
}

impl Default for ToolGuardConfig {
    fn default() -> Self {
        Self {
            idempotency_enabled: true,
            idempotency_ttl_secs: DEFAULT_IDEMPOTENCY_TTL_SECS,
            idempotency_max_entries: DEFAULT_IDEMPOTENCY_MAX_ENTRIES,
            store_dir: None,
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
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedWriteEntry {
    created_at_unix: u64,
    tool: String,
    session_key: String,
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
}

impl ToolExecutionGuard {
    pub fn new(config: ToolGuardConfig) -> Self {
        Self {
            single_flight: SessionSingleFlight::new(),
            config,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Execute `tool` under the per-session single-flight lock, deduplicating `httpWrite: true`
    /// calls by `(session_key, tool_name, explicit_idempotency_key | canonical_args_sha256)`.
    pub async fn execute(
        &self,
        tool: &ParsedToolFile,
        args: Value,
        host_ctx: &HostSessionContext,
        explicit_idempotency_key: Option<&str>,
        transport: Arc<dyn HttpTransport>,
        timeout: Duration,
    ) -> Result<GuardedToolResult> {
        let session_key = resolve_session_scope_key(host_ctx);
        // 1. In-process per-session single-flight lock (serializes overlapping calls for this session).
        let _inproc_guard = self.single_flight.lock(&session_key).await;

        // 2. Optional cross-process per-session file lock (when disk-backed store_dir is set).
        let _xproc_guard = if let Some(dir) = self.config.store_dir.clone() {
            let sk = session_key.clone();
            Some(
                tokio::task::spawn_blocking(move || acquire_cross_process_session_lock(&dir, &sk))
                    .await
                    .context("joining cross-process session lock task")??,
            )
        } else {
            None
        };

        let is_write_idempotent = tool.meta.http_write && self.config.idempotency_enabled;
        let idem_key = if is_write_idempotent {
            Some(compute_write_idempotency_key(
                &session_key,
                &tool.meta.name,
                explicit_idempotency_key,
                &args,
            )?)
        } else {
            None
        };

        // 3. Check idempotency cache (in-memory first, then optional disk-backed store) UNDER lock.
        if let Some(ref key) = idem_key
            && let Some(cached) = self.lookup_cached(key, &session_key, &tool.meta.name)?
        {
            return Ok(GuardedToolResult {
                outcome: cached,
                idempotent_replay: true,
                idempotency_key: idem_key,
            });
        }

        // 4. Execute tool once under the single-flight lock.
        let outcome =
            execute_tool_js_with_context(tool, args, host_ctx, transport, timeout).await?;

        // 5. Persist ONLY `ToolExecutionOutcome::Ok` write outcomes (never cache transient errors).
        if let Some(ref key) = idem_key
            && matches!(outcome, ToolExecutionOutcome::Ok { .. })
        {
            self.store_cached(key, &session_key, &tool.meta.name, &outcome)?;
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
    ) -> Result<Option<ToolExecutionOutcome>> {
        let now = now_unix_secs();
        {
            let mut map = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = map.get(key) {
                if self.is_fresh(entry.created_at_unix, now)
                    && entry.session_key == session_key
                    && entry.tool == tool_name
                {
                    return Ok(Some(entry.outcome.clone()));
                }
                map.remove(key);
            }
        }
        if let Some(ref dir) = self.config.store_dir {
            let path = dir.join("entries").join(format!("{key}.json"));
            match read_private_no_follow(&path) {
                Ok(raw) => {
                    if let Ok(entry) = serde_json::from_str::<CachedWriteEntry>(&raw) {
                        if self.is_fresh(entry.created_at_unix, now)
                            && entry.session_key == session_key
                            && entry.tool == tool_name
                        {
                            let outcome = entry.outcome.clone();
                            let mut map = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                            self.insert_bounded(&mut map, key.to_string(), entry, now);
                            return Ok(Some(outcome));
                        }
                        let _ = fs::remove_file(&path);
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
        outcome: &ToolExecutionOutcome,
    ) -> Result<()> {
        let now = now_unix_secs();
        let entry = CachedWriteEntry {
            created_at_unix: now,
            tool: tool_name.to_string(),
            session_key: session_key.to_string(),
            outcome: outcome.clone(),
        };
        if let Some(ref dir) = self.config.store_dir {
            write_private_json(&dir.join("entries").join(format!("{key}.json")), &entry)?;
        }
        let mut map = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        self.insert_bounded(&mut map, key.to_string(), entry, now);
        Ok(())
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
    f.write_all(&bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_path, path)
        .with_context(|| format!("renaming {} -> {}", tmp_path.display(), path.display()))?;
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
}
