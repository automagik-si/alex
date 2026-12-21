//! Cordis-inspired static `profile.toml` + `plugin.toml` composition resolver, host-owned
//! capability grant store (`$ALEX_DIR/runtime/grants.json`), and atomic `PluginGeneration`
//! host for Escape Velocity.
//!
//! Security & Reliability Invariants:
//! 1. **Layered composition:** `Base -> App Bundle(s) -> repo/profile.toml + repo/plugins/<id>/plugin.toml`.
//! 2. **Fail-loud static graph resolution:** detects ABI mismatches, invalid/escaping paths,
//!    missing required providers, duplicate providers, version mismatches, and dependency cycles
//!    BEFORE activation — producing a structured [`PluginCompositionReport`] for
//!    `/_alex/plugins/status` (zero silent blanks!).
//! 3. **Host-owned capability grants:** reads approved grants strictly from
//!    `$ALEX_DIR/runtime/grants.json` (OUTSIDE writable `repo/`!), bound to
//!    `(plugin_id, capability, digest_or_scope)`. A plugin manifest can *request* `task.spawn`,
//!    `arca.request`, `evaluator.write`, `http.write`, `repo.read`, or `secret:*`, but can NEVER
//!    grant them to itself!
//! 4. **Atomic generation swap + instant rollback:** builds a complete validated
//!    [`PluginGeneration`] with pinned source bytes and deterministic `graph_hash`, promotes it
//!    atomically, and retains the previous generation for zero-I/O rollback.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Frozen plugin manifest ABI version.
pub const ALEX_PLUGIN_ABI_V1: &str = "alex.plugin.v1";
pub const PROFILE_SCHEMA_VERSION_V1: u32 = 1;
pub const GRANTS_SCHEMA_VERSION_V1: u32 = 1;

/// Layer from which a plugin definition originated (higher layers override lower layers by ID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum CompositionLayer {
    Base,
    AppBundle(String),
    Local,
}

/// HTTP ingress visibility/auth policy for a plugin mount or endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginHttpVisibility {
    /// Default fail-closed: only authenticated Owner sessions may invoke this route.
    #[default]
    Owner,
    /// Authenticated Owner OR a plugin-scoped capability link token.
    Link,
    /// Publicly reachable without session credentials (still sandboxed & header-redacted).
    Public,
}

/// Per-plugin override entry inside `repo/profile.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfilePluginOverride {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub config: serde_json::Value,
}

/// Layered profile definition (`$ALEX_DIR/repo/profile.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileManifest {
    #[serde(default = "default_profile_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub bundles: Vec<String>,
    #[serde(default)]
    pub plugins: BTreeMap<String, ProfilePluginOverride>,
}

fn default_profile_schema_version() -> u32 {
    PROFILE_SCHEMA_VERSION_V1
}

impl Default for ProfileManifest {
    fn default() -> Self {
        Self {
            schema_version: PROFILE_SCHEMA_VERSION_V1,
            bundles: Vec::new(),
            plugins: BTreeMap::new(),
        }
    }
}

/// Flexible TOML representation for `[inject]` `required` / `optional`:
/// accepts either a list of `"service"` / `"service@version"` strings OR a `{ service = "version" }` table.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ServiceRequirementSpec {
    #[default]
    Empty,
    List(Vec<String>),
    Map(BTreeMap<String, String>),
}

impl ServiceRequirementSpec {
    /// Normalize into `(service_name, optional_version_constraint)` pairs.
    pub fn into_entries(&self) -> Vec<(String, Option<String>)> {
        match self {
            Self::Empty => Vec::new(),
            Self::List(items) => items
                .iter()
                .filter_map(|raw| {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        return None;
                    }
                    if let Some((svc, ver)) = trimmed.split_once('@') {
                        let s = svc.trim().to_string();
                        let v = ver.trim().to_string();
                        Some((s, if v.is_empty() { None } else { Some(v) }))
                    } else {
                        Some((trimmed.to_string(), None))
                    }
                })
                .collect(),
            Self::Map(map) => map
                .iter()
                .map(|(k, v)| {
                    let trimmed = v.trim();
                    (
                        k.trim().to_string(),
                        if trimmed.is_empty() || trimmed == "*" {
                            None
                        } else {
                            Some(trimmed.to_string())
                        },
                    )
                })
                .collect(),
        }
    }
}

/// `[inject]` section of `plugin.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginInjectSpec {
    #[serde(default)]
    pub required: ServiceRequirementSpec,
    #[serde(default)]
    pub optional: ServiceRequirementSpec,
}

/// Optional per-endpoint override inside `[[http.endpoints]]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginHttpEndpointSpec {
    pub path: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub visibility: Option<PluginHttpVisibility>,
}

/// `[http]` section of `plugin.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginHttpManifest {
    #[serde(default)]
    pub prefix: Option<String>,
    pub handler: String,
    #[serde(default)]
    pub visibility: PluginHttpVisibility,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub endpoints: Vec<PluginHttpEndpointSpec>,
}

/// `[permissions]` section of `plugin.toml` (requests ONLY — never self-granted!).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginPermissionsManifest {
    #[serde(default)]
    pub requested: Vec<String>,
    #[serde(default)]
    pub egress_hosts: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub http_write: bool,
}

/// Full `plugin.toml` manifest schema (`abi = "alex.plugin.v1"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub abi: String,
    pub id: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub provides: BTreeMap<String, String>,
    #[serde(default)]
    pub inject: PluginInjectSpec,
    #[serde(default)]
    pub ui: BTreeMap<String, String>,
    #[serde(default)]
    pub tools: BTreeMap<String, String>,
    #[serde(default)]
    pub http: Option<PluginHttpManifest>,
    #[serde(default)]
    pub permissions: PluginPermissionsManifest,
}

/// One host-approved capability grant stored in `$ALEX_DIR/runtime/grants.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostCapabilityGrant {
    pub plugin_id: String,
    pub capability: String,
    /// Optional bundle digest pin (`sha256:...`). If present, grant applies ONLY when the
    /// plugin's pinned bundle digest matches exactly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Optional scope qualifier (e.g. `workspace:identity`, `arca:service`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_at_ms: Option<u64>,
}

/// Host-owned grants file (`$ALEX_DIR/runtime/grants.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostGrantsFile {
    #[serde(default = "default_grants_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub grants: Vec<HostCapabilityGrant>,
}

fn default_grants_schema_version() -> u32 {
    GRANTS_SCHEMA_VERSION_V1
}

impl Default for HostGrantsFile {
    fn default() -> Self {
        Self {
            schema_version: GRANTS_SCHEMA_VERSION_V1,
            grants: Vec::new(),
        }
    }
}

/// Severity of a static composition diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
}

/// Structured category for fail-loud composition diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticKind {
    InvalidProfile,
    InvalidManifest,
    AbiMismatch,
    MissingAsset,
    PathTraversal,
    DuplicateProvider,
    MissingRequiredProvider,
    VersionMismatch,
    DependencyCycle,
    InvalidGrantsStore,
    UnapprovedPermission,
}

/// Single diagnostic surfaced in [`PluginCompositionReport`] (for `/_alex/plugins/status` & UI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompositionDiagnostic {
    pub severity: DiagnosticSeverity,
    pub kind: DiagnosticKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Summary of one resolved plugin in [`PluginCompositionReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedPluginSummary {
    pub id: String,
    pub version: String,
    pub layer: CompositionLayer,
    pub bundle_digest: String,
    pub provides: BTreeMap<String, String>,
    pub resolved_injects: BTreeMap<String, String>,
    pub missing_optional: Vec<String>,
    pub requested_permissions: Vec<String>,
    pub granted_permissions: Vec<String>,
    pub denied_permissions: Vec<String>,
    pub ui_slots: BTreeMap<String, String>,
    pub tools: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_visibility: Option<PluginHttpVisibility>,
}

/// Structured composition report returned for `/_alex/plugins/status` and UI diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginCompositionReport {
    pub ok: bool,
    pub generation_id: u64,
    pub graph_hash: String,
    pub activation_order: Vec<String>,
    pub disabled_plugins: Vec<String>,
    pub plugins: BTreeMap<String, ResolvedPluginSummary>,
    pub diagnostics: Vec<CompositionDiagnostic>,
}

/// Resolved HTTP mount metadata pinned in a [`LoadedPlugin`].
#[derive(Debug, Clone)]
pub struct PluginHttpMount {
    pub prefix: String,
    pub handler_path: String,
    pub handler_source: String,
    pub visibility: PluginHttpVisibility,
    pub routes: Vec<String>,
    pub endpoints: Vec<PluginHttpEndpointSpec>,
}

/// Fully validated, source-pinned plugin inside an immutable [`PluginGeneration`].
#[derive(Debug, Clone)]
pub struct LoadedPlugin {
    pub id: String,
    pub layer: CompositionLayer,
    pub manifest: PluginManifest,
    pub config: serde_json::Value,
    pub bundle_digest: String,
    /// Exact pinned bytes of `plugin.toml` and every declared `ui`/`tools`/`http` asset.
    pub pinned_files: BTreeMap<String, Vec<u8>>,
    /// Host-approved effective capabilities (NEVER self-granted for privileged capabilities!).
    pub effective_grants: BTreeSet<String>,
    /// Matching grant records (preserving optional `scope` / `digest` metadata).
    pub grant_records: Vec<HostCapabilityGrant>,
    /// Optional resolved HTTP ingress mount.
    pub http_mount: Option<PluginHttpMount>,
}

/// Immutable, atomically-swapped plugin runtime generation.
#[derive(Debug, Clone)]
pub struct PluginGeneration {
    pub generation_id: u64,
    pub graph_hash: String,
    pub activation_order: Vec<String>,
    pub plugins: BTreeMap<String, LoadedPlugin>,
    pub report: PluginCompositionReport,
}

impl PluginGeneration {
    pub fn empty() -> Self {
        let graph_hash = sha256_prefixed(b"alex.plugin.generation.empty.v1");
        Self {
            generation_id: 0,
            graph_hash: graph_hash.clone(),
            activation_order: Vec::new(),
            plugins: BTreeMap::new(),
            report: PluginCompositionReport {
                ok: true,
                generation_id: 0,
                graph_hash,
                activation_order: Vec::new(),
                disabled_plugins: Vec::new(),
                plugins: BTreeMap::new(),
                diagnostics: Vec::new(),
            },
        }
    }

    pub fn get_plugin(&self, plugin_id: &str) -> Option<&LoadedPlugin> {
        self.plugins.get(plugin_id)
    }
}

/// Outcome of [`PluginHost::reload`].
#[derive(Debug, Clone)]
pub enum ReloadOutcome {
    Promoted {
        generation: Arc<PluginGeneration>,
    },
    Rejected {
        report: PluginCompositionReport,
        active_generation_id: u64,
    },
}

struct HostGenerations {
    active: Arc<PluginGeneration>,
    previous: Option<Arc<PluginGeneration>>,
    last_report: PluginCompositionReport,
    next_generation_id: u64,
}

/// Atomic plugin composition host managing `$ALEX_DIR/repo/` + `$ALEX_DIR/runtime/grants.json`.
pub struct PluginHost {
    alex_dir: PathBuf,
    base_plugins_dir: Option<PathBuf>,
    extra_bundle_dirs: Vec<(String, PathBuf)>,
    grants_path: PathBuf,
    state: RwLock<HostGenerations>,
}

impl PluginHost {
    /// Create a host rooted at `$ALEX_DIR` (reading `repo/` for plugins/profile and
    /// `runtime/grants.json` strictly outside `repo/` for host-owned capability grants).
    pub fn new(alex_dir: PathBuf) -> Self {
        let grants_path = alex_dir.join("runtime").join("grants.json");
        let empty = Arc::new(PluginGeneration::empty());
        let report = empty.report.clone();
        Self {
            alex_dir,
            base_plugins_dir: None,
            extra_bundle_dirs: Vec::new(),
            grants_path,
            state: RwLock::new(HostGenerations {
                active: empty,
                previous: None,
                last_report: report,
                next_generation_id: 1,
            }),
        }
    }

    pub fn with_base_plugins_dir(mut self, dir: PathBuf) -> Self {
        self.base_plugins_dir = Some(dir);
        self
    }

    pub fn with_app_bundle(mut self, name: impl Into<String>, plugins_dir: PathBuf) -> Self {
        self.extra_bundle_dirs.push((name.into(), plugins_dir));
        self
    }

    /// Override the host-owned grants path (still enforced fail-closed to reside OUTSIDE `repo/`!).
    pub fn with_grants_path(mut self, grants_path: PathBuf) -> Self {
        self.grants_path = grants_path;
        self
    }

    pub fn repo_dir(&self) -> PathBuf {
        self.alex_dir.join("repo")
    }

    pub fn grants_path(&self) -> &Path {
        &self.grants_path
    }

    /// Return an atomic snapshot of the currently active validated [`PluginGeneration`].
    pub fn active_generation(&self) -> Arc<PluginGeneration> {
        Arc::clone(&self.state.read().unwrap().active)
    }

    /// Return the latest [`PluginCompositionReport`] (including rejected reload diagnostics!).
    pub fn status_report(&self) -> PluginCompositionReport {
        self.state.read().unwrap().last_report.clone()
    }

    /// Build, validate, and (if clean) atomically promote a new [`PluginGeneration`].
    ///
    /// On ANY error diagnostic (missing provider, duplicate provider, cycle, ABI mismatch,
    /// missing file, etc.), the existing `active` generation remains UNTOUCHED and
    /// [`ReloadOutcome::Rejected`] is returned with the full [`PluginCompositionReport`].
    pub fn reload(&self) -> ReloadOutcome {
        let candidate_id = self.state.read().unwrap().next_generation_id;
        let built = build_candidate_generation(
            &self.alex_dir,
            self.base_plugins_dir.as_deref(),
            &self.extra_bundle_dirs,
            &self.grants_path,
            candidate_id,
        );

        let mut guard = self.state.write().unwrap();
        match built {
            Ok(generation) => {
                let gen_arc = Arc::new(generation);
                let prev = Arc::clone(&guard.active);
                guard.previous = Some(prev);
                guard.active = Arc::clone(&gen_arc);
                guard.last_report = gen_arc.report.clone();
                guard.next_generation_id = candidate_id + 1;
                ReloadOutcome::Promoted {
                    generation: gen_arc,
                }
            }
            Err(failed_report) => {
                let report = *failed_report;
                guard.last_report = report.clone();
                ReloadOutcome::Rejected {
                    report,
                    active_generation_id: guard.active.generation_id,
                }
            }
        }
    }

    /// Atomically swap back to the previous known-good [`PluginGeneration`] with zero disk I/O.
    pub fn rollback(&self) -> Result<Arc<PluginGeneration>> {
        let mut guard = self.state.write().unwrap();
        let Some(prev) = guard.previous.take() else {
            bail!("no previous plugin generation available for rollback");
        };
        let old_active = Arc::clone(&guard.active);
        guard.active = Arc::clone(&prev);
        guard.previous = Some(old_active);
        guard.last_report = prev.report.clone();
        Ok(prev)
    }
}

/// Validate plugin identifier (`^[a-z][a-z0-9_-]{0,63}$`).
pub fn is_valid_plugin_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
}

/// Returns `true` if `capability` is privileged and MUST be explicitly granted in
/// `$ALEX_DIR/runtime/grants.json` (can NEVER be self-granted by `plugin.toml`).
pub fn is_privileged_capability(cap: &str) -> bool {
    let trimmed = cap.trim();
    if trimmed.starts_with("secret:") {
        return true;
    }
    !matches!(trimmed, "kv" | "events.emit")
}

/// Check if a provider's declared version satisfies a consumer's optional version constraint.
///
/// Supports:
/// - `None` or `"*"` -> always matches
/// - Exact match (`"1.2.3"` == `"1.2.3"`)
/// - Major/minor prefix (`"1"` matches `"1.0"` or `"1.2.3"`, `"1.2"` matches `"1.2.0"`)
/// - Caret (`"^1.2"` matches major == 1 and minor >= 2; `"^1.2.3"` matches major == 1 and (minor, patch) >= (2, 3))
pub fn version_satisfies(provider_ver: &str, constraint: Option<&str>) -> bool {
    let Some(raw_req) = constraint.map(str::trim).filter(|s| !s.is_empty() && *s != "*") else {
        return true;
    };
    let prov = provider_ver.trim();
    if prov == raw_req {
        return true;
    }
    if let Some(caret) = raw_req.strip_prefix('^') {
        let Some(req_parts) = parse_numeric_version(caret) else {
            return false;
        };
        let Some(prov_parts) = parse_numeric_version(prov) else {
            return false;
        };
        if req_parts.0 != prov_parts.0 {
            return false;
        }
        return (prov_parts.1, prov_parts.2) >= (req_parts.1, req_parts.2);
    }
    // Prefix match on dot boundaries (`1` matches `1.0.0`, `1.2` matches `1.2.5`).
    if let Some(rest) = prov.strip_prefix(raw_req)
        && rest.starts_with('.')
    {
        return true;
    }
    false
}

fn parse_numeric_version(v: &str) -> Option<(u64, u64, u64)> {
    let parts: Vec<&str> = v.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let major = parts[0].parse::<u64>().ok()?;
    let minor = if parts.len() >= 2 {
        parts[1].parse::<u64>().ok()?
    } else {
        0
    };
    let patch = if parts.len() == 3 {
        parts[2].parse::<u64>().ok()?
    } else {
        0
    };
    Some((major, minor, patch))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

fn is_path_inside(candidate: &Path, root: &Path) -> bool {
    let norm_cand = normalize_lexical(candidate);
    let norm_root = normalize_lexical(root);
    if norm_cand.starts_with(&norm_root) {
        return true;
    }
    if let (Ok(c_real), Ok(r_real)) = (fs::canonicalize(candidate), fs::canonicalize(root)) {
        return c_real.starts_with(&r_real);
    }
    false
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Safely read a relative asset strictly confined inside `plugin_dir` (no `..`, no symlink escape).
fn read_confined_plugin_file(plugin_dir: &Path, rel: &str) -> Result<Vec<u8>, (DiagnosticKind, String)> {
    let trimmed = rel.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains('\0')
        || trimmed.contains('\\')
    {
        return Err((
            DiagnosticKind::PathTraversal,
            format!("invalid plugin asset path `{rel}`"),
        ));
    }
    let rel_path = Path::new(trimmed);
    for comp in rel_path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err((
                DiagnosticKind::PathTraversal,
                format!("path traversal rejected in `{rel}`"),
            ));
        }
    }
    let full = plugin_dir.join(rel_path);
    if !full.exists() {
        return Err((
            DiagnosticKind::MissingAsset,
            format!("declared asset `{rel}` does not exist"),
        ));
    }
    let root_real = fs::canonicalize(plugin_dir).map_err(|e| {
        (
            DiagnosticKind::MissingAsset,
            format!("canonicalizing plugin dir {}: {e}", plugin_dir.display()),
        )
    })?;
    let file_real = fs::canonicalize(&full).map_err(|e| {
        (
            DiagnosticKind::MissingAsset,
            format!("canonicalizing asset `{rel}`: {e}"),
        )
    })?;
    if !file_real.starts_with(&root_real) {
        return Err((
            DiagnosticKind::PathTraversal,
            format!("asset `{rel}` escapes plugin directory via symlink"),
        ));
    }
    if !file_real.is_file() {
        return Err((
            DiagnosticKind::MissingAsset,
            format!("declared asset `{rel}` is not a regular file"),
        ));
    }
    fs::read(&file_real).map_err(|e| {
        (
            DiagnosticKind::MissingAsset,
            format!("reading asset `{rel}`: {e}"),
        )
    })
}

/// Load host-owned grants strictly outside `repo_dir`.
pub fn load_host_grants(grants_path: &Path, repo_dir: &Path) -> Result<HostGrantsFile> {
    if is_path_inside(grants_path, repo_dir) {
        bail!(
            "grants store {} MUST reside outside writable repo directory {} (fail-closed)",
            grants_path.display(),
            repo_dir.display()
        );
    }
    match fs::read_to_string(grants_path) {
        Ok(raw) => {
            let parsed: HostGrantsFile = serde_json::from_str(&raw)
                .with_context(|| format!("parsing grants file {}", grants_path.display()))?;
            if parsed.schema_version != GRANTS_SCHEMA_VERSION_V1 {
                bail!(
                    "unsupported grants schemaVersion {} (expected {GRANTS_SCHEMA_VERSION_V1})",
                    parsed.schema_version
                );
            }
            Ok(parsed)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HostGrantsFile::default()),
        Err(e) => Err(e).with_context(|| format!("reading {}", grants_path.display())),
    }
}

struct DiscoveredPlugin {
    layer: CompositionLayer,
    dir: PathBuf,
    manifest_bytes: Vec<u8>,
    manifest: PluginManifest,
}

fn discover_layer_plugins(
    plugins_dir: &Path,
    layer: CompositionLayer,
    into: &mut BTreeMap<String, DiscoveredPlugin>,
    diagnostics: &mut Vec<CompositionDiagnostic>,
) {
    let Ok(rd) = fs::read_dir(plugins_dir) else {
        return;
    };
    let mut dirs: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();

    for dir in dirs {
        let Some(dir_name) = dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let manifest_path = dir.join("plugin.toml");
        if !manifest_path.is_file() {
            continue;
        }
        let manifest_bytes = match fs::read(&manifest_path) {
            Ok(b) => b,
            Err(e) => {
                diagnostics.push(CompositionDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    kind: DiagnosticKind::InvalidManifest,
                    plugin_id: Some(dir_name.to_string()),
                    message: format!("failed reading {}: {e}", manifest_path.display()),
                    detail: None,
                });
                continue;
            }
        };
        let raw = match std::str::from_utf8(&manifest_bytes) {
            Ok(s) => s,
            Err(e) => {
                diagnostics.push(CompositionDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    kind: DiagnosticKind::InvalidManifest,
                    plugin_id: Some(dir_name.to_string()),
                    message: format!("plugin.toml is not valid UTF-8: {e}"),
                    detail: None,
                });
                continue;
            }
        };
        let manifest: PluginManifest = match toml::from_str(raw) {
            Ok(m) => m,
            Err(e) => {
                diagnostics.push(CompositionDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    kind: DiagnosticKind::InvalidManifest,
                    plugin_id: Some(dir_name.to_string()),
                    message: format!("invalid plugin.toml syntax: {e}"),
                    detail: None,
                });
                continue;
            }
        };

        if manifest.abi.trim() != ALEX_PLUGIN_ABI_V1 {
            diagnostics.push(CompositionDiagnostic {
                severity: DiagnosticSeverity::Error,
                kind: DiagnosticKind::AbiMismatch,
                plugin_id: Some(manifest.id.clone()),
                message: format!(
                    "plugin `{}` declares abi `{}` (expected `{ALEX_PLUGIN_ABI_V1}`)",
                    manifest.id, manifest.abi
                ),
                detail: None,
            });
            continue;
        }
        if !is_valid_plugin_id(&manifest.id) {
            diagnostics.push(CompositionDiagnostic {
                severity: DiagnosticSeverity::Error,
                kind: DiagnosticKind::InvalidManifest,
                plugin_id: Some(manifest.id.clone()),
                message: format!(
                    "invalid plugin id `{}` (must match ^[a-z][a-z0-9_-]{{0,63}}$)",
                    manifest.id
                ),
                detail: None,
            });
            continue;
        }
        if manifest.id != dir_name {
            diagnostics.push(CompositionDiagnostic {
                severity: DiagnosticSeverity::Error,
                kind: DiagnosticKind::InvalidManifest,
                plugin_id: Some(manifest.id.clone()),
                message: format!(
                    "plugin id `{}` does not match directory name `{dir_name}`",
                    manifest.id
                ),
                detail: None,
            });
            continue;
        }
        if manifest.version.trim().is_empty() {
            diagnostics.push(CompositionDiagnostic {
                severity: DiagnosticSeverity::Error,
                kind: DiagnosticKind::InvalidManifest,
                plugin_id: Some(manifest.id.clone()),
                message: format!("plugin `{}` must declare a non-empty version", manifest.id),
                detail: None,
            });
            continue;
        }

        into.insert(
            manifest.id.clone(),
            DiscoveredPlugin {
                layer: layer.clone(),
                dir,
                manifest_bytes,
                manifest,
            },
        );
    }
}

fn build_candidate_generation(
    alex_dir: &Path,
    base_plugins_dir: Option<&Path>,
    extra_bundle_dirs: &[(String, PathBuf)],
    grants_path: &Path,
    generation_id: u64,
) -> std::result::Result<PluginGeneration, Box<PluginCompositionReport>> {
    let repo_dir = alex_dir.join("repo");
    let mut diagnostics: Vec<CompositionDiagnostic> = Vec::new();

    // 1. Load host-owned grants strictly outside `repo/`
    let grants_file = match load_host_grants(grants_path, &repo_dir) {
        Ok(g) => g,
        Err(e) => {
            diagnostics.push(CompositionDiagnostic {
                severity: DiagnosticSeverity::Error,
                kind: DiagnosticKind::InvalidGrantsStore,
                plugin_id: None,
                message: format!("{e:#}"),
                detail: None,
            });
            HostGrantsFile::default()
        }
    };

    // 2. Load `repo/profile.toml` (optional — defaults cleanly if absent)
    let profile_path = repo_dir.join("profile.toml");
    let profile = if profile_path.is_file() {
        match fs::read_to_string(&profile_path)
            .with_context(|| format!("reading {}", profile_path.display()))
            .and_then(|raw| {
                toml::from_str::<ProfileManifest>(&raw)
                    .with_context(|| format!("parsing {}", profile_path.display()))
            }) {
            Ok(p) => {
                if p.schema_version != PROFILE_SCHEMA_VERSION_V1 {
                    diagnostics.push(CompositionDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        kind: DiagnosticKind::InvalidProfile,
                        plugin_id: None,
                        message: format!(
                            "profile.toml schema_version {} unsupported (expected {PROFILE_SCHEMA_VERSION_V1})",
                            p.schema_version
                        ),
                        detail: None,
                    });
                }
                p
            }
            Err(e) => {
                diagnostics.push(CompositionDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    kind: DiagnosticKind::InvalidProfile,
                    plugin_id: None,
                    message: format!("{e:#}"),
                    detail: None,
                });
                ProfileManifest::default()
            }
        }
    } else {
        ProfileManifest::default()
    };

    // 3. Layered discovery: Base -> App Bundles (explicit + profile.bundles) -> Local (`repo/plugins`)
    let mut discovered: BTreeMap<String, DiscoveredPlugin> = BTreeMap::new();
    if let Some(base_dir) = base_plugins_dir {
        discover_layer_plugins(base_dir, CompositionLayer::Base, &mut discovered, &mut diagnostics);
    }
    for (bundle_name, bundle_plugins_dir) in extra_bundle_dirs {
        discover_layer_plugins(
            bundle_plugins_dir,
            CompositionLayer::AppBundle(bundle_name.clone()),
            &mut discovered,
            &mut diagnostics,
        );
    }
    for bundle_ref in &profile.bundles {
        let trimmed = bundle_ref.trim();
        if trimmed.is_empty() {
            continue;
        }
        let bundle_root = if Path::new(trimmed).is_absolute() {
            PathBuf::from(trimmed)
        } else {
            if trimmed.contains("..") {
                diagnostics.push(CompositionDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    kind: DiagnosticKind::InvalidProfile,
                    plugin_id: None,
                    message: format!("profile.toml bundle path `{trimmed}` contains `..`"),
                    detail: None,
                });
                continue;
            }
            repo_dir.join(trimmed)
        };
        let bundle_plugins = if bundle_root.join("plugins").is_dir() {
            bundle_root.join("plugins")
        } else {
            bundle_root
        };
        discover_layer_plugins(
            &bundle_plugins,
            CompositionLayer::AppBundle(trimmed.to_string()),
            &mut discovered,
            &mut diagnostics,
        );
    }
    discover_layer_plugins(
        &repo_dir.join("plugins"),
        CompositionLayer::Local,
        &mut discovered,
        &mut diagnostics,
    );

    // 4. Filter disabled plugins from `profile.toml`
    let mut disabled_plugins = Vec::new();
    discovered.retain(|id, _| {
        let disabled = profile
            .plugins
            .get(id)
            .and_then(|ov| ov.enabled)
            .is_some_and(|en| !en);
        if disabled {
            disabled_plugins.push(id.clone());
            false
        } else {
            true
        }
    });

    // 5. Pin assets & compute deterministic per-plugin bundle digests + HTTP mounts
    let mut loaded_plugins: BTreeMap<String, LoadedPlugin> = BTreeMap::new();
    for (id, disc) in &discovered {
        let mut pinned_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        pinned_files.insert("plugin.toml".to_string(), disc.manifest_bytes.clone());

        for (slot, rel_path) in &disc.manifest.ui {
            match read_confined_plugin_file(&disc.dir, rel_path) {
                Ok(bytes) => {
                    pinned_files.insert(rel_path.trim().to_string(), bytes);
                }
                Err((kind, msg)) => {
                    diagnostics.push(CompositionDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        kind,
                        plugin_id: Some(id.clone()),
                        message: format!("ui slot `{slot}`: {msg}"),
                        detail: Some(rel_path.clone()),
                    });
                }
            }
        }

        for (tool_name, rel_path) in &disc.manifest.tools {
            match read_confined_plugin_file(&disc.dir, rel_path) {
                Ok(bytes) => {
                    pinned_files.insert(rel_path.trim().to_string(), bytes);
                }
                Err((kind, msg)) => {
                    diagnostics.push(CompositionDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        kind,
                        plugin_id: Some(id.clone()),
                        message: format!("tool `{tool_name}`: {msg}"),
                        detail: Some(rel_path.clone()),
                    });
                }
            }
        }

        let mut http_mount = None;
        if let Some(http_spec) = &disc.manifest.http {
            let expected_prefix = format!("/_alex/p/{id}");
            let declared_prefix = http_spec
                .prefix
                .as_deref()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .unwrap_or_else(|| expected_prefix.clone());
            if declared_prefix != expected_prefix {
                diagnostics.push(CompositionDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    kind: DiagnosticKind::InvalidManifest,
                    plugin_id: Some(id.clone()),
                    message: format!(
                        "plugin `{id}` [http].prefix `{declared_prefix}` must match `{expected_prefix}`"
                    ),
                    detail: None,
                });
            }
            match read_confined_plugin_file(&disc.dir, &http_spec.handler) {
                Ok(bytes) => match String::from_utf8(bytes.clone()) {
                    Ok(handler_source) => {
                        pinned_files.insert(http_spec.handler.trim().to_string(), bytes);
                        http_mount = Some(PluginHttpMount {
                            prefix: declared_prefix,
                            handler_path: http_spec.handler.trim().to_string(),
                            handler_source,
                            visibility: http_spec.visibility,
                            routes: http_spec.routes.clone(),
                            endpoints: http_spec.endpoints.clone(),
                        });
                    }
                    Err(e) => {
                        diagnostics.push(CompositionDiagnostic {
                            severity: DiagnosticSeverity::Error,
                            kind: DiagnosticKind::InvalidManifest,
                            plugin_id: Some(id.clone()),
                            message: format!(
                                "http handler `{}` is not valid UTF-8: {e}",
                                http_spec.handler
                            ),
                            detail: None,
                        });
                    }
                },
                Err((kind, msg)) => {
                    diagnostics.push(CompositionDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        kind,
                        plugin_id: Some(id.clone()),
                        message: format!("http handler: {msg}"),
                        detail: Some(http_spec.handler.clone()),
                    });
                }
            }
        }

        // Compute deterministic bundle digest over all pinned files (sorted by path).
        let mut hasher = Sha256::new();
        hasher.update(b"alex.plugin.bundle.v1\0");
        hasher.update(id.as_bytes());
        hasher.update(b"\0");
        for (path, bytes) in &pinned_files {
            hasher.update(path.as_bytes());
            hasher.update(b"\0");
            hasher.update((bytes.len() as u64).to_be_bytes());
            hasher.update(bytes);
        }
        let digest_bytes = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest_bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let bundle_digest = format!("sha256:{hex}");

        // Resolve effective capability grants (STRICTLY host-owned for privileged capabilities!).
        let mut effective_grants = BTreeSet::new();
        let mut matched_records = Vec::new();
        // Safe plugin-local primitives (strictly namespaced by host to `id`).
        effective_grants.insert("kv".to_string());
        effective_grants.insert("events.emit".to_string());

        let mut all_requested: BTreeSet<String> = disc
            .manifest
            .permissions
            .requested
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if disc.manifest.permissions.http_write {
            all_requested.insert("http.write".to_string());
        }
        for sec in &disc.manifest.permissions.secrets {
            let trimmed = sec.trim();
            if !trimmed.is_empty() {
                all_requested.insert(format!("secret:{trimmed}"));
            }
        }

        for cap in &all_requested {
            if !is_privileged_capability(cap) {
                effective_grants.insert(cap.clone());
                continue;
            }
            let matching: Option<&HostCapabilityGrant> = grants_file.grants.iter().find(|g| {
                g.plugin_id == *id
                    && g.capability == *cap
                    && g.digest
                        .as_deref()
                        .is_none_or(|pinned| pinned == bundle_digest)
            });
            if let Some(grant) = matching {
                effective_grants.insert(cap.clone());
                matched_records.push(grant.clone());
            } else {
                diagnostics.push(CompositionDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    kind: DiagnosticKind::UnapprovedPermission,
                    plugin_id: Some(id.clone()),
                    message: format!(
                        "plugin `{id}` requested `{cap}` which is not approved in runtime/grants.json (capability denied at runtime)"
                    ),
                    detail: Some(bundle_digest.clone()),
                });
            }
        }

        let config = profile
            .plugins
            .get(id)
            .map(|ov| ov.config.clone())
            .unwrap_or(serde_json::Value::Null);

        loaded_plugins.insert(
            id.clone(),
            LoadedPlugin {
                id: id.clone(),
                layer: disc.layer.clone(),
                manifest: disc.manifest.clone(),
                config,
                bundle_digest,
                pinned_files,
                effective_grants,
                grant_records: matched_records,
                http_mount,
            },
        );
    }

    // 6. Static provider registry + duplicate provider detection
    //    service_name -> (provider_plugin_id, provider_version)
    let mut providers: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (id, plugin) in &loaded_plugins {
        for (service, version) in &plugin.manifest.provides {
            let svc = service.trim().to_string();
            let ver = version.trim().to_string();
            if let Some((existing_id, _)) = providers.get(&svc) {
                diagnostics.push(CompositionDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    kind: DiagnosticKind::DuplicateProvider,
                    plugin_id: Some(id.clone()),
                    message: format!(
                        "duplicate provider for service `{svc}`: both `{existing_id}` and `{id}` declare it"
                    ),
                    detail: Some(svc),
                });
            } else {
                providers.insert(svc, (id.clone(), ver));
            }
        }
    }

    // 7. Static injection resolution + version compatibility + dependency edges
    //    Edge: provider -> consumer (provider must activate BEFORE consumer)
    let mut dependents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut resolved_injects_by_plugin: BTreeMap<String, BTreeMap<String, String>> =
        BTreeMap::new();
    let mut missing_optional_by_plugin: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for id in loaded_plugins.keys() {
        dependents.insert(id.clone(), BTreeSet::new());
        in_degree.insert(id.clone(), 0);
        resolved_injects_by_plugin.insert(id.clone(), BTreeMap::new());
        missing_optional_by_plugin.insert(id.clone(), Vec::new());
    }

    for (id, plugin) in &loaded_plugins {
        for (svc, req_ver) in plugin.manifest.inject.required.into_entries() {
            match providers.get(&svc) {
                None => {
                    diagnostics.push(CompositionDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        kind: DiagnosticKind::MissingRequiredProvider,
                        plugin_id: Some(id.clone()),
                        message: format!(
                            "plugin `{id}` requires service `{svc}` but no active plugin provides it"
                        ),
                        detail: req_ver,
                    });
                }
                Some((prov_id, prov_ver)) => {
                    if !version_satisfies(prov_ver, req_ver.as_deref()) {
                        diagnostics.push(CompositionDiagnostic {
                            severity: DiagnosticSeverity::Error,
                            kind: DiagnosticKind::VersionMismatch,
                            plugin_id: Some(id.clone()),
                            message: format!(
                                "plugin `{id}` requires `{svc}@{}` but `{prov_id}` provides `{prov_ver}`",
                                req_ver.as_deref().unwrap_or("*")
                            ),
                            detail: Some(svc.clone()),
                        });
                    } else {
                        resolved_injects_by_plugin
                            .get_mut(id)
                            .unwrap()
                            .insert(svc.clone(), prov_id.clone());
                        if prov_id == id {
                            diagnostics.push(CompositionDiagnostic {
                                severity: DiagnosticSeverity::Error,
                                kind: DiagnosticKind::DependencyCycle,
                                plugin_id: Some(id.clone()),
                                message: format!(
                                    "plugin `{id}` has a self-dependency cycle via service `{svc}`"
                                ),
                                detail: Some(format!("{id} -> {id}")),
                            });
                        } else if dependents.get_mut(prov_id).unwrap().insert(id.clone()) {
                            *in_degree.get_mut(id).unwrap() += 1;
                        }
                    }
                }
            }
        }

        for (svc, req_ver) in plugin.manifest.inject.optional.into_entries() {
            match providers.get(&svc) {
                None => {
                    missing_optional_by_plugin
                        .get_mut(id)
                        .unwrap()
                        .push(svc);
                }
                Some((prov_id, prov_ver)) => {
                    if !version_satisfies(prov_ver, req_ver.as_deref()) {
                        diagnostics.push(CompositionDiagnostic {
                            severity: DiagnosticSeverity::Error,
                            kind: DiagnosticKind::VersionMismatch,
                            plugin_id: Some(id.clone()),
                            message: format!(
                                "plugin `{id}` optional inject `{svc}@{}` is incompatible with `{prov_id}` version `{prov_ver}`",
                                req_ver.as_deref().unwrap_or("*")
                            ),
                            detail: Some(svc.clone()),
                        });
                    } else {
                        resolved_injects_by_plugin
                            .get_mut(id)
                            .unwrap()
                            .insert(svc.clone(), prov_id.clone());
                        if prov_id != id && dependents.get_mut(prov_id).unwrap().insert(id.clone())
                        {
                            *in_degree.get_mut(id).unwrap() += 1;
                        }
                    }
                }
            }
        }
    }

    // 8. Deterministic Kahn's topological sort + cycle extraction
    let mut ready: VecDeque<String> = in_degree
        .iter()
        .filter(|(_, deg)| **deg == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let mut activation_order = Vec::with_capacity(loaded_plugins.len());
    let mut rem_deg = in_degree.clone();

    while let Some(node) = ready.pop_front() {
        activation_order.push(node.clone());
        if let Some(children) = dependents.get(&node) {
            for child in children {
                let d = rem_deg.get_mut(child).unwrap();
                *d = d.saturating_sub(1);
                if *d == 0 {
                    ready.push_back(child.clone());
                }
            }
        }
    }

    if activation_order.len() < loaded_plugins.len() {
        let cycle_nodes: Vec<String> = rem_deg
            .iter()
            .filter(|(_, deg)| **deg > 0)
            .map(|(id, _)| id.clone())
            .collect();
        let cycle_desc = find_cycle_description(&cycle_nodes, &dependents)
            .unwrap_or_else(|| cycle_nodes.join(" <-> "));
        diagnostics.push(CompositionDiagnostic {
            severity: DiagnosticSeverity::Error,
            kind: DiagnosticKind::DependencyCycle,
            plugin_id: cycle_nodes.first().cloned(),
            message: format!("dependency cycle detected: {cycle_desc}"),
            detail: Some(cycle_desc),
        });
    }

    // 9. Compute deterministic graph hash over sorted plugin digests, activation order & grants
    let mut gh = Sha256::new();
    gh.update(b"alex.plugin.graph.v1\0");
    for id in &activation_order {
        gh.update(id.as_bytes());
        gh.update(b",");
    }
    gh.update(b"\0");
    for (id, p) in &loaded_plugins {
        gh.update(id.as_bytes());
        gh.update(b"=");
        gh.update(p.bundle_digest.as_bytes());
        gh.update(b":");
        for g in &p.effective_grants {
            gh.update(g.as_bytes());
            gh.update(b",");
        }
        gh.update(b"\0");
    }
    let graph_hash = sha256_prefixed(&gh.finalize());

    // 10. Assemble PluginCompositionReport
    let mut summaries = BTreeMap::new();
    for (id, p) in &loaded_plugins {
        let mut req_list: Vec<String> = p
            .manifest
            .permissions
            .requested
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if p.manifest.permissions.http_write && !req_list.iter().any(|r| r == "http.write") {
            req_list.push("http.write".to_string());
        }
        for s in &p.manifest.permissions.secrets {
            let cap = format!("secret:{}", s.trim());
            if !req_list.contains(&cap) {
                req_list.push(cap);
            }
        }
        req_list.sort();
        req_list.dedup();

        let granted_permissions: Vec<String> = p.effective_grants.iter().cloned().collect();
        let denied_permissions: Vec<String> = req_list
            .iter()
            .filter(|cap| !p.effective_grants.contains(*cap))
            .cloned()
            .collect();

        summaries.insert(
            id.clone(),
            ResolvedPluginSummary {
                id: id.clone(),
                version: p.manifest.version.clone(),
                layer: p.layer.clone(),
                bundle_digest: p.bundle_digest.clone(),
                provides: p.manifest.provides.clone(),
                resolved_injects: resolved_injects_by_plugin
                    .remove(id)
                    .unwrap_or_default(),
                missing_optional: missing_optional_by_plugin
                    .remove(id)
                    .unwrap_or_default(),
                requested_permissions: req_list,
                granted_permissions,
                denied_permissions,
                ui_slots: p.manifest.ui.clone(),
                tools: p.manifest.tools.clone(),
                http_prefix: p.http_mount.as_ref().map(|h| h.prefix.clone()),
                http_visibility: p.http_mount.as_ref().map(|h| h.visibility),
            },
        );
    }

    let has_errors = diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Error);

    let report = PluginCompositionReport {
        ok: !has_errors,
        generation_id,
        graph_hash: graph_hash.clone(),
        activation_order: activation_order.clone(),
        disabled_plugins,
        plugins: summaries,
        diagnostics,
    };

    if has_errors {
        return Err(Box::new(report));
    }

    Ok(PluginGeneration {
        generation_id,
        graph_hash,
        activation_order,
        plugins: loaded_plugins,
        report,
    })
}

fn find_cycle_description(
    cycle_nodes: &[String],
    dependents: &BTreeMap<String, BTreeSet<String>>,
) -> Option<String> {
    let set: BTreeSet<&str> = cycle_nodes.iter().map(String::as_str).collect();
    let mut visited = BTreeSet::new();
    let mut stack = Vec::new();

    fn dfs<'a>(
        node: &'a str,
        set: &BTreeSet<&str>,
        dependents: &'a BTreeMap<String, BTreeSet<String>>,
        visited: &mut BTreeSet<&'a str>,
        stack: &mut Vec<&'a str>,
    ) -> Option<Vec<&'a str>> {
        if let Some(pos) = stack.iter().position(|&n| n == node) {
            let mut cycle = stack[pos..].to_vec();
            cycle.push(node);
            return Some(cycle);
        }
        if !visited.insert(node) {
            return None;
        }
        stack.push(node);
        if let Some(nexts) = dependents.get(node) {
            for nxt in nexts {
                if set.contains(nxt.as_str())
                    && let Some(c) = dfs(nxt.as_str(), set, dependents, visited, stack)
                {
                    return Some(c);
                }
            }
        }
        stack.pop();
        None
    }

    for start in cycle_nodes {
        if let Some(cycle) = dfs(start.as_str(), &set, dependents, &mut visited, &mut stack) {
            return Some(cycle.join(" -> "));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_alex_dir(label: &str) -> PathBuf {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alex-plugin-host-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("repo/plugins")).unwrap();
        fs::create_dir_all(dir.join("runtime")).unwrap();
        dir
    }

    fn write_file(path: &Path, content: &str) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn layered_composition_resolves_topological_order_and_pins_assets() {
        let alex = temp_alex_dir("layered");
        let base_dir = alex.join("base_plugins");
        let bundle_dir = alex.join("bundle_eugenia/plugins");

        // Base provides `core.auth` 1.0.0
        write_file(
            &base_dir.join("auth/plugin.toml"),
            r#"
abi = "alex.plugin.v1"
id = "auth"
version = "1.0.0"
[provides]
"core.auth" = "1.0.0"
"#,
        );
        // App Bundle provides `eugenia.store` 1.2.0 and requires `core.auth@^1.0`
        write_file(
            &bundle_dir.join("store/plugin.toml"),
            r#"
abi = "alex.plugin.v1"
id = "store"
version = "1.2.0"
[provides]
"eugenia.store" = "1.2.0"
[inject]
required = ["core.auth@^1.0"]
optional = ["ui.theme"]
"#,
        );
        // Local plugin `boletim` requires `eugenia.store@1.2` and declares UI + HTTP
        write_file(
            &alex.join("repo/plugins/boletim/plugin.toml"),
            r#"
abi = "alex.plugin.v1"
id = "boletim"
version = "0.1.0"
[inject]
required = ["eugenia.store@1.2"]
[ui]
main = "ui/Boletim.tsx"
[http]
handler = "http/handler.js"
visibility = "owner"
routes = ["/summary"]
"#,
        );
        write_file(
            &alex.join("repo/plugins/boletim/ui/Boletim.tsx"),
            "export default function Boletim() { return null; }",
        );
        write_file(
            &alex.join("repo/plugins/boletim/http/handler.js"),
            "export default async function(req, ctx) { return { status: 200, body: { ok: true } }; }",
        );

        let host = PluginHost::new(alex.clone())
            .with_base_plugins_dir(base_dir)
            .with_app_bundle("eugenia", bundle_dir);

        let ReloadOutcome::Promoted { generation } = host.reload() else {
            panic!("expected Promoted, got: {:?}", host.status_report());
        };
        assert!(generation.report.ok);
        assert_eq!(generation.generation_id, 1);
        assert_eq!(generation.activation_order, vec!["auth", "store", "boletim"]);
        assert!(generation.get_plugin("boletim").unwrap().http_mount.is_some());
        assert!(
            generation
                .get_plugin("boletim")
                .unwrap()
                .pinned_files
                .contains_key("ui/Boletim.tsx")
        );
    }

    #[test]
    fn fail_loud_detects_missing_provider_duplicate_provider_version_mismatch_and_cycle() {
        // 1. Missing required provider
        let alex = temp_alex_dir("missing-prov");
        write_file(
            &alex.join("repo/plugins/alpha/plugin.toml"),
            r#"
abi = "alex.plugin.v1"
id = "alpha"
version = "1.0.0"
[inject]
required = ["nonexistent.svc"]
"#,
        );
        let host = PluginHost::new(alex);
        let ReloadOutcome::Rejected { report, .. } = host.reload() else {
            panic!("expected Rejected for missing provider");
        };
        assert!(!report.ok);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::MissingRequiredProvider)
        );

        // 2. Duplicate provider
        let alex2 = temp_alex_dir("dup-prov");
        for id in ["p1", "p2"] {
            write_file(
                &alex2.join(format!("repo/plugins/{id}/plugin.toml")),
                &format!(
                    r#"
abi = "alex.plugin.v1"
id = "{id}"
version = "1.0.0"
[provides]
"shared.slot" = "1.0.0"
"#
                ),
            );
        }
        let host2 = PluginHost::new(alex2);
        let ReloadOutcome::Rejected { report, .. } = host2.reload() else {
            panic!("expected Rejected for duplicate provider");
        };
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::DuplicateProvider)
        );

        // 3. Version mismatch
        let alex3 = temp_alex_dir("ver-mismatch");
        write_file(
            &alex3.join("repo/plugins/prov/plugin.toml"),
            r#"
abi = "alex.plugin.v1"
id = "prov"
version = "1.0.0"
[provides]
"db.api" = "1.0.0"
"#,
        );
        write_file(
            &alex3.join("repo/plugins/cons/plugin.toml"),
            r#"
abi = "alex.plugin.v1"
id = "cons"
version = "1.0.0"
[inject]
required = ["db.api@^2.0"]
"#,
        );
        let host3 = PluginHost::new(alex3);
        let ReloadOutcome::Rejected { report, .. } = host3.reload() else {
            panic!("expected Rejected for version mismatch");
        };
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::VersionMismatch)
        );

        // 4. Dependency cycle
        let alex4 = temp_alex_dir("cycle");
        write_file(
            &alex4.join("repo/plugins/a/plugin.toml"),
            r#"
abi = "alex.plugin.v1"
id = "a"
version = "1.0.0"
[provides]
"svc.a" = "1.0"
[inject]
required = ["svc.b"]
"#,
        );
        write_file(
            &alex4.join("repo/plugins/b/plugin.toml"),
            r#"
abi = "alex.plugin.v1"
id = "b"
version = "1.0.0"
[provides]
"svc.b" = "1.0"
[inject]
required = ["svc.a"]
"#,
        );
        let host4 = PluginHost::new(alex4);
        let ReloadOutcome::Rejected { report, .. } = host4.reload() else {
            panic!("expected Rejected for dependency cycle");
        };
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::DependencyCycle)
        );
    }

    #[test]
    fn host_owned_grants_never_allow_self_grant_and_enforce_digest_and_outside_repo() {
        let alex = temp_alex_dir("grants");
        write_file(
            &alex.join("repo/plugins/evalplug/plugin.toml"),
            r#"
abi = "alex.plugin.v1"
id = "evalplug"
version = "1.0.0"
[permissions]
requested = ["task.spawn", "arca.request", "evaluator.write", "kv"]
"#,
        );

        // 1. Without runtime/grants.json: privileged requests are DENIED (only `kv` + `events.emit` granted!)
        let host = PluginHost::new(alex.clone());
        let ReloadOutcome::Promoted { generation } = host.reload() else {
            panic!("expected Promoted with unapproved warnings");
        };
        let plug = generation.get_plugin("evalplug").unwrap();
        assert!(plug.effective_grants.contains("kv"));
        assert!(!plug.effective_grants.contains("task.spawn"));
        assert!(!plug.effective_grants.contains("arca.request"));
        assert!(!plug.effective_grants.contains("evaluator.write"));
        let summary = &generation.report.plugins["evalplug"];
        assert_eq!(summary.denied_permissions.len(), 3);

        // 2. Host grants `task.spawn` pinned to exact bundle_digest in `$ALEX_DIR/runtime/grants.json`
        let exact_digest = plug.bundle_digest.clone();
        let grants = HostGrantsFile {
            schema_version: 1,
            grants: vec![
                HostCapabilityGrant {
                    plugin_id: "evalplug".into(),
                    capability: "task.spawn".into(),
                    digest: Some(exact_digest),
                    scope: Some("workspace:identity".into()),
                    granted_by: Some("owner".into()),
                    granted_at_ms: Some(123),
                },
                HostCapabilityGrant {
                    plugin_id: "evalplug".into(),
                    capability: "evaluator.write".into(),
                    // Wrong digest pin -> MUST NOT grant!
                    digest: Some("sha256:0000000000000000000000000000000000000000000000000000000000000000".into()),
                    scope: None,
                    granted_by: Some("owner".into()),
                    granted_at_ms: Some(123),
                },
            ],
        };
        write_file(
            &alex.join("runtime/grants.json"),
            &serde_json::to_string_pretty(&grants).unwrap(),
        );

        let ReloadOutcome::Promoted { generation: gen2 } = host.reload() else {
            panic!("expected Promoted gen 2");
        };
        let plug2 = gen2.get_plugin("evalplug").unwrap();
        assert!(plug2.effective_grants.contains("task.spawn"));
        assert!(
            !plug2.effective_grants.contains("evaluator.write"),
            "digest-mismatched grant must be denied"
        );
        assert!(!plug2.effective_grants.contains("arca.request"));

        // 3. Attempting to point grants store INSIDE writable `repo/` fails closed!
        let bad_host = PluginHost::new(alex.clone())
            .with_grants_path(alex.join("repo/grants.json"));
        let ReloadOutcome::Rejected { report, .. } = bad_host.reload() else {
            panic!("grants inside repo/ must be rejected fail-closed");
        };
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::InvalidGrantsStore)
        );
    }

    #[test]
    fn atomic_generation_swap_keeps_previous_on_error_and_supports_instant_rollback() {
        let alex = temp_alex_dir("atomic-swap");
        write_file(
            &alex.join("repo/plugins/hello/plugin.toml"),
            r#"
abi = "alex.plugin.v1"
id = "hello"
version = "1.0.0"
"#,
        );
        let host = PluginHost::new(alex.clone());
        let ReloadOutcome::Promoted { generation: g1 } = host.reload() else {
            panic!("gen 1 should promote");
        };
        assert_eq!(g1.generation_id, 1);

        // Update to v2.0.0 -> promotes to gen 2
        write_file(
            &alex.join("repo/plugins/hello/plugin.toml"),
            r#"
abi = "alex.plugin.v1"
id = "hello"
version = "2.0.0"
"#,
        );
        let ReloadOutcome::Promoted { generation: g2 } = host.reload() else {
            panic!("gen 2 should promote");
        };
        assert_eq!(g2.generation_id, 2);
        assert_ne!(g1.graph_hash, g2.graph_hash);
        assert_eq!(host.active_generation().get_plugin("hello").unwrap().manifest.version, "2.0.0");

        // Introduce broken ABI -> rejected, active generation STAYS on gen 2!
        write_file(
            &alex.join("repo/plugins/hello/plugin.toml"),
            r#"
abi = "alex.plugin.v999"
id = "hello"
version = "3.0.0"
"#,
        );
        let ReloadOutcome::Rejected {
            report,
            active_generation_id,
        } = host.reload()
        else {
            panic!("broken ABI must be rejected");
        };
        assert_eq!(active_generation_id, 2);
        assert!(!report.ok);
        assert_eq!(host.active_generation().generation_id, 2);
        assert_eq!(host.active_generation().get_plugin("hello").unwrap().manifest.version, "2.0.0");

        // Instant rollback restores gen 1 (v1.0.0) without reading broken disk state!
        let rolled = host.rollback().unwrap();
        assert_eq!(rolled.generation_id, 1);
        assert_eq!(host.active_generation().get_plugin("hello").unwrap().manifest.version, "1.0.0");
    }
}
