//! Pure-Rust `oxc` live `.tsx`/`.ts` compiler and HTTP responder (`live-tsx` feature).
//!
//! Compiles plugin UI modules under `<plugins_root>/<plugin>/ui/` directly into browser-ready
//! ESM JavaScript with inline source maps, closed-world bare-import validation, immutable
//! content-addressed `graph_rev` URLs, server-side CSS `@scope` isolation, and a credential-free
//! `<iframe sandbox="allow-scripts">` HTML wrapper with strict nonce-based CSP.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};

use oxc_allocator::Allocator;
use oxc_ast::ast::{ExportAllDeclaration, ExportFromDeclaration, ImportDeclaration, Statement};
use oxc_codegen::{Codegen, CodegenOptions};
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::SourceType;
use oxc_transformer::{JsxOptions, JsxRuntime, TransformOptions, Transformer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Compiler version tag folded into `graph_rev` so compiler upgrades invalidate cached modules.
pub const OXC_TRANSFORM_VERSION: &str = "oxc-0.154";

/// Default closed-world bare specifiers provided by the host import map.
pub const DEFAULT_APPROVED_IMPORTS: &[&str] = &[
    "react",
    "react/jsx-runtime",
    "react-dom/client",
    "@alex/sdk",
];

/// Configuration for [`TsxHost`].
#[derive(Debug, Clone)]
pub struct TsxHostConfig {
    /// Directory containing `<plugin>/ui/` (and optional `plugin.toml`, `vendor/`).
    pub plugins_root: PathBuf,
    /// Optional standalone pages directory (`$ALEX_DIR/repo/pages`), addressable as plugin `_pages`.
    pub pages_root: Option<PathBuf>,
    /// URL prefix where the single-instance React 19 + `@alex/sdk` ESM vendor bundle is served.
    pub vendor_base_url: String,
    /// Maximum number of compiled modules kept in the in-memory LRU cache.
    pub max_cache_entries: usize,
    /// Emit inline `//# sourceMappingURL=data:...` on compiled JS modules.
    pub include_inline_sourcemap: bool,
    /// Optional additional host-wide bare import map entries (`specifier -> url`).
    pub extra_import_map: BTreeMap<String, String>,
}

impl TsxHostConfig {
    pub fn new(plugins_root: impl Into<PathBuf>) -> Self {
        Self {
            plugins_root: plugins_root.into(),
            pages_root: None,
            vendor_base_url: "/_alex/vendor".to_string(),
            max_cache_entries: 512,
            include_inline_sourcemap: true,
            extra_import_map: BTreeMap::new(),
        }
    }
}

/// Structured compilation / validation error returned to agents and the UI error banner.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TsxDiagnostic {
    pub code: String,
    pub message: String,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub specifier: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_imports: Vec<String>,
}

/// Compact result alias keeping `Err` variants pointer-sized on the stack.
pub type TsxResult<T> = Result<T, Box<TsxDiagnostic>>;

impl TsxDiagnostic {
    fn boxed(self) -> Box<Self> {
        Box::new(self)
    }
}

impl std::fmt::Display for TsxDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.line, self.column) {
            (Some(l), Some(c)) => write!(f, "[{}] {}:{}:{}: {}", self.code, self.file, l, c, self.message),
            _ => write!(f, "[{}] {}: {}", self.code, self.file, self.message),
        }
    }
}

impl std::error::Error for TsxDiagnostic {}

/// Compiled ESM module or `@scope`-wrapped CSS stylesheet.
#[derive(Debug, Clone)]
pub struct CompiledModule {
    pub code: String,
    pub content_type: &'static str,
    pub source_rel_path: String,
    pub imports: Vec<String>,
}

/// Single entry inside a plugin's flat preload manifest (`manifest.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestModuleEntry {
    pub path: String,
    pub url: String,
    pub kind: String,
    pub bytes: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imports: Vec<String>,
}

/// Flat graph manifest returned by `GET /_alex/mod/<graph_rev>/<plugin>/manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphManifest {
    pub graph_rev: String,
    pub plugin: String,
    pub oxc_version: String,
    pub import_map: BTreeMap<String, String>,
    pub modules: Vec<ManifestModuleEntry>,
}

/// Protocol-agnostic HTTP response produced by [`TsxHost::handle_request`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn body_utf8(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.body)
    }

    /// Serialize into a wire-ready HTTP/1.1 response for `alex-serve`'s raw socket loop.
    pub fn to_http1_bytes(&self) -> Vec<u8> {
        let mut head = format!("HTTP/1.1 {} {}\r\n", self.status, self.reason);
        let mut has_content_length = false;
        let mut has_connection = false;
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("content-length") {
                has_content_length = true;
            }
            if k.eq_ignore_ascii_case("connection") {
                has_connection = true;
            }
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        if !has_content_length {
            head.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        if !has_connection {
            head.push_str("Connection: close\r\n");
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

#[derive(Debug, Default)]
struct ModuleCache {
    map: HashMap<(String, String), Arc<CompiledModule>>,
    order: VecDeque<(String, String)>,
    hits: u64,
    misses: u64,
}

impl ModuleCache {
    fn get(&mut self, key: &(String, String)) -> Option<Arc<CompiledModule>> {
        if let Some(val) = self.map.get(key).cloned() {
            self.hits += 1;
            if let Some(pos) = self.order.iter().position(|k| k == key) {
                self.order.remove(pos);
            }
            self.order.push_back(key.clone());
            Some(val)
        } else {
            self.misses += 1;
            None
        }
    }

    fn insert(&mut self, key: (String, String), value: Arc<CompiledModule>, max_entries: usize) {
        if max_entries == 0 {
            return;
        }
        if self.map.contains_key(&key) {
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
            }
        } else if self.map.len() >= max_entries {
            while self.map.len() >= max_entries {
                if let Some(oldest) = self.order.pop_front() {
                    self.map.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, value);
    }
}

/// Cache telemetry snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
}

/// Pure-Rust live `.tsx`/`.ts` compiler, graph hash calculator, and HTTP responder.
#[derive(Debug)]
pub struct TsxHost {
    config: TsxHostConfig,
    cache: RwLock<ModuleCache>,
}

impl TsxHost {
    pub fn new(config: TsxHostConfig) -> Self {
        Self {
            config,
            cache: RwLock::new(ModuleCache::default()),
        }
    }

    pub fn config(&self) -> &TsxHostConfig {
        &self.config
    }

    pub fn cache_stats(&self) -> CacheStats {
        let guard = self.cache.read().expect("tsx_host cache lock poisoned");
        CacheStats {
            entries: guard.map.len(),
            hits: guard.hits,
            misses: guard.misses,
        }
    }

    /// Clear all cached compiled modules (called on repo reload / rollback).
    pub fn clear_cache(&self) {
        let mut guard = self.cache.write().expect("tsx_host cache lock poisoned");
        guard.map.clear();
        guard.order.clear();
    }

    /// Resolve a plugin's UI directory (`<plugins_root>/<plugin>/ui` or `pages_root` for `_pages`).
    pub fn plugin_ui_dir(&self, plugin: &str) -> TsxResult<PathBuf> {
        validate_plugin_id(plugin)?;
        if plugin == "_pages"
            && let Some(pages_root) = &self.config.pages_root
        {
            return Ok(pages_root.clone());
        }
        Ok(self.config.plugins_root.join(plugin).join("ui"))
    }

    fn plugin_root_dir(&self, plugin: &str) -> TsxResult<PathBuf> {
        validate_plugin_id(plugin)?;
        if plugin == "_pages"
            && let Some(pages_root) = &self.config.pages_root
        {
            return Ok(pages_root.clone());
        }
        Ok(self.config.plugins_root.join(plugin))
    }

    /// Load optional `vendor` import map entries declared in `<plugin>/plugin.toml`.
    ///
    /// Supports both `[vendor]` and `[ui.vendor]` TOML tables with `"pkg" = "vendor/pkg.js"` pairs.
    pub fn plugin_vendor_entries(&self, plugin: &str) -> TsxResult<BTreeMap<String, String>> {
        let plugin_root = self.plugin_root_dir(plugin)?;
        let manifest_path = plugin_root.join("plugin.toml");
        if !manifest_path.is_file() {
            return Ok(BTreeMap::new());
        }
        let raw = fs::read_to_string(&manifest_path).map_err(|e| {
            TsxDiagnostic {
                code: "io_error".to_string(),
                message: format!("failed to read plugin.toml: {e}"),
                file: "plugin.toml".to_string(),
                line: None,
                column: None,
                specifier: None,
                allowed_imports: Vec::new(),
            }
            .boxed()
        })?;
        parse_plugin_vendor_table(&raw)
    }

    /// Compute the effective import map for a plugin at a given `graph_rev`.
    pub fn import_map_for_plugin(
        &self,
        plugin: &str,
        graph_rev: &str,
    ) -> TsxResult<BTreeMap<String, String>> {
        let vendor_base = self.config.vendor_base_url.trim_end_matches('/');
        let mut map = BTreeMap::new();
        map.insert("react".to_string(), format!("{vendor_base}/react.js"));
        map.insert(
            "react/jsx-runtime".to_string(),
            format!("{vendor_base}/jsx-runtime.js"),
        );
        map.insert(
            "react-dom/client".to_string(),
            format!("{vendor_base}/react-dom-client.js"),
        );
        map.insert(
            "@alex/sdk".to_string(),
            format!("{vendor_base}/alex-sdk.js"),
        );
        for (k, v) in &self.config.extra_import_map {
            map.insert(k.clone(), v.clone());
        }
        for (pkg, rel_vendor_path) in self.plugin_vendor_entries(plugin)? {
            let norm = normalize_relative_subpath(&rel_vendor_path, "plugin.toml")?;
            if !norm.starts_with("vendor/") {
                return Err(TsxDiagnostic {
                    code: "invalid_vendor_path".to_string(),
                    message: format!(
                        "plugin.toml vendor entry `{pkg}` must point inside `vendor/` (got `{rel_vendor_path}`)"
                    ),
                    file: "plugin.toml".to_string(),
                    line: None,
                    column: None,
                    specifier: Some(pkg),
                    allowed_imports: Vec::new(),
                }
                .boxed());
            }
            map.insert(pkg, format!("/_alex/mod/{graph_rev}/{plugin}/{norm}"));
        }
        Ok(map)
    }

    fn allowed_bare_imports(&self, plugin: &str) -> TsxResult<BTreeSet<String>> {
        let mut allowed: BTreeSet<String> = DEFAULT_APPROVED_IMPORTS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        for k in self.config.extra_import_map.keys() {
            allowed.insert(k.clone());
        }
        for k in self.plugin_vendor_entries(plugin)?.into_keys() {
            allowed.insert(k);
        }
        Ok(allowed)
    }

    /// Compute the deterministic immutable `graph_rev` for a plugin:
    /// `sha256(plugin_ui_tree + plugin_vendor_tree + oxc_version + import_map_hash)`.
    pub fn compute_graph_rev(&self, plugin: &str) -> TsxResult<String> {
        let ui_dir = self.plugin_ui_dir(plugin)?;
        if !ui_dir.is_dir() {
            return Err(TsxDiagnostic {
                code: "not_found".to_string(),
                message: format!("plugin `{plugin}` has no ui/ directory"),
                file: format!("{plugin}/ui"),
                line: None,
                column: None,
                specifier: None,
                allowed_imports: Vec::new(),
            }
            .boxed());
        }

        let mut hasher = Sha256::new();
        hasher.update(b"alex.tsx_graph.v1\0");
        hasher.update(plugin.as_bytes());
        hasher.update(b"\0");
        hasher.update(OXC_TRANSFORM_VERSION.as_bytes());
        hasher.update(b"\0");

        // Fold canonicalized import-map template (vendor base + extra + plugin vendor entries).
        let import_map_template = self.import_map_for_plugin(plugin, "<rev>")?;
        let import_map_json = serde_json::to_vec(&import_map_template).unwrap_or_default();
        let import_map_hash = Sha256::digest(&import_map_json);
        hasher.update(import_map_hash);
        hasher.update(b"\0");

        // Fold every file under ui/ in deterministic sorted order.
        let ui_files = collect_sorted_files(&ui_dir)?;
        for (rel, full_path) in ui_files {
            let bytes = fs::read(&full_path).map_err(|e| {
                TsxDiagnostic {
                    code: "io_error".to_string(),
                    message: format!("failed reading `{rel}`: {e}"),
                    file: rel.clone(),
                    line: None,
                    column: None,
                    specifier: None,
                    allowed_imports: Vec::new(),
                }
                .boxed()
            })?;
            hasher.update(b"ui:");
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
            hasher.update(b"\0");
        }

        // Fold optional vendor/ files and plugin.toml if present.
        let plugin_root = self.plugin_root_dir(plugin)?;
        let vendor_dir = plugin_root.join("vendor");
        if vendor_dir.is_dir() {
            for (rel, full_path) in collect_sorted_files(&vendor_dir)? {
                let bytes = fs::read(&full_path).map_err(|e| {
                    TsxDiagnostic {
                        code: "io_error".to_string(),
                        message: format!("failed reading `vendor/{rel}`: {e}"),
                        file: format!("vendor/{rel}"),
                        line: None,
                        column: None,
                        specifier: None,
                        allowed_imports: Vec::new(),
                    }
                    .boxed()
                })?;
                hasher.update(b"vendor:");
                hasher.update(rel.as_bytes());
                hasher.update(b"\0");
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(&bytes);
                hasher.update(b"\0");
            }
        }

        let digest = hasher.finalize();
        // 32 hex chars (128 bits) keeps URLs compact while staying collision-free.
        Ok(hex_encode(&digest[..16]))
    }

    /// Resolve a requested module path under `<plugin>/ui/` (supporting extensionless `./Chart` -> `Chart.tsx`).
    pub fn resolve_ui_file(
        &self,
        plugin: &str,
        requested_path: &str,
    ) -> TsxResult<(String, PathBuf)> {
        let norm = normalize_relative_subpath(requested_path, requested_path)?;
        let ui_dir = self.plugin_ui_dir(plugin)?;
        let canonical_ui = fs::canonicalize(&ui_dir).map_err(|_| {
            TsxDiagnostic {
                code: "not_found".to_string(),
                message: format!("plugin `{plugin}` ui directory does not exist"),
                file: norm.clone(),
                line: None,
                column: None,
                specifier: None,
                allowed_imports: Vec::new(),
            }
            .boxed()
        })?;

        let candidates = resolution_candidates(&norm);
        for candidate_rel in candidates {
            let candidate_path = ui_dir.join(&candidate_rel);
            if candidate_path.is_file() {
                let canonical = fs::canonicalize(&candidate_path).map_err(|e| {
                    TsxDiagnostic {
                        code: "io_error".to_string(),
                        message: format!("failed to resolve `{candidate_rel}`: {e}"),
                        file: candidate_rel.clone(),
                        line: None,
                        column: None,
                        specifier: None,
                        allowed_imports: Vec::new(),
                    }
                    .boxed()
                })?;
                if !canonical.starts_with(&canonical_ui) {
                    return Err(TsxDiagnostic {
                        code: "path_escape".to_string(),
                        message: format!(
                            "resolved path `{candidate_rel}` escapes plugin `{plugin}` ui/ boundary"
                        ),
                        file: norm,
                        line: None,
                        column: None,
                        specifier: Some(requested_path.to_string()),
                        allowed_imports: Vec::new(),
                    }
                    .boxed());
                }
                return Ok((candidate_rel, canonical));
            }
        }

        Err(TsxDiagnostic {
            code: "not_found".to_string(),
            message: format!(
                "module `{norm}` not found under plugin `{plugin}/ui/` (tried .tsx/.ts/.jsx/.js/.mjs/.css and index.*)"
            ),
            file: norm,
            line: None,
            column: None,
            specifier: Some(requested_path.to_string()),
            allowed_imports: Vec::new(),
        }
        .boxed())
    }

    /// Compile a single module for `(plugin, graph_rev, requested_path)`, using the in-memory LRU cache.
    pub fn compile_module(
        &self,
        plugin: &str,
        graph_rev: &str,
        requested_path: &str,
    ) -> TsxResult<Arc<CompiledModule>> {
        validate_plugin_id(plugin)?;
        let norm_req = normalize_relative_subpath(requested_path, requested_path)?;
        let cache_key = (graph_rev.to_string(), format!("{plugin}/{norm_req}"));

        {
            let mut guard = self.cache.write().expect("tsx_host cache lock poisoned");
            if let Some(hit) = guard.get(&cache_key) {
                return Ok(hit);
            }
        }

        // Verify requested graph_rev matches current tree before compiling a fresh entry.
        let current_rev = self.compute_graph_rev(plugin)?;
        if current_rev != graph_rev {
            return Err(TsxDiagnostic {
                code: "stale_graph_rev".to_string(),
                message: format!(
                    "graph_rev `{graph_rev}` does not match current generation `{current_rev}` for plugin `{plugin}`"
                ),
                file: norm_req,
                line: None,
                column: None,
                specifier: None,
                allowed_imports: Vec::new(),
            }
            .boxed());
        }

        // Serve static plugin-declared vendor JS files from `<plugin>/vendor/...`.
        if let Some(vendor_rel) = norm_req.strip_prefix("vendor/") {
            let compiled = self.load_vendor_file(plugin, vendor_rel)?;
            let arc = Arc::new(compiled);
            let mut guard = self.cache.write().expect("tsx_host cache lock poisoned");
            guard.insert(cache_key, arc.clone(), self.config.max_cache_entries);
            return Ok(arc);
        }

        let (resolved_rel, full_path) = self.resolve_ui_file(plugin, &norm_req)?;
        let source = fs::read_to_string(&full_path).map_err(|e| {
            TsxDiagnostic {
                code: "io_error".to_string(),
                message: format!("failed reading `{resolved_rel}`: {e}"),
                file: resolved_rel.clone(),
                line: None,
                column: None,
                specifier: None,
                allowed_imports: Vec::new(),
            }
            .boxed()
        })?;

        let compiled = if resolved_rel.ends_with(".css") {
            let scoped = wrap_plugin_css(plugin, &source)?;
            CompiledModule {
                code: scoped,
                content_type: "text/css; charset=utf-8",
                source_rel_path: resolved_rel,
                imports: Vec::new(),
            }
        } else {
            let allowed = self.allowed_bare_imports(plugin)?;
            let ui_dir = self.plugin_ui_dir(plugin)?;
            compile_ts_source(
                &source,
                &resolved_rel,
                &ui_dir,
                &allowed,
                self.config.include_inline_sourcemap,
            )?
        };

        let arc = Arc::new(compiled);
        let mut guard = self.cache.write().expect("tsx_host cache lock poisoned");
        guard.insert(cache_key, arc.clone(), self.config.max_cache_entries);
        Ok(arc)
    }

    fn load_vendor_file(
        &self,
        plugin: &str,
        vendor_rel: &str,
    ) -> TsxResult<CompiledModule> {
        let plugin_root = self.plugin_root_dir(plugin)?;
        let vendor_dir = plugin_root.join("vendor");
        let canonical_vendor = fs::canonicalize(&vendor_dir).map_err(|_| {
            TsxDiagnostic {
                code: "not_found".to_string(),
                message: format!("plugin `{plugin}` has no vendor/ directory"),
                file: format!("vendor/{vendor_rel}"),
                line: None,
                column: None,
                specifier: None,
                allowed_imports: Vec::new(),
            }
            .boxed()
        })?;
        let candidate = vendor_dir.join(vendor_rel);
        let canonical = fs::canonicalize(&candidate).map_err(|_| {
            TsxDiagnostic {
                code: "not_found".to_string(),
                message: format!("vendor file `vendor/{vendor_rel}` not found"),
                file: format!("vendor/{vendor_rel}"),
                line: None,
                column: None,
                specifier: None,
                allowed_imports: Vec::new(),
            }
            .boxed()
        })?;
        if !canonical.starts_with(&canonical_vendor) {
            return Err(TsxDiagnostic {
                code: "path_escape".to_string(),
                message: format!("vendor path `vendor/{vendor_rel}` escapes plugin vendor/ root"),
                file: format!("vendor/{vendor_rel}"),
                line: None,
                column: None,
                specifier: None,
                allowed_imports: Vec::new(),
            }
            .boxed());
        }
        let code = fs::read_to_string(&canonical).map_err(|e| {
            TsxDiagnostic {
                code: "io_error".to_string(),
                message: format!("failed reading `vendor/{vendor_rel}`: {e}"),
                file: format!("vendor/{vendor_rel}"),
                line: None,
                column: None,
                specifier: None,
                allowed_imports: Vec::new(),
            }
            .boxed()
        })?;
        let content_type = if vendor_rel.ends_with(".css") {
            "text/css; charset=utf-8"
        } else {
            "application/javascript; charset=utf-8"
        };
        Ok(CompiledModule {
            code,
            content_type,
            source_rel_path: format!("vendor/{vendor_rel}"),
            imports: Vec::new(),
        })
    }

    /// Build the flat graph manifest (`manifest.json`) for 1-wave client modulepreload.
    pub fn build_manifest(
        &self,
        plugin: &str,
        graph_rev: &str,
    ) -> TsxResult<GraphManifest> {
        validate_plugin_id(plugin)?;
        let current_rev = self.compute_graph_rev(plugin)?;
        if current_rev != graph_rev {
            return Err(TsxDiagnostic {
                code: "stale_graph_rev".to_string(),
                message: format!(
                    "graph_rev `{graph_rev}` does not match current generation `{current_rev}`"
                ),
                file: "manifest.json".to_string(),
                line: None,
                column: None,
                specifier: None,
                allowed_imports: Vec::new(),
            }
            .boxed());
        }

        let ui_dir = self.plugin_ui_dir(plugin)?;
        let files = collect_sorted_files(&ui_dir)?;
        let mut modules = Vec::new();
        for (rel, _) in files {
            if !is_supported_ui_asset(&rel) {
                continue;
            }
            let compiled = self.compile_module(plugin, graph_rev, &rel)?;
            let kind = if rel.ends_with(".css") {
                "style"
            } else {
                "script"
            };
            modules.push(ManifestModuleEntry {
                url: format!("/_alex/mod/{graph_rev}/{plugin}/{rel}"),
                path: rel,
                kind: kind.to_string(),
                bytes: compiled.code.len(),
                imports: compiled.imports.clone(),
            });
        }

        let import_map = self.import_map_for_plugin(plugin, graph_rev)?;
        Ok(GraphManifest {
            graph_rev: graph_rev.to_string(),
            plugin: plugin.to_string(),
            oxc_version: OXC_TRANSFORM_VERSION.to_string(),
            import_map,
            modules,
        })
    }

    /// Render the credential-free sandbox HTML wrapper for `GET /_alex/sandbox/<graph_rev>/<plugin>/<entry>`.
    pub fn render_sandbox_html(
        &self,
        plugin: &str,
        graph_rev: &str,
        entry: &str,
    ) -> TsxResult<HttpResponse> {
        validate_plugin_id(plugin)?;
        let norm_entry = normalize_relative_subpath(entry, entry)?;
        // Validate entry resolves & compiles cleanly so broken entries fail loud right away.
        let _ = self.compile_module(plugin, graph_rev, &norm_entry)?;
        let import_map = self.import_map_for_plugin(plugin, graph_rev)?;
        let nonce = generate_csp_nonce();

        let import_map_json = serde_json::to_string(&serde_json::json!({
            "imports": import_map,
        }))
        .unwrap_or_else(|_| "{\"imports\":{}}".to_string())
        // Prevent </script> breakout inside JSON script tag.
        .replace("</", "<\\/");

        let vendor_base = self.config.vendor_base_url.trim_end_matches('/');
        let entry_url = format!("/_alex/mod/{graph_rev}/{plugin}/{norm_entry}");
        let manifest_url = format!("/_alex/mod/{graph_rev}/{plugin}/manifest.json");
        let escaped_plugin = html_escape_attr(plugin);
        let escaped_rev = html_escape_attr(graph_rev);
        let js_plugin = serde_json::to_string(plugin).unwrap_or_else(|_| "\"\"".to_string());
        let js_rev = serde_json::to_string(graph_rev).unwrap_or_else(|_| "\"\"".to_string());
        let js_entry_url =
            serde_json::to_string(&entry_url).unwrap_or_else(|_| "\"\"".to_string());

        // Optional preload links for any .css or .tsx siblings in the manifest.
        let mut preload_links = String::new();
        if let Ok(manifest) = self.build_manifest(plugin, graph_rev) {
            for item in &manifest.modules {
                let href = html_escape_attr(&item.url);
                if item.kind == "script" {
                    preload_links.push_str(&format!(
                        "  <link rel=\"modulepreload\" href=\"{href}\" crossorigin=\"anonymous\">\n"
                    ));
                }
            }
        }

        let html = format!(
            r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>Alex Plugin · {escaped_plugin}</title>
  <link rel="stylesheet" href="{vendor_base}/tokens.css">
{preload_links}  <script type="importmap" nonce="{nonce}">{import_map_json}</script>
  <style nonce="{nonce}">
    html, body {{ margin: 0; padding: 0; background: var(--ground, #0f0d0c); color: var(--text, #ebe6da); font-family: var(--interface, system-ui, sans-serif); }}
    #root {{ min-height: 100vh; box-sizing: border-box; }}
  </style>
</head>
<body>
  <div id="root" data-alex-plugin="{escaped_plugin}" data-graph-rev="{escaped_rev}" data-manifest="{manifest_url}"></div>
  <script type="module" nonce="{nonce}">
    import {{ bootstrapSandboxPlugin }} from "@alex/sdk";
    const root = document.getElementById("root");
    const plugin = {js_plugin};
    const graphRev = {js_rev};
    const entryUrl = {js_entry_url};
    try {{
      const mod = await import(entryUrl);
      await bootstrapSandboxPlugin({{ root, plugin, graphRev, moduleExports: mod }});
    }} catch (err) {{
      const message = err instanceof Error ? err.message : String(err);
      const stack = err instanceof Error ? err.stack : undefined;
      window.parent?.postMessage({{
        protocol: "alex.plugin.broker.v1",
        kind: "error",
        plugin,
        graphRev,
        message,
        stack,
      }}, "*");
      if (root) {{
        root.textContent = "Plugin load error: " + message;
      }}
    }}
  </script>
</body>
</html>
"#
        );

        // Strict CSP: opaque-origin sandbox iframe has connect-src 'none' (all data flows via
        // postMessage broker), nonce-gated scripts, no X-Frame-Options: DENY (uses frame-ancestors 'self').
        let csp = format!(
            "default-src 'none'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; connect-src 'none'; img-src 'self' data: blob:; font-src 'self' data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'; object-src 'none'"
        );

        Ok(HttpResponse {
            status: 200,
            reason: "OK",
            headers: vec![
                ("Content-Type".to_string(), "text/html; charset=utf-8".to_string()),
                ("Content-Security-Policy".to_string(), csp),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                ("Referrer-Policy".to_string(), "no-referrer".to_string()),
                ("Cache-Control".to_string(), "no-store".to_string()),
            ],
            body: html.into_bytes(),
        })
    }

    /// Top-level HTTP request dispatcher for `/_alex/mod/...` and `/_alex/sandbox/...`.
    ///
    /// Returns `None` if `path` does not belong to the live-tsx subsystem.
    pub fn handle_request(&self, method: &str, raw_path: &str) -> Option<HttpResponse> {
        let path = raw_path.split('?').next().unwrap_or(raw_path);
        if let Some(rest) = path.strip_prefix("/_alex/mod/") {
            if method == "OPTIONS" {
                return Some(HttpResponse {
                    status: 204,
                    reason: "No Content",
                    headers: vec![
                        ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
                        (
                            "Access-Control-Allow-Methods".to_string(),
                            "GET, HEAD, OPTIONS".to_string(),
                        ),
                        ("Cache-Control".to_string(), "public, max-age=86400".to_string()),
                    ],
                    body: Vec::new(),
                });
            }
            if method != "GET" && method != "HEAD" {
                return Some(json_error_response(
                    405,
                    "Method Not Allowed",
                    &TsxDiagnostic {
                        code: "method_not_allowed".to_string(),
                        message: format!("method `{method}` not allowed on /_alex/mod/"),
                        file: rest.to_string(),
                        line: None,
                        column: None,
                        specifier: None,
                        allowed_imports: Vec::new(),
                    },
                    true,
                ));
            }
            return Some(self.handle_mod_request(rest, method == "HEAD"));
        }

        if let Some(rest) = path.strip_prefix("/_alex/sandbox/") {
            if method != "GET" && method != "HEAD" {
                return Some(json_error_response(
                    405,
                    "Method Not Allowed",
                    &TsxDiagnostic {
                        code: "method_not_allowed".to_string(),
                        message: format!("method `{method}` not allowed on /_alex/sandbox/"),
                        file: rest.to_string(),
                        line: None,
                        column: None,
                        specifier: None,
                        allowed_imports: Vec::new(),
                    },
                    false,
                ));
            }
            return Some(self.handle_sandbox_request(rest, method == "HEAD"));
        }

        None
    }

    fn handle_mod_request(&self, rest: &str, head_only: bool) -> HttpResponse {
        let Some((graph_rev, plugin, file_rel)) = split_rev_plugin_file(rest) else {
            return json_error_response(
                400,
                "Bad Request",
                &TsxDiagnostic {
                    code: "bad_request".to_string(),
                    message: "expected /_alex/mod/<graph_rev>/<plugin>/<file>".to_string(),
                    file: rest.to_string(),
                    line: None,
                    column: None,
                    specifier: None,
                    allowed_imports: Vec::new(),
                },
                true,
            );
        };

        if file_rel == "manifest.json" {
            return match self.build_manifest(plugin, graph_rev) {
                Ok(manifest) => {
                    let body = serde_json::to_vec(&manifest).unwrap_or_default();
                    HttpResponse {
                        status: 200,
                        reason: "OK",
                        headers: vec![
                            (
                                "Content-Type".to_string(),
                                "application/json; charset=utf-8".to_string(),
                            ),
                            (
                                "Cache-Control".to_string(),
                                "public, max-age=31536000, immutable".to_string(),
                            ),
                            ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
                            (
                                "Cross-Origin-Resource-Policy".to_string(),
                                "cross-origin".to_string(),
                            ),
                            ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                        ],
                        body: if head_only { Vec::new() } else { body },
                    }
                }
                Err(diag) => diag_to_http_error(&diag, true),
            };
        }

        match self.compile_module(plugin, graph_rev, file_rel) {
            Ok(compiled) => HttpResponse {
                status: 200,
                reason: "OK",
                headers: vec![
                    ("Content-Type".to_string(), compiled.content_type.to_string()),
                    (
                        "Cache-Control".to_string(),
                        "public, max-age=31536000, immutable".to_string(),
                    ),
                    ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
                    (
                        "Cross-Origin-Resource-Policy".to_string(),
                        "cross-origin".to_string(),
                    ),
                    ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                ],
                body: if head_only {
                    Vec::new()
                } else {
                    compiled.code.as_bytes().to_vec()
                },
            },
            Err(diag) => diag_to_http_error(&diag, true),
        }
    }

    fn handle_sandbox_request(&self, rest: &str, head_only: bool) -> HttpResponse {
        let Some((graph_rev, plugin, entry)) = split_rev_plugin_file(rest) else {
            return json_error_response(
                400,
                "Bad Request",
                &TsxDiagnostic {
                    code: "bad_request".to_string(),
                    message: "expected /_alex/sandbox/<graph_rev>/<plugin>/<entry>".to_string(),
                    file: rest.to_string(),
                    line: None,
                    column: None,
                    specifier: None,
                    allowed_imports: Vec::new(),
                },
                false,
            );
        };

        match self.render_sandbox_html(plugin, graph_rev, entry) {
            Ok(mut resp) => {
                if head_only {
                    resp.body.clear();
                }
                resp
            }
            Err(diag) => diag_to_http_error(&diag, false),
        }
    }
}

/// Compile a TypeScript/TSX/JS/JSX source string into browser ESM using `oxc` `0.154`
/// while enforcing closed-world bare-import and relative path-escape rules.
pub fn compile_ts_source(
    source_text: &str,
    rel_path: &str,
    ui_root: &Path,
    allowed_bare_imports: &BTreeSet<String>,
    include_inline_sourcemap: bool,
) -> TsxResult<CompiledModule> {
    let source_type = source_type_for_path(rel_path);
    let allocator = Allocator::default();

    // 1. Parse
    let parsed = Parser::new(&allocator, source_text, source_type).parse();
    if parsed.fatal_error || parsed.diagnostics.has_errors() {
        if let Some(err) = parsed.diagnostics.errors().next() {
            return Err(oxc_diag_to_tsx_diag("parse_error", rel_path, source_text, err).boxed());
        }
        return Err(TsxDiagnostic {
            code: "parse_error".to_string(),
            message: "fatal parse error".to_string(),
            file: rel_path.to_string(),
            line: None,
            column: None,
            specifier: None,
            allowed_imports: Vec::new(),
        }
        .boxed());
    }

    // Validate dynamic `import(...)` expressions from ModuleRecord before transform.
    for dyn_imp in &parsed.module_record.dynamic_imports {
        let start = dyn_imp.module_request.start as usize;
        let end = dyn_imp.module_request.end as usize;
        let raw_expr = source_text.get(start..end).unwrap_or("").trim();
        let (line, col) = offset_to_line_col(source_text, dyn_imp.span.start as usize);
        if let Some(lit) = unquote_js_string_literal(raw_expr) {
            validate_import_specifier(&lit, rel_path, ui_root, allowed_bare_imports, Some((line, col)))?;
        } else {
            return Err(TsxDiagnostic {
                code: "dynamic_import_disallowed".to_string(),
                message: format!(
                    "non-literal dynamic import `import({raw_expr})` is not allowed in closed-world live plugins; use static ESM imports or a literal approved specifier"
                ),
                file: rel_path.to_string(),
                line: Some(line),
                column: Some(col),
                specifier: Some(raw_expr.to_string()),
                allowed_imports: allowed_bare_imports.iter().cloned().collect(),
            }
            .boxed());
        }
    }

    let mut program = parsed.program;

    // 2. Semantic analysis
    let semantic_ret = SemanticBuilder::new()
        .with_check_syntax_error(true)
        .build(&program);
    if semantic_ret.diagnostics.has_errors()
        && let Some(err) = semantic_ret.diagnostics.errors().next()
    {
        return Err(oxc_diag_to_tsx_diag("semantic_error", rel_path, source_text, err).boxed());
    }

    // 3. Transform (TypeScript stripping + React automatic JSX runtime)
    let transform_opts = TransformOptions {
        jsx: JsxOptions {
            runtime: JsxRuntime::Automatic,
            import_source: Some("react".to_string()),
            development: false,
            ..JsxOptions::enable()
        },
        ..TransformOptions::default()
    };

    let source_path = Path::new(rel_path);
    let scoping = semantic_ret.semantic.into_scoping();
    let transform_ret = Transformer::new(&allocator, source_path, &transform_opts)
        .build_with_scoping(scoping, &mut program);
    if transform_ret.diagnostics.has_errors()
        && let Some(err) = transform_ret.diagnostics.errors().next()
    {
        return Err(oxc_diag_to_tsx_diag("transform_error", rel_path, source_text, err).boxed());
    }

    // 4. Closed-world validation of all remaining runtime ESM imports/re-exports
    //    (type-only imports were already erased by Transformer above).
    let mut validated_imports = Vec::new();
    let mut seen_imports = BTreeSet::new();
    for stmt in &program.body {
        let spec_and_span = match stmt {
            Statement::ImportDeclaration(decl) => {
                let d: &ImportDeclaration<'_> = decl;
                Some((d.source.value.as_str(), d.source.span.start as usize))
            }
            Statement::ExportAllDeclaration(decl) => {
                let d: &ExportAllDeclaration<'_> = decl;
                Some((d.source.value.as_str(), d.source.span.start as usize))
            }
            Statement::ExportFromDeclaration(decl) => {
                let d: &ExportFromDeclaration<'_> = decl;
                Some((d.source.value.as_str(), d.source.span.start as usize))
            }
            _ => None,
        };

        if let Some((specifier, offset)) = spec_and_span {
            let pos = if offset <= source_text.len() {
                Some(offset_to_line_col(source_text, offset))
            } else {
                None
            };
            validate_import_specifier(specifier, rel_path, ui_root, allowed_bare_imports, pos)?;
            if seen_imports.insert(specifier.to_string()) {
                validated_imports.push(specifier.to_string());
            }
        }
    }

    // 5. Codegen (+ optional inline source map)
    let mut codegen_opts = CodegenOptions::default();
    if include_inline_sourcemap {
        codegen_opts.source_map_path = Some(PathBuf::from(rel_path));
    }
    let printed = Codegen::new().with_options(codegen_opts).build(&program);
    let mut code = printed.code;
    if include_inline_sourcemap
        && let Some(map) = printed.map
    {
        if !code.ends_with('\n') {
            code.push('\n');
        }
        code.push_str("//# sourceMappingURL=");
        code.push_str(&map.to_data_url());
        code.push('\n');
    }

    Ok(CompiledModule {
        code,
        content_type: "application/javascript; charset=utf-8",
        source_rel_path: rel_path.to_string(),
        imports: validated_imports,
    })
}

/// Wrap plugin CSS server-side in `@scope ([data-alex-plugin="<plugin>"]) { ... }`.
///
/// Rejects external `@import` rules so plugin CSS stays closed-world.
pub fn wrap_plugin_css(plugin: &str, raw_css: &str) -> TsxResult<String> {
    validate_plugin_id(plugin)?;
    let lower = raw_css.to_ascii_lowercase();
    if lower.contains("@import") {
        return Err(TsxDiagnostic {
            code: "disallowed_css_import".to_string(),
            message: "CSS `@import` is disallowed in plugin stylesheets; load stylesheets via `@alex/sdk` `useStyle` or bundle local rules".to_string(),
            file: format!("{plugin}/ui/*.css"),
            line: None,
            column: None,
            specifier: Some("@import".to_string()),
            allowed_imports: Vec::new(),
        }
        .boxed());
    }
    let escaped_plugin = css_escape_attr(plugin);
    Ok(format!(
        "@scope ([data-alex-plugin=\"{escaped_plugin}\"]) {{\n{raw_css}\n}}\n"
    ))
}

fn validate_import_specifier(
    specifier: &str,
    current_rel_path: &str,
    ui_root: &Path,
    allowed_bare_imports: &BTreeSet<String>,
    pos: Option<(u32, u32)>,
) -> TsxResult<()> {
    let (line, column) = match pos {
        Some((l, c)) => (Some(l), Some(c)),
        None => (None, None),
    };

    if specifier.is_empty() || specifier.contains('\0') || specifier.contains('\\') {
        return Err(TsxDiagnostic {
            code: "invalid_import".to_string(),
            message: format!("invalid module specifier `{specifier}`"),
            file: current_rel_path.to_string(),
            line,
            column,
            specifier: Some(specifier.to_string()),
            allowed_imports: allowed_bare_imports.iter().cloned().collect(),
        }
        .boxed());
    }

    // Disallow absolute paths, protocol-relative URLs, and URL schemes (http:, https:, data:, blob:, etc.)
    if specifier.starts_with('/')
        || specifier.starts_with("//")
        || has_url_scheme(specifier)
    {
        return Err(TsxDiagnostic {
            code: "disallowed_bare_import".to_string(),
            message: format!(
                "external or absolute import `{specifier}` is blocked by closed-world policy; use a relative `./...` module inside `ui/` or an approved import ({})",
                allowed_bare_imports
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            file: current_rel_path.to_string(),
            line,
            column,
            specifier: Some(specifier.to_string()),
            allowed_imports: allowed_bare_imports.iter().cloned().collect(),
        }
        .boxed());
    }

    // Relative specifiers (`./...` or `../...`) must remain strictly inside this plugin's `ui/` root.
    if specifier.starts_with("./") || specifier.starts_with("../") || specifier == "." || specifier == ".." {
        let base_dir = Path::new(current_rel_path)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        let joined = base_dir.join(specifier);
        let mut stack: Vec<String> = Vec::new();
        for comp in joined.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    let s = seg.to_string_lossy();
                    if s.contains("..") {
                        return Err(TsxDiagnostic {
                            code: "path_escape".to_string(),
                            message: format!(
                                "relative import `{specifier}` from `{current_rel_path}` escapes plugin ui/ boundary"
                            ),
                            file: current_rel_path.to_string(),
                            line,
                            column,
                            specifier: Some(specifier.to_string()),
                            allowed_imports: Vec::new(),
                        }
                        .boxed());
                    }
                    stack.push(s.into_owned());
                }
                Component::ParentDir => {
                    if stack.pop().is_none() {
                        return Err(TsxDiagnostic {
                            code: "path_escape".to_string(),
                            message: format!(
                                "relative import `{specifier}` from `{current_rel_path}` escapes plugin ui/ directory (cross-plugin traversal is forbidden)"
                            ),
                            file: current_rel_path.to_string(),
                            line,
                            column,
                            specifier: Some(specifier.to_string()),
                            allowed_imports: Vec::new(),
                        }
                        .boxed());
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(TsxDiagnostic {
                        code: "path_escape".to_string(),
                        message: format!("absolute path `{specifier}` is forbidden"),
                        file: current_rel_path.to_string(),
                        line,
                        column,
                        specifier: Some(specifier.to_string()),
                        allowed_imports: Vec::new(),
                    }
                    .boxed());
                }
            }
        }

        // If the target exists on disk, also guard against symlink escapes out of `ui_root`.
        if let Ok(canonical_ui) = fs::canonicalize(ui_root) {
            let norm_target = stack.join("/");
            for cand in resolution_candidates(&norm_target) {
                let path = ui_root.join(&cand);
                if path.exists() {
                    if let Ok(canon) = fs::canonicalize(&path)
                        && !canon.starts_with(&canonical_ui)
                    {
                        return Err(TsxDiagnostic {
                            code: "path_escape".to_string(),
                            message: format!(
                                "relative import `{specifier}` resolves via symlink outside plugin ui/ directory"
                            ),
                            file: current_rel_path.to_string(),
                            line,
                            column,
                            specifier: Some(specifier.to_string()),
                            allowed_imports: Vec::new(),
                        }
                        .boxed());
                    }
                    break;
                }
            }
        }

        return Ok(());
    }

    // Bare specifier: must be explicitly approved in import map or plugin.toml [vendor].
    if !allowed_bare_imports.contains(specifier) {
        let allowed_list: Vec<String> = allowed_bare_imports.iter().cloned().collect();
        return Err(TsxDiagnostic {
            code: "disallowed_bare_import".to_string(),
            message: format!(
                "disallowed bare import `{specifier}` in `{current_rel_path}`. Approved bare imports: [{}]. To use an extra library, bundle an ESM file into this plugin's `vendor/` directory and declare it under `[vendor]` in `plugin.toml`.",
                allowed_list.join(", ")
            ),
            file: current_rel_path.to_string(),
            line,
            column,
            specifier: Some(specifier.to_string()),
            allowed_imports: allowed_list,
        }
        .boxed());
    }

    Ok(())
}

fn has_url_scheme(specifier: &str) -> bool {
    let Some(colon) = specifier.find(':') else {
        return false;
    };
    let prefix = &specifier[..colon];
    !prefix.is_empty()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn unquote_js_string_literal(raw: &str) -> Option<String> {
    if raw.len() < 2 {
        return None;
    }
    let bytes = raw.as_bytes();
    let quote = bytes[0];
    if (quote == b'\'' || quote == b'"') && bytes[raw.len() - 1] == quote {
        let inner = &raw[1..raw.len() - 1];
        if !inner.contains('\\') && !inner.contains(quote as char) {
            return Some(inner.to_string());
        }
    }
    None
}

fn source_type_for_path(rel_path: &str) -> SourceType {
    if rel_path.ends_with(".tsx") {
        SourceType::tsx()
    } else if rel_path.ends_with(".ts") || rel_path.ends_with(".mts") {
        SourceType::ts()
    } else if rel_path.ends_with(".jsx") {
        SourceType::jsx()
    } else {
        SourceType::mjs()
    }
}

fn is_supported_ui_asset(rel_path: &str) -> bool {
    rel_path.ends_with(".tsx")
        || rel_path.ends_with(".ts")
        || rel_path.ends_with(".jsx")
        || rel_path.ends_with(".js")
        || rel_path.ends_with(".mjs")
        || rel_path.ends_with(".css")
}

fn resolution_candidates(norm_rel: &str) -> Vec<String> {
    let mut out = Vec::new();
    if norm_rel.is_empty() {
        return out;
    }
    out.push(norm_rel.to_string());

    // TypeScript ESM style: `./Chart.js` -> `Chart.tsx` / `Chart.ts` / `Chart.jsx`
    if let Some(stem) = norm_rel.strip_suffix(".js") {
        out.push(format!("{stem}.tsx"));
        out.push(format!("{stem}.ts"));
        out.push(format!("{stem}.jsx"));
    } else if let Some(stem) = norm_rel.strip_suffix(".mjs") {
        out.push(format!("{stem}.mts"));
        out.push(format!("{stem}.ts"));
    } else if !has_known_extension(norm_rel) {
        // Extensionless `./Chart` -> `Chart.tsx`, `Chart.ts`, `Chart.jsx`, `Chart.js`, `Chart.mjs`, `Chart/index.*`
        out.push(format!("{norm_rel}.tsx"));
        out.push(format!("{norm_rel}.ts"));
        out.push(format!("{norm_rel}.jsx"));
        out.push(format!("{norm_rel}.js"));
        out.push(format!("{norm_rel}.mjs"));
        out.push(format!("{norm_rel}/index.tsx"));
        out.push(format!("{norm_rel}/index.ts"));
        out.push(format!("{norm_rel}/index.jsx"));
        out.push(format!("{norm_rel}/index.js"));
    }
    out
}

fn has_known_extension(path: &str) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    matches!(
        file_name.rsplit_once('.').map(|(_, ext)| ext),
        Some("tsx" | "ts" | "mts" | "jsx" | "js" | "mjs" | "css" | "json")
    )
}

fn validate_plugin_id(plugin: &str) -> TsxResult<()> {
    if plugin.is_empty() || plugin.len() > 64 {
        return Err(TsxDiagnostic {
            code: "invalid_plugin".to_string(),
            message: format!("invalid plugin identifier `{plugin}`"),
            file: plugin.to_string(),
            line: None,
            column: None,
            specifier: None,
            allowed_imports: Vec::new(),
        }
        .boxed());
    }
    let mut chars = plugin.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !first_ok || !rest_ok || plugin.contains("..") {
        return Err(TsxDiagnostic {
            code: "invalid_plugin".to_string(),
            message: format!("invalid plugin identifier `{plugin}`"),
            file: plugin.to_string(),
            line: None,
            column: None,
            specifier: None,
            allowed_imports: Vec::new(),
        }
        .boxed());
    }
    Ok(())
}

fn normalize_relative_subpath(raw: &str, file_ctx: &str) -> TsxResult<String> {
    let trimmed = raw.trim_start_matches("./");
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.to_ascii_lowercase().contains("%2e")
        || trimmed.to_ascii_lowercase().contains("%2f")
    {
        return Err(TsxDiagnostic {
            code: "path_escape".to_string(),
            message: format!("invalid or unsafe relative path `{raw}`"),
            file: file_ctx.to_string(),
            line: None,
            column: None,
            specifier: Some(raw.to_string()),
            allowed_imports: Vec::new(),
        }
        .boxed());
    }

    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains("..") {
            return Err(TsxDiagnostic {
                code: "path_escape".to_string(),
                message: format!("path traversal (`..`) rejected in `{raw}`"),
                file: file_ctx.to_string(),
                line: None,
                column: None,
                specifier: Some(raw.to_string()),
                allowed_imports: Vec::new(),
            }
            .boxed());
        }
        parts.push(seg);
    }

    if parts.is_empty() {
        return Err(TsxDiagnostic {
            code: "path_escape".to_string(),
            message: format!("empty module path `{raw}`"),
            file: file_ctx.to_string(),
            line: None,
            column: None,
            specifier: Some(raw.to_string()),
            allowed_imports: Vec::new(),
        }
        .boxed());
    }
    Ok(parts.join("/"))
}

fn split_rev_plugin_file(rest: &str) -> Option<(&str, &str, &str)> {
    let mut parts = rest.splitn(3, '/');
    let rev = parts.next()?;
    let plugin = parts.next()?;
    let file = parts.next()?;
    if rev.is_empty() || plugin.is_empty() || file.is_empty() {
        return None;
    }
    if !rev.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-' || b == b'_') {
        return None;
    }
    Some((rev, plugin, file))
}

fn collect_sorted_files(root: &Path) -> TsxResult<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    collect_files_rec(root, root, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn collect_files_rec(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> TsxResult<()> {
    let entries = fs::read_dir(dir).map_err(|e| {
        TsxDiagnostic {
            code: "io_error".to_string(),
            message: format!("failed listing directory {}: {e}", dir.display()),
            file: dir.display().to_string(),
            line: None,
            column: None,
            specifier: None,
            allowed_imports: Vec::new(),
        }
        .boxed()
    })?;

    for entry in entries {
        let entry = entry.map_err(|e| {
            TsxDiagnostic {
                code: "io_error".to_string(),
                message: format!("failed reading dir entry: {e}"),
                file: dir.display().to_string(),
                line: None,
                column: None,
                specifier: None,
                allowed_imports: Vec::new(),
            }
            .boxed()
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|e| {
            TsxDiagnostic {
                code: "io_error".to_string(),
                message: format!("failed statting {}: {e}", path.display()),
                file: path.display().to_string(),
                line: None,
                column: None,
                specifier: None,
                allowed_imports: Vec::new(),
            }
            .boxed()
        })?;
        if file_type.is_dir() {
            collect_files_rec(root, &path, out)?;
        } else if file_type.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_str, path));
        }
    }
    Ok(())
}

/// Minimal zero-dep TOML parser extracting `[vendor]` or `[ui.vendor]` string pairs from `plugin.toml`.
fn parse_plugin_vendor_table(toml_src: &str) -> TsxResult<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let mut in_vendor_section = false;

    for (idx, raw_line) in toml_src.lines().enumerate() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_vendor_section = section == "vendor" || section == "ui.vendor";
            continue;
        }
        if !in_vendor_section {
            continue;
        }
        let Some((raw_k, raw_v)) = line.split_once('=') else {
            return Err(TsxDiagnostic {
                code: "invalid_manifest".to_string(),
                message: format!("malformed [vendor] line in plugin.toml: `{line}`"),
                file: "plugin.toml".to_string(),
                line: Some((idx + 1) as u32),
                column: Some(1),
                specifier: None,
                allowed_imports: Vec::new(),
            }
            .boxed());
        };
        let key = unquote_toml_key(raw_k.trim());
        let val = unquote_toml_string(raw_v.trim()).ok_or_else(|| {
            TsxDiagnostic {
                code: "invalid_manifest".to_string(),
                message: format!(
                    "expected quoted string path for vendor entry `{key}` in plugin.toml"
                ),
                file: "plugin.toml".to_string(),
                line: Some((idx + 1) as u32),
                column: None,
                specifier: Some(key.clone()),
                allowed_imports: Vec::new(),
            }
            .boxed()
        })?;
        if !key.is_empty() {
            out.insert(key, val);
        }
    }

    Ok(out)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..i],
            _ => {}
        }
    }
    line
}

fn unquote_toml_key(raw: &str) -> String {
    unquote_toml_string(raw).unwrap_or_else(|| raw.to_string())
}

fn unquote_toml_string(raw: &str) -> Option<String> {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        Some(raw[1..raw.len() - 1].to_string())
    } else {
        None
    }
}

fn oxc_diag_to_tsx_diag(
    code: &str,
    rel_path: &str,
    source_text: &str,
    diag: &oxc_diagnostics::OxcDiagnostic,
) -> TsxDiagnostic {
    let pos = diag
        .labels
        .first()
        .map(|label| offset_to_line_col(source_text, label.offset() as usize));
    TsxDiagnostic {
        code: code.to_string(),
        message: diag.message.to_string(),
        file: rel_path.to_string(),
        line: pos.map(|(l, _)| l),
        column: pos.map(|(_, c)| c),
        specifier: None,
        allowed_imports: Vec::new(),
    }
}

fn offset_to_line_col(source: &str, byte_offset: usize) -> (u32, u32) {
    let clamped = byte_offset.min(source.len());
    let prefix = &source[..clamped];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() as u32 + 1;
    let last_nl = prefix.rfind('\n').map_or(0, |i| i + 1);
    let col = prefix[last_nl..].chars().count() as u32 + 1;
    (line, col)
}

fn diag_to_http_error(diag: &TsxDiagnostic, cors: bool) -> HttpResponse {
    let (status, reason) = match diag.code.as_str() {
        "not_found" => (404, "Not Found"),
        "stale_graph_rev" => (409, "Conflict"),
        "path_escape" | "disallowed_bare_import" | "dynamic_import_disallowed" | "disallowed_css_import" => {
            (403, "Forbidden")
        }
        "parse_error" | "semantic_error" | "transform_error" | "invalid_manifest" => {
            (422, "Unprocessable Entity")
        }
        _ => (400, "Bad Request"),
    };
    json_error_response(status, reason, diag, cors)
}

fn json_error_response(
    status: u16,
    reason: &'static str,
    diag: &TsxDiagnostic,
    cors: bool,
) -> HttpResponse {
    let body = serde_json::to_vec(&serde_json::json!({ "error": diag })).unwrap_or_default();
    let mut headers = vec![
        (
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        ),
        ("Cache-Control".to_string(), "no-store".to_string()),
        ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
    ];
    if cors {
        headers.push(("Access-Control-Allow-Origin".to_string(), "*".to_string()));
    }
    HttpResponse {
        status,
        reason,
        headers,
        body,
    }
}

fn generate_csp_nonce() -> String {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let mut bytes = [0u8; 24];
    bytes[..16].copy_from_slice(a.as_bytes());
    bytes[16..24].copy_from_slice(&b.as_bytes()[..8]);
    hex_encode(&bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn html_escape_attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn css_escape_attr(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_plugins_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "alex-tsx-host-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_fixture(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn compiles_tsx_to_browser_esm_with_sourcemap_and_strips_types() {
        let root = make_temp_plugins_dir("compile");
        write_fixture(
            &root,
            "demo/ui/App.tsx",
            r#"
import { useState } from "react";
import type { NonExistentTypeOnly } from "some-unapproved-types";
import { Card, Metric } from "@alex/sdk";
import { Chart } from "./Chart";

interface Props {
  title: string;
}

export default function App({ title }: Props) {
  const [count, setCount] = useState<number>(0);
  return (
    <Card title={title}>
      <Metric label="Clicks" value={count} />
      <Chart points={[1, 2, 3]} onBump={() => setCount((c) => c + 1)} />
    </Card>
  );
}
"#,
        );
        write_fixture(
            &root,
            "demo/ui/Chart.tsx",
            r#"
export function Chart({ points, onBump }: { points: number[]; onBump: () => void }) {
  return <button onClick={onBump}>Points: {points.length}</button>;
}
"#,
        );

        let host = TsxHost::new(TsxHostConfig::new(&root));
        let rev = host.compute_graph_rev("demo").unwrap();

        let resp = host
            .handle_request("GET", &format!("/_alex/mod/{rev}/demo/App.tsx"))
            .expect("route matched");
        assert_eq!(resp.status, 200, "body: {:?}", resp.body_utf8());
        assert_eq!(
            resp.header("Content-Type"),
            Some("application/javascript; charset=utf-8")
        );
        assert_eq!(
            resp.header("Cache-Control"),
            Some("public, max-age=31536000, immutable")
        );
        assert_eq!(resp.header("Access-Control-Allow-Origin"), Some("*"));

        let js = resp.body_utf8().unwrap();
        assert!(js.contains("react/jsx-runtime"), "expected automatic JSX runtime: {js}");
        assert!(js.contains("from \"./Chart\"") || js.contains("from './Chart'"));
        assert!(!js.contains("interface Props"), "TS interface should be stripped: {js}");
        assert!(
            !js.contains("some-unapproved-types"),
            "type-only import should be erased: {js}"
        );
        assert!(
            js.contains("//# sourceMappingURL=data:application/json"),
            "inline sourcemap expected: {js}"
        );

        // Warm cache hit check
        let stats_after_first = host.cache_stats();
        assert_eq!(stats_after_first.misses, 1);
        assert_eq!(stats_after_first.hits, 0);
        let resp2 = host
            .handle_request("GET", &format!("/_alex/mod/{rev}/demo/App.tsx"))
            .unwrap();
        assert_eq!(resp2.status, 200);
        let stats_after_second = host.cache_stats();
        assert_eq!(stats_after_second.hits, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolves_extensionless_and_ts_esm_js_relative_modules() {
        let root = make_temp_plugins_dir("resolve");
        write_fixture(
            &root,
            "analytics/ui/Chart.tsx",
            "export const Chart = () => <div>chart</div>;\n",
        );
        write_fixture(
            &root,
            "analytics/ui/widgets/index.ts",
            "export const answer: number = 42;\n",
        );

        let host = TsxHost::new(TsxHostConfig::new(&root));
        let rev = host.compute_graph_rev("analytics").unwrap();

        // Extensionless `./Chart` -> `Chart.tsx`
        let r1 = host
            .handle_request("GET", &format!("/_alex/mod/{rev}/analytics/Chart"))
            .unwrap();
        assert_eq!(r1.status, 200);
        assert!(r1.body_utf8().unwrap().contains("react/jsx-runtime"));

        // TS ESM convention `./Chart.js` -> `Chart.tsx`
        let r2 = host
            .handle_request("GET", &format!("/_alex/mod/{rev}/analytics/Chart.js"))
            .unwrap();
        assert_eq!(r2.status, 200);

        // Directory index `./widgets` -> `widgets/index.ts`
        let r3 = host
            .handle_request("GET", &format!("/_alex/mod/{rev}/analytics/widgets"))
            .unwrap();
        assert_eq!(r3.status, 200);
        assert!(r3.body_utf8().unwrap().contains("42"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_unapproved_bare_imports_and_allows_plugin_toml_vendor() {
        let root = make_temp_plugins_dir("bare");
        write_fixture(
            &root,
            "bad/ui/App.tsx",
            "import _ from 'lodash';\nexport default () => <div>{_.VERSION}</div>;\n",
        );

        let host = TsxHost::new(TsxHostConfig::new(&root));
        let rev = host.compute_graph_rev("bad").unwrap();
        let err = host.compile_module("bad", &rev, "App.tsx").unwrap_err();
        assert_eq!(err.code, "disallowed_bare_import");
        assert_eq!(err.specifier.as_deref(), Some("lodash"));
        assert!(err.allowed_imports.contains(&"react".to_string()));
        assert!(err.allowed_imports.contains(&"@alex/sdk".to_string()));
        assert!(err.message.contains("plugin.toml"));

        let http = host
            .handle_request("GET", &format!("/_alex/mod/{rev}/bad/App.tsx"))
            .unwrap();
        assert_eq!(http.status, 403);

        // Now declare a plugin-local vendor module in plugin.toml and verify it IS allowed.
        write_fixture(
            &root,
            "good/plugin.toml",
            "[plugin]\nname = \"good\"\n\n[vendor]\n\"tiny-math\" = \"vendor/tiny-math.js\"\n",
        );
        write_fixture(
            &root,
            "good/vendor/tiny-math.js",
            "export const double = (n) => n * 2;\n",
        );
        write_fixture(
            &root,
            "good/ui/App.tsx",
            "import { double } from 'tiny-math';\nexport default () => <span>{double(21)}</span>;\n",
        );

        let good_rev = host.compute_graph_rev("good").unwrap();
        let compiled = host.compile_module("good", &good_rev, "App.tsx").unwrap();
        assert!(compiled.imports.contains(&"tiny-math".to_string()));
        let vendor_resp = host
            .handle_request("GET", &format!("/_alex/mod/{good_rev}/good/vendor/tiny-math.js"))
            .unwrap();
        assert_eq!(vendor_resp.status, 200);
        assert!(vendor_resp.body_utf8().unwrap().contains("n * 2"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_cross_plugin_relative_escapes_and_external_urls() {
        let root = make_temp_plugins_dir("escape");
        write_fixture(
            &root,
            "secret/ui/Key.ts",
            "export const SECRET = 'top-secret';\n",
        );
        write_fixture(
            &root,
            "attacker/ui/Escape.tsx",
            "import { SECRET } from '../../secret/ui/Key';\nexport default () => <div>{SECRET}</div>;\n",
        );
        write_fixture(
            &root,
            "attacker/ui/Remote.tsx",
            "import evil from 'https://evil.example/payload.js';\nexport default () => <div>{evil}</div>;\n",
        );
        write_fixture(
            &root,
            "attacker/ui/Dynamic.tsx",
            "export async function load(u: string) { return import(u); }\n",
        );

        let host = TsxHost::new(TsxHostConfig::new(&root));
        let rev = host.compute_graph_rev("attacker").unwrap();

        let e1 = host.compile_module("attacker", &rev, "Escape.tsx").unwrap_err();
        assert_eq!(e1.code, "path_escape");

        let e2 = host.compile_module("attacker", &rev, "Remote.tsx").unwrap_err();
        assert_eq!(e2.code, "disallowed_bare_import");

        let e3 = host.compile_module("attacker", &rev, "Dynamic.tsx").unwrap_err();
        assert_eq!(e3.code, "dynamic_import_disallowed");

        // URL path traversal must also be rejected
        let http = host
            .handle_request("GET", &format!("/_alex/mod/{rev}/attacker/../../secret/ui/Key.ts"))
            .unwrap();
        assert_eq!(http.status, 403);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wraps_plugin_css_in_at_scope_and_blocks_css_import() {
        let root = make_temp_plugins_dir("css");
        write_fixture(
            &root,
            "kanban/ui/board.css",
            ".column { display: grid; gap: var(--s8); }\n",
        );
        write_fixture(
            &root,
            "kanban/ui/bad.css",
            "@import url('https://evil.example/a.css');\n.x { color: red; }\n",
        );

        let host = TsxHost::new(TsxHostConfig::new(&root));
        let rev = host.compute_graph_rev("kanban").unwrap();

        let resp = host
            .handle_request("GET", &format!("/_alex/mod/{rev}/kanban/board.css"))
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("Content-Type"), Some("text/css; charset=utf-8"));
        assert_eq!(resp.header("Access-Control-Allow-Origin"), Some("*"));
        let css = resp.body_utf8().unwrap();
        assert!(
            css.starts_with("@scope ([data-alex-plugin=\"kanban\"]) {"),
            "expected @scope wrapper: {css}"
        );
        assert!(css.contains(".column { display: grid; gap: var(--s8); }"));

        let bad_resp = host
            .handle_request("GET", &format!("/_alex/mod/{rev}/kanban/bad.css"))
            .unwrap();
        assert_eq!(bad_resp.status, 403);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn invalidates_graph_rev_when_child_file_changes_and_serves_manifest_and_sandbox() {
        let root = make_temp_plugins_dir("rev");
        write_fixture(
            &root,
            "boletim/ui/App.tsx",
            "import { Chart } from './Chart';\nexport default () => <Chart n={1} />;\n",
        );
        write_fixture(
            &root,
            "boletim/ui/Chart.tsx",
            "export const Chart = ({ n }: { n: number }) => <div>v1:{n}</div>;\n",
        );
        write_fixture(
            &root,
            "boletim/ui/theme.css",
            ".headline { color: var(--gold); }\n",
        );

        let host = TsxHost::new(TsxHostConfig::new(&root));
        let rev1 = host.compute_graph_rev("boletim").unwrap();

        // Manifest endpoint lists flat graph for 1-wave client preload
        let manifest_resp = host
            .handle_request("GET", &format!("/_alex/mod/{rev1}/boletim/manifest.json"))
            .unwrap();
        assert_eq!(manifest_resp.status, 200);
        assert_eq!(manifest_resp.header("Access-Control-Allow-Origin"), Some("*"));
        assert_eq!(
            manifest_resp.header("Cache-Control"),
            Some("public, max-age=31536000, immutable")
        );
        let manifest: GraphManifest = serde_json::from_slice(&manifest_resp.body).unwrap();
        assert_eq!(manifest.graph_rev, rev1);
        assert_eq!(manifest.modules.len(), 3);
        assert!(manifest.import_map.contains_key("react"));
        assert!(manifest.import_map.contains_key("@alex/sdk"));

        // Sandbox HTML wrapper: importmap, strict CSP, no X-Frame-Options: DENY, root mount attr
        let sandbox_resp = host
            .handle_request("GET", &format!("/_alex/sandbox/{rev1}/boletim/App.tsx"))
            .unwrap();
        assert_eq!(sandbox_resp.status, 200);
        assert_eq!(sandbox_resp.header("X-Frame-Options"), None);
        let csp = sandbox_resp.header("Content-Security-Policy").unwrap();
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("connect-src 'none'"));
        assert!(csp.contains("frame-ancestors 'self'"));
        assert!(csp.contains("script-src 'self' 'nonce-"));
        let html = sandbox_resp.body_utf8().unwrap();
        assert!(html.contains("<script type=\"importmap\""));
        assert!(html.contains("data-alex-plugin=\"boletim\""));
        assert!(html.contains(&format!("/_alex/mod/{rev1}/boletim/App.tsx")));

        // Modify child file Chart.tsx -> graph_rev MUST change!
        write_fixture(
            &root,
            "boletim/ui/Chart.tsx",
            "export const Chart = ({ n }: { n: number }) => <div>v2:{n * 10}</div>;\n",
        );
        let rev2 = host.compute_graph_rev("boletim").unwrap();
        assert_ne!(rev1, rev2, "child edit must advance graph_rev");

        // Requesting an uncached file under stale rev1 must fail with 409 Conflict
        let stale = host
            .handle_request("GET", &format!("/_alex/mod/{rev1}/boletim/DoesNotExistCached.tsx"))
            .unwrap();
        assert_eq!(stale.status, 409);

        // New rev2 serves updated Chart.tsx
        let updated = host
            .handle_request("GET", &format!("/_alex/mod/{rev2}/boletim/Chart.tsx"))
            .unwrap();
        assert_eq!(updated.status, 200);
        assert!(updated.body_utf8().unwrap().contains("v2:"));

        let _ = fs::remove_dir_all(&root);
    }
}
