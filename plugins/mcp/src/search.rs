//! KV-preserving partial tool disclosure index (`~/.alex/cache/mcp-catalog.json`).
//!
//! Beats known MCP search pitfalls:
//! 1. **Zero KV thrash:** Schemas stay in disk cache and are returned ONLY on-demand as append-only
//!    tool results (never mutating Core's static `tools[]` prefix).
//! 2. **Delimiter-aware tokenization:** Splits on `_`, `-`, `.`, `/`, `::`, whitespace, AND
//!    `camelCase` boundaries plus exact canonical (`server.tool` / `mcp__server__tool`) boost,
//!    fixing Codex's underscore-atom miss bug.
//! 3. **Codex-grade byte caps:** Caps descriptions at 1,000 B and input schemas at 4,096 B,
//!    strips unused `outputSchema`, and ensures `"properties": {}` exists for OpenAI parity.
//! 4. **Zero silent empty completions (`codex#24536`):** On zero hits, always returns available
//!    server namespaces and sample tool names so smaller/eco models recover in 1 turn.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub const MAX_MCP_TOOL_DESCRIPTION_BYTES: usize = 1_000;
pub const MAX_INPUT_SCHEMA_BYTES: usize = 4_096;
pub const DEFAULT_SEARCH_LIMIT: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedTool {
    pub name: String,
    pub canonical_id: String,
    #[serde(default)]
    pub description: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedServer {
    #[serde(default)]
    pub description: String,
    pub cached_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    #[serde(default)]
    pub tools: Vec<CachedTool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolCatalogCache {
    #[serde(default)]
    pub servers: BTreeMap<String, CachedServer>,
}

impl ToolCatalogCache {
    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.is_file() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cat: Self = serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
        Ok(cat)
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let payload = serde_json::to_string_pretty(self)? + "\n";
        let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        fs::write(&tmp, payload.as_bytes()).with_context(|| format!("writing {}", tmp.display()))?;
        fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
        Ok(())
    }
}

/// Accept both canonical `server.tool` and Codex/Claude `mcp__server__tool` or `server/tool`.
pub fn parse_tool_ref(raw: &str) -> Option<(&str, &str)> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("mcp__") {
        let (srv, tool) = rest.split_once("__")?;
        if !srv.is_empty() && !tool.is_empty() {
            return Some((srv, tool));
        }
    }
    if let Some((srv, tool)) = trimmed.split_once('.')
        && !srv.is_empty()
        && !tool.is_empty()
    {
        return Some((srv, tool));
    }
    if let Some((srv, tool)) = trimmed.split_once('/')
        && !srv.is_empty()
        && !tool.is_empty()
    {
        return Some((srv, tool));
    }
    if let Some((srv, tool)) = trimmed.split_once("::")
        && !srv.is_empty()
        && !tool.is_empty()
    {
        return Some((srv, tool));
    }
    None
}

/// Normalize raw MCP tool metadata (`name`, `description`, `inputSchema`) into a lean `CachedTool`.
pub fn normalize_tool_fields(
    server_name: &str,
    name: String,
    raw_desc: &str,
    mut schema: Value,
) -> CachedTool {
    let canonical_id = format!("{server_name}.{name}");
    let description = clip_utf8(raw_desc.trim(), MAX_MCP_TOOL_DESCRIPTION_BYTES);

    if let Value::Object(obj) = &mut schema {
        if obj.get("type").is_none() {
            obj.insert("type".into(), Value::String("object".into()));
        }
        if obj.get("properties").is_none_or(Value::is_null) {
            obj.insert("properties".into(), Value::Object(Map::new()));
        }
    } else {
        schema = json!({ "type": "object", "properties": {} });
    }
    let input_schema = compact_schema_if_oversized(schema, MAX_INPUT_SCHEMA_BYTES);

    CachedTool {
        name,
        canonical_id,
        description,
        input_schema,
    }
}

/// Normalize an `rmcp::model::Tool` into a lean, bounded `CachedTool`.
pub fn normalize_rmcp_tool(server_name: &str, tool: &rmcp::model::Tool) -> CachedTool {
    normalize_tool_fields(
        server_name,
        tool.name.to_string(),
        tool.description.as_deref().unwrap_or(""),
        Value::Object(tool.input_schema.as_ref().clone()),
    )
}

fn compact_schema_if_oversized(mut schema: Value, max_bytes: usize) -> Value {
    if serde_json::to_string(&schema).map(|s| s.len()).unwrap_or(0) <= max_bytes {
        return schema;
    }
    // Pass 1: clip verbose property descriptions to keep full parameter structure intact.
    if let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        for val in props.values_mut() {
            if let Some(obj) = val.as_object_mut()
                && let Some(d) = obj.get("description").and_then(Value::as_str).map(str::to_string)
            {
                obj.insert("description".into(), Value::String(clip_utf8(&d, 120)));
            }
        }
    }
    if serde_json::to_string(&schema).map(|s| s.len()).unwrap_or(0) <= max_bytes {
        return schema;
    }
    // Pass 2: retain only top-level property names, types, and required list.
    let required = schema.get("required").cloned().unwrap_or_else(|| json!([]));
    let mut slim_props = Map::new();
    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        for (k, v) in props {
            let ty = v.get("type").cloned().unwrap_or_else(|| json!("string"));
            slim_props.insert(k.clone(), json!({ "type": ty }));
        }
    }
    json!({
        "type": "object",
        "properties": slim_props,
        "required": required,
        "x_truncated": true
    })
}

fn clip_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Delimiter- and camelCase-aware tokenizer (beats Codex's underscore-atom miss bug!).
pub fn tokenize(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;

    for ch in input.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
        cur.push(ch.to_ascii_lowercase());
        prev_lower = ch.is_ascii_lowercase();
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub tool: String,
    pub server: String,
    pub score: u32,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceFallback {
    pub server: String,
    pub description: String,
    pub tool_count: usize,
    pub sample_tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResponse {
    pub query: String,
    pub hits: Vec<SearchHit>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fallback_namespaces: Vec<NamespaceFallback>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

pub fn search_catalog(cache: &ToolCatalogCache, query: &str, limit: usize) -> SearchResponse {
    let limit = limit.clamp(1, 20);
    let trimmed = query.trim();
    let q_lower = trimmed.to_ascii_lowercase();
    let q_ref = parse_tool_ref(&q_lower);
    let q_tokens: BTreeSet<String> = tokenize(trimmed)
        .into_iter()
        .filter(|t| t != "mcp")
        .collect();

    let mut scored: Vec<SearchHit> = Vec::new();

    for (server_name, srv) in &cache.servers {
        let srv_lower = server_name.to_ascii_lowercase();
        let srv_tokens: BTreeSet<String> = tokenize(server_name)
            .into_iter()
            .chain(tokenize(&srv.description))
            .collect();

        for tool in &srv.tools {
            let tool_lower = tool.name.to_ascii_lowercase();
            let canonical_lower = tool.canonical_id.to_ascii_lowercase();
            let mcp_alias = format!("mcp__{srv_lower}__{tool_lower}");

            let mut score: u32 = 0;

            // 1. Exact canonical or Codex/Claude `mcp__server__tool` match.
            if q_lower == canonical_lower || q_lower == mcp_alias || q_lower == tool_lower {
                score += 1_000;
            } else if let Some((qs, qt)) = q_ref
                && qs == srv_lower
                && qt == tool_lower
            {
                score += 1_000;
            }

            // 2. Prefix / substring match on canonical ID or tool name.
            if !q_lower.is_empty() && (canonical_lower.starts_with(&q_lower) || tool_lower.starts_with(&q_lower)) {
                score += 200;
            }
            if !q_lower.is_empty() && q_lower == srv_lower {
                score += 120;
            }

            // 3. Delimiter-aware & camelCase token overlap across name, server, and description.
            let name_tokens: BTreeSet<String> = tokenize(&tool.name).into_iter().collect();
            let desc_tokens: BTreeSet<String> = tokenize(&tool.description).into_iter().collect();

            for qt in &q_tokens {
                if name_tokens.contains(qt) {
                    score += 80;
                } else if name_tokens.iter().any(|nt| nt.starts_with(qt.as_str())) {
                    score += 45;
                }
                if srv_tokens.contains(qt) {
                    score += 40;
                }
                if desc_tokens.contains(qt) {
                    score += 20;
                }
            }

            // Wildcard / empty query lists top tools cleanly.
            if trimmed.is_empty() || trimmed == "*" {
                score = 10;
            }

            if score > 0 {
                scored.push(SearchHit {
                    tool: tool.canonical_id.clone(),
                    server: server_name.clone(),
                    score,
                    description: tool.description.clone(),
                    input_schema: tool.input_schema.clone(),
                });
            }
        }
    }

    scored.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.tool.cmp(&b.tool)));
    scored.truncate(limit);

    if !scored.is_empty() {
        return SearchResponse {
            query: query.to_string(),
            hits: scored,
            fallback_namespaces: Vec::new(),
            hint: None,
        };
    }

    // Never return a bare empty array (prevents codex#24536 silent empty exits!).
    let fallback_namespaces: Vec<NamespaceFallback> = cache
        .servers
        .iter()
        .map(|(name, srv)| NamespaceFallback {
            server: name.clone(),
            description: srv.description.clone(),
            tool_count: srv.tools.len(),
            sample_tools: srv.tools.iter().take(5).map(|t| t.canonical_id.clone()).collect(),
        })
        .collect();

    let hint = if fallback_namespaces.is_empty() {
        Some(
            "No MCP servers are paired yet. Ask the user or call `unlock_plugin` with `name: \"mcp\"` and `pair_target` to pair an external tool."
                .to_string(),
        )
    } else {
        Some(
            "No exact tool matched that query. Review `fallback_namespaces` above and retry `tool_search` with a server name or broader keyword."
                .to_string(),
        )
    };

    SearchResponse {
        query: query.to_string(),
        hits: Vec::new(),
        fallback_namespaces,
        hint,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cache() -> ToolCatalogCache {
        let mut servers = BTreeMap::new();
        servers.insert(
            "github".to_string(),
            CachedServer {
                description: "GitHub repositories and pull requests".into(),
                cached_at_unix_ms: 1,
                ttl_ms: Some(60_000),
                tools: vec![
                    CachedTool {
                        name: "create_issue".into(),
                        canonical_id: "github.create_issue".into(),
                        description: "Open a new GitHub issue in a repository".into(),
                        input_schema: json!({"type": "object", "properties": {"title": {"type": "string"}}, "required": ["title"]}),
                    },
                    CachedTool {
                        name: "listPullRequests".into(),
                        canonical_id: "github.listPullRequests".into(),
                        description: "List pull requests for a repository".into(),
                        input_schema: json!({"type": "object", "properties": {}}),
                    },
                ],
            },
        );
        ToolCatalogCache { servers }
    }

    #[test]
    fn delimiter_and_camelcase_search_resolves_canonical_and_codex_mcp_names() {
        let cache = sample_cache();

        // Exact Codex-style `mcp__server__tool` name (failed in Codex's underscore-atom bug!).
        let r1 = search_catalog(&cache, "mcp__github__create_issue", 5);
        assert_eq!(r1.hits.first().map(|h| h.tool.as_str()), Some("github.create_issue"));
        assert!(r1.hits[0].score >= 1_000);

        // CamelCase query against camelCase tool name.
        let r2 = search_catalog(&cache, "pull requests", 5);
        assert_eq!(r2.hits.first().map(|h| h.tool.as_str()), Some("github.listPullRequests"));

        // Zero-hit search never returns bare empty without fallback namespaces (prevents codex#24536).
        let r3 = search_catalog(&cache, "nonexistent_zebra_tool", 5);
        assert!(r3.hits.is_empty());
        assert_eq!(r3.fallback_namespaces.len(), 1);
        assert_eq!(r3.fallback_namespaces[0].server, "github");
        assert!(r3.hint.is_some());
    }

    #[test]
    fn oversized_schema_is_compacted_under_budget() {
        let mut props = Map::new();
        for i in 0..80 {
            props.insert(
                format!("field_{i}"),
                json!({"type": "string", "description": "x".repeat(200)}),
            );
        }
        let big = json!({"type": "object", "properties": props, "required": ["field_0"]});
        let slim = compact_schema_if_oversized(big, MAX_INPUT_SCHEMA_BYTES);
        assert!(serde_json::to_string(&slim).unwrap().len() <= MAX_INPUT_SCHEMA_BYTES);
        assert_eq!(slim["required"], json!(["field_0"]));
    }
}
