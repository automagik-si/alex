//! JSON-RPC stdio protocol between Alex Core and `alex-workflow`, JSON Schema validation
//! for typed `agent(..., { schema })` returns, and full disk journal + `<= 20 KiB` projection.

use std::path::{Path, PathBuf};

pub use alex_protocol::workflow::{
    AgentCallRequest, CoreToPlugin, MAX_PARENT_PROJECTION_BYTES, PluginToCore,
};
use anyhow::{Context, Result};
use serde_json::{Value, json};

/// Validate a parsed JSON value against a subset of JSON Schema (`type`, `required`,
/// `properties`, `items`, `enum`) matching the 6-primitive workflow dialect contracts.
pub fn validate_json_schema(schema: &Value, value: &Value) -> Result<(), String> {
    validate_at(schema, value, "$")
}

fn validate_at(schema: &Value, value: &Value, path: &str) -> Result<(), String> {
    let Some(obj) = schema.as_object() else {
        return Ok(());
    };
    if let Some(allowed) = obj.get("enum").and_then(Value::as_array)
        && !allowed.iter().any(|cand| cand == value)
    {
        return Err(format!("{path}: value {value} not in allowed enum {allowed:?}"));
    }
    if let Some(ty) = obj.get("type").and_then(Value::as_str) {
        let matches = match ty {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "boolean" => value.is_boolean(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "number" => value.is_number(),
            "null" => value.is_null(),
            _ => true,
        };
        if !matches {
            return Err(format!("{path}: expected type `{ty}`, got {value}"));
        }
    }
    if let Some(val_obj) = value.as_object() {
        if let Some(req) = obj.get("required").and_then(Value::as_array) {
            for key_v in req {
                if let Some(key) = key_v.as_str()
                    && !val_obj.contains_key(key)
                {
                    return Err(format!("{path}: missing required key `{key}`"));
                }
            }
        }
        if let Some(props) = obj.get("properties").and_then(Value::as_object) {
            for (k, sub_schema) in props {
                if let Some(sub_val) = val_obj.get(k) {
                    validate_at(sub_schema, sub_val, &format!("{path}.{k}"))?;
                }
            }
        }
    }
    if let Some(val_arr) = value.as_array()
        && let Some(item_schema) = obj.get("items")
    {
        for (idx, item) in val_arr.iter().enumerate() {
            validate_at(item_schema, item, &format!("{path}[{idx}]"))?;
        }
    }
    Ok(())
}

/// Extract a JSON value from an agent's text output (accepts raw JSON or fenced ```json blocks).
pub fn parse_agent_json_output(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Some(v);
    }
    // Extract last ```json ... ``` or ``` ... ``` fenced block if present.
    let mut best: Option<Value> = None;
    let mut rest = trimmed;
    while let Some(start) = rest.find("```") {
        let after_fence = &rest[start + 3..];
        let body_start = after_fence.find('\n').map(|i| i + 1).unwrap_or(0);
        let body_rest = &after_fence[body_start..];
        let Some(end) = body_rest.find("```") else {
            break;
        };
        let block = body_rest[..end].trim();
        if let Ok(v) = serde_json::from_str::<Value>(block) {
            best = Some(v);
        }
        rest = &body_rest[end + 3..];
    }
    if best.is_some() {
        return best;
    }
    // Fallback: slice outermost `{ ... }` or `[ ... ]`.
    if let (Some(a), Some(b)) = (trimmed.find('{'), trimmed.rfind('}'))
        && a < b
        && let Ok(v) = serde_json::from_str::<Value>(&trimmed[a..=b])
    {
        return Some(v);
    }
    None
}

/// Write full workflow return JSON to disk journal and build a bounded `<= max_bytes`
/// projection for the parent LLM context so tail synthesis is never silently truncated.
pub fn write_journal_and_project(
    full_result: &Value,
    journal_path: Option<&Path>,
    max_bytes: usize,
) -> Result<(Value, Option<PathBuf>, bool)> {
    let serialized = serde_json::to_string_pretty(full_result).context("serializing workflow result")?;
    let written_path = if let Some(path) = journal_path {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating workflow journal dir {}", parent.display()))?;
        }
        std::fs::write(path, serialized.as_bytes())
            .with_context(|| format!("writing workflow journal {}", path.display()))?;
        Some(path.to_path_buf())
    } else {
        None
    };

    let compact = serde_json::to_string(full_result).unwrap_or_default();
    if compact.len() <= max_bytes {
        return Ok((full_result.clone(), written_path, false));
    }

    // Build bounded projection preserving top-level status/verdict/decision keys + truncated preview.
    let mut summary = serde_json::Map::new();
    if let Some(obj) = full_result.as_object() {
        for key in [
            "ok",
            "decision",
            "verdict",
            "error",
            "reportPath",
            "reportWritten",
            "itemsExpected",
            "itemsPassed",
            "doesNotProve",
            "notConvened",
        ] {
            if let Some(v) = obj.get(key) {
                summary.insert(key.to_string(), v.clone());
            }
        }
    }
    summary.insert("truncated".into(), json!(true));
    summary.insert("full_bytes".into(), json!(compact.len()));
    if let Some(p) = &written_path {
        summary.insert("journal_path".into(), json!(p.display().to_string()));
    }
    let remaining = max_bytes.saturating_sub(
        serde_json::to_string(&Value::Object(summary.clone()))
            .map(|s| s.len())
            .unwrap_or(0)
            + 128,
    );
    let preview_end = compact.floor_char_boundary(remaining.min(compact.len()));
    summary.insert("preview".into(), json!(&compact[..preview_end]));
    Ok((Value::Object(summary), written_path, true))
}
