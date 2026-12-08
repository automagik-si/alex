//! Shared wire protocol and zero-JS static metadata parser for Alex dynamic workflows
//! (RFC 0002: standalone `plugins/workflow` `alex-workflow` + thin Core `task` RPC bridge).
//!
//! Zero JavaScript runtime dependencies live here or in Core `alex-harness`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Hard parent-context projection budget (RFC 0002 §2.4): full result stays on disk journal.
pub const MAX_PARENT_PROJECTION_BYTES: usize = 20 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowPhaseMeta {
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowMeta {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, rename = "whenToUse")]
    pub when_to_use: String,
    #[serde(default)]
    pub phases: Vec<WorkflowPhaseMeta>,
}

/// Request sent from `alex-workflow` to Alex Core when JS calls `agent(prompt, opts)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentCallRequest {
    pub id: u64,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_turns: Option<u64>,
}

/// Outbound JSONL messages written by `alex-workflow serve-rpc` to stdout (read by Alex Core).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PluginToCore {
    Phase {
        title: String,
    },
    Log {
        message: String,
    },
    AgentCall {
        request: AgentCallRequest,
    },
    Done {
        ok: bool,
        projection: Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        journal_path: Option<String>,
        truncated: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

/// Inbound JSONL messages written by Alex Core to `alex-workflow serve-rpc` stdin.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CoreToPlugin {
    Run {
        workflow_path: String,
        #[serde(default)]
        args: Value,
        #[serde(default)]
        journal_path: Option<String>,
    },
    AgentResult {
        id: u64,
        ok: bool,
        #[serde(default)]
        value: Option<Value>,
        #[serde(default)]
        raw_text: Option<String>,
        #[serde(default)]
        error: Option<String>,
    },
}

pub fn normalize_workflow_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '-' || lower == '_' {
            out.push(lower);
        } else if lower.is_whitespace() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

/// Find the byte span `(export_start, obj_start, block_end_exclusive)` of a top-level
/// `export const meta = { ... }` literal without evaluating any JavaScript.
pub fn locate_export_meta_span(source: &str) -> Option<(usize, usize, usize)> {
    let bytes = source.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if source[i..].starts_with("export") {
            let start = i;
            let mut cur = i + "export".len();
            let ws1 = skip_ws(source, cur);
            if ws1 == cur || !source[ws1..].starts_with("const") {
                i += 6;
                continue;
            }
            cur = ws1 + "const".len();
            let ws2 = skip_ws(source, cur);
            if ws2 == cur || !source[ws2..].starts_with("meta") {
                i += 6;
                continue;
            }
            cur = ws2 + "meta".len();
            let after_meta = skip_ws(source, cur);
            if after_meta >= bytes.len() || bytes[after_meta] != b'=' {
                i += 6;
                continue;
            }
            let obj_start = skip_ws(source, after_meta + 1);
            if obj_start >= bytes.len() || bytes[obj_start] != b'{' {
                return None;
            }
            let obj_end = find_matching_brace(source, obj_start)?;
            let mut end = obj_end;
            let after_ws = skip_ws(source, end);
            if after_ws < bytes.len() && bytes[after_ws] == b';' {
                end = after_ws + 1;
            }
            return Some((start, obj_start, end));
        }
        while i < bytes.len() && bytes[i] != b'\n' {
            i += 1;
        }
    }
    None
}

/// Strip `export const meta = { ... };` from source while preserving line numbers.
pub fn strip_export_meta(source: &str) -> String {
    match locate_export_meta_span(source) {
        Some((start, _, end)) => {
            let mut out = String::with_capacity(source.len());
            out.push_str(&source[..start]);
            let newlines = source[start..end].bytes().filter(|&b| b == b'\n').count();
            for _ in 0..newlines {
                out.push('\n');
            }
            out.push_str(&source[end..]);
            out
        }
        None => source.to_string(),
    }
}

/// Parse pure-literal `export const meta = { ... }` statically (ZERO JS execution).
pub fn parse_static_meta(source: &str) -> Option<WorkflowMeta> {
    let (_, obj_start, end) = locate_export_meta_span(source)?;
    let raw_obj = source[obj_start..end].trim().trim_end_matches(';').trim();
    let json_val = JsLiteralParser::new(raw_obj).parse_value().ok()?;
    serde_json::from_value(json_val).ok()
}

fn skip_ws(s: &str, mut i: usize) -> usize {
    let b = s.as_bytes();
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn find_matching_brace(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = open_idx;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let ch = bytes[i];
        if let Some(q) = quote {
            if ch == b'\\' {
                i += 2;
                continue;
            }
            if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == b'\'' || ch == b'"' || ch == b'`' {
            quote = Some(ch);
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && ch == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && ch == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if ch == b'{' {
            depth += 1;
        } else if ch == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

/// Safe recursive-descent parser for pure JS literal objects/arrays/strings/numbers/bools/null
/// (single/double/template strings without `${}`, unquoted identifier keys, trailing commas,
/// comments — ZERO code execution).
struct JsLiteralParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> JsLiteralParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws_and_comments(&mut self) {
        let b = self.src.as_bytes();
        loop {
            while self.pos < b.len() && b[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < b.len() && b[self.pos] == b'/' && b[self.pos + 1] == b'/' {
                while self.pos < b.len() && b[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            if self.pos + 1 < b.len() && b[self.pos] == b'/' && b[self.pos + 1] == b'*' {
                self.pos += 2;
                while self.pos + 1 < b.len() && !(b[self.pos] == b'*' && b[self.pos + 1] == b'/') {
                    self.pos += 1;
                }
                self.pos = (self.pos + 2).min(b.len());
                continue;
            }
            break;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<Value, String> {
        self.skip_ws_and_comments();
        let ch = self.peek().ok_or_else(|| "unexpected EOF in JS literal".to_string())?;
        match ch {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'\'' | b'"' | b'`' => Ok(Value::String(self.parse_string()?)),
            b't' if self.src[self.pos..].starts_with("true") => {
                self.pos += 4;
                Ok(Value::Bool(true))
            }
            b'f' if self.src[self.pos..].starts_with("false") => {
                self.pos += 5;
                Ok(Value::Bool(false))
            }
            b'n' if self.src[self.pos..].starts_with("null") => {
                self.pos += 4;
                Ok(Value::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("unsupported JS literal token {:?} at offset {}", other as char, self.pos)),
        }
    }

    fn parse_object(&mut self) -> Result<Value, String> {
        self.pos += 1; // '{'
        let mut map = serde_json::Map::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let key = match self.peek().ok_or_else(|| "unterminated object".to_string())? {
                b'\'' | b'"' => self.parse_string()?,
                _ => self.parse_ident()?,
            };
            self.skip_ws_and_comments();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after key {key:?}"));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws_and_comments();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            } else {
                return Err(format!("expected ',' or '}}' in object at offset {}", self.pos));
            }
        }
        Ok(Value::Object(map))
    }

    fn parse_array(&mut self) -> Result<Value, String> {
        self.pos += 1; // '['
        let mut arr = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            arr.push(self.parse_value()?);
            self.skip_ws_and_comments();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            } else {
                return Err(format!("expected ',' or ']' in array at offset {}", self.pos));
            }
        }
        Ok(Value::Array(arr))
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        let b = self.src.as_bytes();
        while self.pos < b.len() && (b[self.pos].is_ascii_alphanumeric() || b[self.pos] == b'_' || b[self.pos] == b'$') {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        let quote = self.peek().ok_or_else(|| "expected quote".to_string())?;
        self.pos += 1;
        let mut out = String::new();
        let bytes = self.src.as_bytes();
        while self.pos < bytes.len() {
            let ch = self.src[self.pos..]
                .chars()
                .next()
                .ok_or_else(|| "eof in string".to_string())?;
            self.pos += ch.len_utf8();
            if ch as u32 == quote as u32 {
                return Ok(out);
            }
            if quote == b'`' && ch == '$' && self.peek() == Some(b'{') {
                return Err("dynamic template interpolation is forbidden in static export const meta".to_string());
            }
            if ch == '\\' {
                let esc = self.src[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| "eof after escape".to_string())?;
                self.pos += esc.len_utf8();
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '\\' => out.push('\\'),
                    '\'' => out.push('\''),
                    '"' => out.push('"'),
                    '`' => out.push('`'),
                    'u' if self.pos + 4 <= bytes.len() => {
                        let hex = &self.src[self.pos..self.pos + 4];
                        if let Ok(code) = u32::from_str_radix(hex, 16)
                            && let Some(uc) = char::from_u32(code)
                        {
                            self.pos += 4;
                            out.push(uc);
                        } else {
                            out.push('u');
                        }
                    }
                    other => out.push(other),
                }
            } else {
                out.push(ch);
            }
        }
        Err("unterminated string literal".to_string())
    }

    fn parse_number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        let b = self.src.as_bytes();
        if self.pos < b.len() && b[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < b.len()
            && (b[self.pos].is_ascii_digit() || matches!(b[self.pos], b'.' | b'e' | b'E' | b'+' | b'-'))
        {
            self.pos += 1;
        }
        let s = &self.src[start..self.pos];
        if let Ok(i) = s.parse::<i64>() {
            Ok(Value::Number(i.into()))
        } else {
            let f: f64 = s.parse().map_err(|e| format!("invalid number {s:?}: {e}"))?;
            serde_json::Number::from_f64(f)
                .map(Value::Number)
                .ok_or_else(|| format!("non-finite number {s:?}"))
        }
    }
}
