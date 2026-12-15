//! Owner-only snapshot used by both Desktop and Web. The daemon serializes
//! compare-and-replace across connections. The inference journal is separate.
use crate::identity_repo::{read_confined_regular_optional, write_confined_atomic};
use anyhow::Result;
use serde_json::{Value, json};
use std::path::Path;

const MAX_TURNS: usize = 200;
const FILE: &str = "ui-session.json";

fn sanitize(value: &mut Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(sanitize),
        Value::Object(map) => {
            map.retain(|key, _| {
                let key = key.to_ascii_lowercase().replace(['_', '-'], "");
                ![
                    "passphrase",
                    "password",
                    "privatekey",
                    "secret",
                    "apikey",
                    "tokenraw",
                    "rawtoken",
                    "authorization",
                    "cookie",
                ]
                .iter()
                .any(|name| key.contains(name))
            });
            map.values_mut().for_each(sanitize);
        }
        _ => {}
    }
}

fn valid(s: &Value) -> bool {
    s["schema"] == "alex.ui.session.v1"
        && s["sessionId"]
            .as_str()
            .and_then(|v| v.strip_prefix("sess-"))
            .is_some_and(|id| {
                (24..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit())
            })
        && s["rev"]
            .as_u64()
            .is_some_and(|r| (1..=9_007_199_254_740_991).contains(&r))
        && s["counters"]["turn"].is_u64()
        && s["counters"]["wire"].is_u64()
        && ["activeCards", "wizards", "extractTurns", "wire", "turns"]
            .iter()
            .all(|k| s[*k].is_array())
        && s["turns"].as_array().is_some_and(|a| {
            a.iter()
                .all(|t| t["id"].is_string() && matches!(t["role"].as_str(), Some("user" | "alex")))
        })
}

pub(crate) fn request(dir: &Path, method: &str, body: &[u8]) -> Result<(u16, Value)> {
    let current: Value = read_confined_regular_optional(dir, FILE)?
        .map(|v| serde_json::from_slice(&v))
        .transpose()?
        .unwrap_or(Value::Null);
    let mut next = match method {
        "GET" => return Ok((200, json!({"ok":true,"session":current}))),
        "DELETE" => Value::Null,
        "PUT" => {
            if body.len() > 4 * 1024 * 1024 {
                return Ok((413, json!({"ok":false})));
            }
            let Ok(s) = serde_json::from_slice::<Value>(body) else {
                return Ok((400, json!({"ok":false})));
            };
            if !valid(&s) {
                return Ok((400, json!({"ok":false})));
            }
            if !current.is_null()
                && (current["sessionId"] != s["sessionId"]
                    || s["rev"].as_u64() <= current["rev"].as_u64()
                    // Revisions advance locally even when saves fail.
                    || s["turns"].as_array().map_or(0, Vec::len).min(MAX_TURNS)
                        < current["turns"].as_array().map_or(0, Vec::len))
            {
                return Ok((409, json!({"ok":false,"conflict":true,"session":current})));
            }
            s
        }
        _ => return Ok((405, json!({"ok":false}))),
    };
    sanitize(&mut next);
    for (key, limit) in [("turns", MAX_TURNS), ("wire", 260)] {
        if let Some(rows) = next.get_mut(key).and_then(Value::as_array_mut) {
            rows.drain(..rows.len().saturating_sub(limit));
        }
    }
    write_confined_atomic(dir, FILE, &serde_json::to_vec(&next)?, 0o600)?;
    Ok((200, json!({"ok":true,"session":next})))
}
