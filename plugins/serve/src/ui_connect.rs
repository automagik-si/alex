//! Single-origin `/_alex/connect/*` endpoints for `alex-serve`.
//!
//! In Vite dev mode, `apps/web/vite.config.ts` mounts the Node `alexConnectVaultPlugin`
//! middleware for `/_alex/connect/*`. When `alex-serve` serves the built SPA directly
//! (`--web-dir /usr/local/share/alex/web`, e.g. inside Arca on `:18088`), that Vite
//! middleware is absent. This module provides the production-safe single-origin
//! handlers for the UI boot endpoints:
//!
//! - `GET | PUT | POST | DELETE /_alex/connect/session` — durable, secret-stripped UI
//!   session persistence under `<runtime_dir>/ui-session.json` (`0600`, atomic rename).
//! - `GET /_alex/connect/extract/events` — SSE hub (wired in `daemon.rs` with immediate
//!   revocation/expiry teardown) emitting initial `event: snapshot` (`{"jobs":[]}`).
//! - `GET /_alex/connect/ontology/state` — Guardião / ontology state snapshot.
//! - `GET /_alex/connect/datasets` — Studio datasets catalog & built-in folders.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};

use crate::identity_repo::{
    ensure_dir_nofollow, read_confined_regular_optional, write_confined_atomic,
};

pub const MAX_UI_SESSION_BYTES: usize = 4 * 1024 * 1024;
const MAX_TURNS: usize = 200;
const MAX_WIRE: usize = 260;
const MAX_STRIP_DEPTH: usize = 16;
const UI_SESSION_FILE: &str = "ui-session.json";
const DATASETS_META_FILE: &str = "datasets-meta.json";
const ONTOLOGY_STATE_REL: &str = "ontology/state.json";
const ONTOLOGY_INBOX_REL: &str = "ontology/inbox.json";

#[derive(Debug)]
pub enum SaveUiSessionOutcome {
    Saved(Value),
    Conflict { current: Value, error: &'static str },
    TooLarge,
    InvalidJson,
    InvalidSchema,
    IoError(String),
}

/// Durable single-origin UI session & Studio boot-state store backed by `<runtime_dir>`.
pub struct UiConnectStore {
    runtime_dir: PathBuf,
    session: Mutex<Option<Value>>,
}

impl UiConnectStore {
    pub fn open(runtime_dir: PathBuf) -> Result<Self> {
        ensure_dir_nofollow(&runtime_dir, Some(0o700))
            .with_context(|| format!("creating UI connect runtime dir {}", runtime_dir.display()))?;
        let initial = load_session_from_disk(&runtime_dir);
        Ok(Self {
            runtime_dir,
            session: Mutex::new(initial),
        })
    }

    pub fn get_session(&self) -> Option<Value> {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn save_session(&self, raw_bytes: &[u8]) -> SaveUiSessionOutcome {
        if raw_bytes.len() > MAX_UI_SESSION_BYTES {
            return SaveUiSessionOutcome::TooLarge;
        }
        let parsed: Value = match serde_json::from_slice(raw_bytes) {
            Ok(v) => v,
            Err(_) => return SaveUiSessionOutcome::InvalidJson,
        };
        let Some(clean) = sanitize_session(&parsed) else {
            return SaveUiSessionOutcome::InvalidSchema;
        };

        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref current) = *guard {
            let cur_id = current.get("sessionId").and_then(Value::as_str);
            let new_id = clean.get("sessionId").and_then(Value::as_str);
            if cur_id.is_some() && cur_id == new_id {
                let cur_rev = current.get("rev").and_then(Value::as_u64).unwrap_or(0);
                let new_rev = clean.get("rev").and_then(Value::as_u64).unwrap_or(0);
                if new_rev < cur_rev {
                    return SaveUiSessionOutcome::Conflict {
                        current: current.clone(),
                        error: "stale session revision",
                    };
                }
                let cur_turns = current
                    .get("turns")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                let new_turns = clean
                    .get("turns")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                if new_turns < cur_turns {
                    return SaveUiSessionOutcome::Conflict {
                        current: current.clone(),
                        error: "cannot shrink immutable session turns",
                    };
                }
            }
        }

        let serialized = match serde_json::to_vec(&clean) {
            Ok(bytes) => bytes,
            Err(err) => return SaveUiSessionOutcome::IoError(err.to_string()),
        };
        if let Err(err) =
            write_confined_atomic(&self.runtime_dir, UI_SESSION_FILE, &serialized, 0o600)
        {
            return SaveUiSessionOutcome::IoError(err.to_string());
        }
        *guard = Some(clean.clone());
        SaveUiSessionOutcome::Saved(clean)
    }

    pub fn reset_session(&self) {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
        let path = self.runtime_dir.join(UI_SESSION_FILE);
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && meta.file_type().is_file()
        {
            let _ = std::fs::remove_file(&path);
        }
    }

    /// Build a schema-conformant `OntologyState` payload for `GET /_alex/connect/ontology/state`.
    pub fn ontology_state_payload(&self) -> Value {
        let persisted_state = read_confined_regular_optional(&self.runtime_dir, ONTOLOGY_STATE_REL)
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        let persisted_inbox = read_confined_regular_optional(&self.runtime_dir, ONTOLOGY_INBOX_REL)
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());

        let ontology_semver = persisted_state
            .as_ref()
            .and_then(|v| v.get("ontology_semver"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("ont-1.0.0")
            .to_string();
        let compat_base = persisted_state
            .as_ref()
            .and_then(|v| v.get("ontology_backward_compat_base"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("ont-1.0.0")
            .to_string();
        let steward_mode = persisted_state
            .as_ref()
            .and_then(|v| v.get("steward_mode"))
            .and_then(Value::as_str)
            .filter(|s| matches!(*s, "track" | "propose" | "auto"))
            .unwrap_or("propose")
            .to_string();
        let pinned_view = persisted_state
            .as_ref()
            .and_then(|v| v.get("pinned_ontology_view"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&ontology_semver)
            .to_string();
        let promotion_lock = persisted_state
            .as_ref()
            .and_then(|v| v.get("promotion_lock"))
            .cloned()
            .unwrap_or(Value::Null);
        let cards = persisted_inbox
            .as_ref()
            .and_then(|v| v.get("cards"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut available_views: Vec<String> = Vec::new();
        for view in [&compat_base, &ontology_semver, &pinned_view] {
            if !view.is_empty() && !available_views.iter().any(|existing| existing == view) {
                available_views.push(view.clone());
            }
        }
        for card in &cards {
            if let Some(pv) = card.get("proposed_version").and_then(Value::as_str)
                && !pv.is_empty()
                && !available_views.iter().any(|existing| existing == pv)
            {
                available_views.push(pv.to_string());
            }
        }

        json!({
            "ok": true,
            "ontology_semver": ontology_semver,
            "ontology_backward_compat_base": compat_base,
            "steward_mode": steward_mode,
            "promotion_lock": promotion_lock,
            "pinned_ontology_view": pinned_view,
            "available_views": available_views,
            "cards": cards,
            "staged_stats": Value::Null,
            "staged_receipt": Value::Null,
            "funnel_baseline": Value::Null,
            "schema_summary": Value::Null,
            "config": {},
        })
    }

    /// Build a schema-conformant datasets catalog payload for `GET /_alex/connect/datasets`.
    pub fn datasets_payload(&self) -> Value {
        let default_folders = || {
            vec![
                json!({ "id": "ready", "name": "Pronto para aprender", "builtIn": true }),
                json!({ "id": "testing", "name": "Salvo para testes", "builtIn": true }),
                json!({ "id": "archive", "name": "Arquivo", "builtIn": true }),
            ]
        };

        let folders = read_confined_regular_optional(&self.runtime_dir, DATASETS_META_FILE)
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|v| v.get("folders").and_then(Value::as_array).cloned())
            .filter(|arr| !arr.is_empty())
            .unwrap_or_else(default_folders);

        json!({
            "ok": true,
            "folders": folders,
            "datasets": [],
            "skippedFailedCount": 0,
        })
    }
}

fn load_session_from_disk(runtime_dir: &Path) -> Option<Value> {
    let bytes = read_confined_regular_optional(runtime_dir, UI_SESSION_FILE)
        .ok()
        .flatten()?;
    if bytes.len() > MAX_UI_SESSION_BYTES {
        return None;
    }
    let parsed: Value = serde_json::from_slice(&bytes).ok()?;
    sanitize_session(&parsed)
}

fn is_valid_session_id(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sess-") else {
        return false;
    };
    (24..=32).contains(&hex.len())
        && hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn new_session_id() -> String {
    let hex = uuid::Uuid::new_v4().simple().to_string();
    format!("sess-{}", &hex[..24])
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("passphrase")
        || lower.contains("password")
        || lower.contains("privatekey")
        || lower.contains("private_key")
        || lower.contains("secretval")
        || lower.contains("secret_val")
        || lower.contains("rawsecret")
        || lower.contains("raw_secret")
        || lower.contains("apikeyraw")
        || lower.contains("api_key_raw")
        || lower.contains("api_keyraw")
        || lower.contains("apikey_raw")
        || lower.contains("tokenraw")
        || lower.contains("token_raw")
        || lower.contains("bearersecret")
        || lower.contains("bearer_secret")
}

fn strip_sensitive(value: &Value, depth: usize) -> Value {
    if depth > MAX_STRIP_DEPTH {
        return value.clone();
    }
    match value {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| strip_sensitive(item, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(k) {
                    continue;
                }
                out.insert(k.clone(), strip_sensitive(v, depth + 1));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn utc_iso8601_now() -> String {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

fn sanitize_session(raw: &Value) -> Option<Value> {
    let obj = raw.as_object()?;
    if obj.get("schema").and_then(Value::as_str) != Some("alex.ui.session.v1") {
        return None;
    }

    let session_id = obj
        .get("sessionId")
        .and_then(Value::as_str)
        .filter(|s| is_valid_session_id(s))
        .map(str::to_string)
        .unwrap_or_else(new_session_id);

    let rev = obj
        .get("rev")
        .and_then(Value::as_u64)
        .unwrap_or(1);

    // Clippy overlooks the lists of allowed values here; its suggestion would let any text through.
    #[allow(clippy::manual_unwrap_or)]
    let step_two = match obj.get("stepTwo").and_then(Value::as_str) {
        Some(v @ ("open" | "done" | "later")) => v,
        _ => "none",
    };

    #[allow(clippy::manual_unwrap_or)]
    let room = match obj.get("room").and_then(Value::as_str) {
        Some(v @ ("guardiao" | "datasets" | "simworld" | "scorecard")) => v,
        _ => "conversation",
    };

    let purpose = obj
        .get("purpose")
        .and_then(Value::as_str)
        .map(|s| Value::String(truncate_chars(s, 32)))
        .unwrap_or(Value::Null);

    let origin = obj
        .get("origin")
        .and_then(Value::as_str)
        .map(|s| Value::String(truncate_chars(s, 64)))
        .unwrap_or(Value::Null);

    let model = obj
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 64))
        .unwrap_or_else(|| "alex".to_string());

    let active_cards: Vec<Value> = obj
        .get("activeCards")
        .and_then(Value::as_array)
        .map(|arr| {
            let filtered: Vec<Value> = arr
                .iter()
                .filter_map(|item| {
                    let rec = item.as_object()?;
                    let turn = rec.get("turn")?.as_str()?;
                    let kind = rec.get("kind")?.as_str()?;
                    if !matches!(kind, "ssh-start" | "discovered" | "vault-seal") {
                        return None;
                    }
                    Some(json!({ "turn": turn, "kind": kind }))
                })
                .collect();
            let start = filtered.len().saturating_sub(16);
            filtered[start..].to_vec()
        })
        .unwrap_or_default();

    let wizards: Vec<Value> = obj
        .get("wizards")
        .and_then(Value::as_array)
        .map(|arr| {
            let filtered: Vec<Value> = arr
                .iter()
                .filter_map(|w| w.as_str().map(|s| Value::String(s.to_string())))
                .collect();
            let start = filtered.len().saturating_sub(16);
            filtered[start..].to_vec()
        })
        .unwrap_or_default();

    let extract_turns: Vec<Value> = obj
        .get("extractTurns")
        .and_then(Value::as_array)
        .map(|arr| {
            let filtered: Vec<Value> = arr
                .iter()
                .filter_map(|item| {
                    let rec = item.as_object()?;
                    let job_id = rec.get("jobId")?.as_str()?;
                    let turn_id = rec.get("turnId")?.as_str()?;
                    let label = rec
                        .get("label")
                        .and_then(Value::as_str)
                        .map(|s| Value::String(truncate_chars(s, 64)))
                        .unwrap_or(Value::Null);
                    Some(json!({
                        "jobId": job_id,
                        "turnId": turn_id,
                        "label": label,
                    }))
                })
                .collect();
            let start = filtered.len().saturating_sub(32);
            filtered[start..].to_vec()
        })
        .unwrap_or_default();

    let counters = obj.get("counters").and_then(Value::as_object);
    let turn_counter = counters
        .and_then(|c| c.get("turn"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let wire_counter = counters
        .and_then(|c| c.get("wire"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let turns: Vec<Value> = obj
        .get("turns")
        .and_then(Value::as_array)
        .map(|arr| {
            let start = arr.len().saturating_sub(MAX_TURNS);
            arr[start..]
                .iter()
                .map(|item| strip_sensitive(item, 0))
                .collect()
        })
        .unwrap_or_default();

    let wire: Vec<Value> = obj
        .get("wire")
        .and_then(Value::as_array)
        .map(|arr| {
            let start = arr.len().saturating_sub(MAX_WIRE);
            arr[start..]
                .iter()
                .map(|item| strip_sensitive(item, 0))
                .collect()
        })
        .unwrap_or_default();

    let mut out = Map::new();
    out.insert("schema".into(), Value::String("alex.ui.session.v1".into()));
    out.insert("sessionId".into(), Value::String(session_id));
    out.insert("rev".into(), Value::Number(rev.into()));
    out.insert("updatedAt".into(), Value::String(utc_iso8601_now()));
    out.insert("purpose".into(), purpose);
    if let Some(trainer) = obj.get("trainer").filter(|v| v.is_object()) {
        out.insert("trainer".into(), strip_sensitive(trainer, 0));
    }
    out.insert("origin".into(), origin);
    out.insert(
        "originChosen".into(),
        Value::Bool(obj.get("originChosen").and_then(Value::as_bool).unwrap_or(false)),
    );
    out.insert("stepTwo".into(), Value::String(step_two.into()));
    out.insert("room".into(), Value::String(room.into()));
    out.insert("model".into(), Value::String(model));
    out.insert(
        "sshPluginShown".into(),
        Value::Bool(obj.get("sshPluginShown").and_then(Value::as_bool).unwrap_or(false)),
    );
    out.insert("activeCards".into(), Value::Array(active_cards));
    out.insert("wizards".into(), Value::Array(wizards));
    out.insert("extractTurns".into(), Value::Array(extract_turns));
    out.insert(
        "counters".into(),
        json!({ "turn": turn_counter, "wire": wire_counter }),
    );
    out.insert("turns".into(), Value::Array(turns));
    out.insert("wire".into(), Value::Array(wire));
    Some(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_runtime_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "alex-ui-connect-{name}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn unknown_room_and_step_fall_back_to_their_defaults() {
        let session = |step_two: &str, room: &str| {
            let raw = json!({ "schema": "alex.ui.session.v1", "sessionId": "s-1", "stepTwo": step_two, "room": room });
            let clean = sanitize_session(&raw).unwrap();
            (clean["stepTwo"].clone(), clean["room"].clone())
        };
        assert_eq!(session("later", "datasets"), (json!("later"), json!("datasets")));
        assert_eq!(session("x", "x"), (json!("none"), json!("conversation")));
    }

    #[test]
    fn session_persists_strips_secrets_and_guards_conflicts() {
        let dir = temp_runtime_dir("session");
        let store = UiConnectStore::open(dir.clone()).unwrap();
        assert!(store.get_session().is_none());

        let payload = json!({
            "schema": "alex.ui.session.v1",
            "sessionId": "sess-0123456789abcdef01234567",
            "rev": 2,
            "purpose": "trainer",
            "trainer": {
                "active": true,
                "targetPlugin": "alex-sales",
                "raw_secret": "must-be-stripped"
            },
            "origin": null,
            "originChosen": false,
            "stepTwo": "none",
            "room": "conversation",
            "model": "alex",
            "sshPluginShown": false,
            "activeCards": [],
            "wizards": [],
            "extractTurns": [],
            "counters": { "turn": 2, "wire": 0 },
            "turns": [
                { "id": "u-1", "role": "user", "text": "hello", "password": "nope" },
                { "id": "a-2", "role": "alex", "prose": "hi" }
            ],
            "wire": []
        });
        let saved = match store.save_session(&serde_json::to_vec(&payload).unwrap()) {
            SaveUiSessionOutcome::Saved(v) => v,
            other => panic!("expected Saved, got {other:?}"),
        };
        assert_eq!(saved["purpose"], json!("trainer"));
        assert_eq!(saved["trainer"]["targetPlugin"], json!("alex-sales"));
        assert!(saved["trainer"].get("raw_secret").is_none());
        assert!(saved["turns"][0].get("password").is_none());

        // Stale revision must conflict without overwriting.
        let mut stale = payload.clone();
        stale["rev"] = json!(1);
        assert!(matches!(
            store.save_session(&serde_json::to_vec(&stale).unwrap()),
            SaveUiSessionOutcome::Conflict { .. }
        ));

        // Shrinking turns must conflict without overwriting.
        let mut shrunk = payload.clone();
        shrunk["rev"] = json!(3);
        shrunk["turns"] = json!([{ "id": "u-1", "role": "user", "text": "hello" }]);
        assert!(matches!(
            store.save_session(&serde_json::to_vec(&shrunk).unwrap()),
            SaveUiSessionOutcome::Conflict { .. }
        ));

        // Reload from disk preserves session.
        let reopened = UiConnectStore::open(dir.clone()).unwrap();
        let reloaded = reopened.get_session().expect("session should reload from disk");
        assert_eq!(reloaded["sessionId"], json!("sess-0123456789abcdef01234567"));
        assert_eq!(reloaded["rev"], json!(2));
        assert_eq!(reloaded["trainer"]["targetPlugin"], json!("alex-sales"));

        // Reset removes disk snapshot and clears memory.
        reopened.reset_session();
        assert!(reopened.get_session().is_none());
        assert!(!dir.join(UI_SESSION_FILE).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_ontology_and_datasets_payloads_match_web_contract() {
        let dir = temp_runtime_dir("defaults");
        let store = UiConnectStore::open(dir.clone()).unwrap();

        let ont = store.ontology_state_payload();
        assert_eq!(ont["ok"], json!(true));
        assert_eq!(ont["ontology_semver"], json!("ont-1.0.0"));
        assert_eq!(ont["cards"], json!([]));

        let ds = store.datasets_payload();
        assert_eq!(ds["ok"], json!(true));
        assert_eq!(ds["datasets"], json!([]));
        assert_eq!(ds["folders"].as_array().unwrap().len(), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
