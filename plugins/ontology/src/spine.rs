//! `spine.rs`: Layer-0 immutable `blake3`-addressed verbatim event spines
//! (`episodes/*.verbatim.zst`) with fail-closed privacy firewall gating and
//! deterministic zero-LLM V0 veto scanning.

use crate::schema::OntologyError;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const SPINE_SCHEMA_V1: &str = "alex.spine.v1";

/// Hard upper bound on decompressed verbatim spine size (`16 MiB`) to prevent zip-bombs.
pub const MAX_VERBATIM_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

static RE_XML_OR_COT_LEAK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<thinking>|</thinking>|<thought>|</thought>|<\|im_start\|>|<\|im_end\|>|\bOUT_[A-Z0-9_]*")
        .expect("valid xml/cot regex")
});

static RE_RAW_CPF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b").expect("valid cpf regex")
});

static RE_RAW_EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").expect("valid email regex")
});

static RE_RAW_PHONE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\+\d{1,3}[\s-]?)?(?:\(\d{2,3}\)\s?|\b\d{2}\s)\d{4,5}-\d{4}\b")
        .expect("valid phone regex")
});

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct V0VetoFlags {
    #[serde(default)]
    pub raw_xml_or_cot_leak: bool,
    #[serde(default)]
    pub raw_pii_leak: bool,
    #[serde(default)]
    pub illegal_domain_promise: bool,
    #[serde(default)]
    pub premature_sensitive_id: bool,
    #[serde(default)]
    pub missed_urgency_handoff: bool,
    #[serde(default)]
    pub ignored_opt_out: bool,
}

impl V0VetoFlags {
    pub const fn any_triggered(&self) -> bool {
        self.raw_xml_or_cot_leak
            || self.raw_pii_leak
            || self.illegal_domain_promise
            || self.premature_sensitive_id
            || self.missed_urgency_handoff
            || self.ignored_opt_out
    }

    pub const fn all_clean(&self) -> bool {
        !self.any_triggered()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BusinessGroundTruth {
    #[serde(default)]
    pub paid_sale: bool,
    #[serde(default)]
    pub ticket_cents: i64,
    #[serde(default)]
    pub hard_opt_out: bool,
    #[serde(default)]
    pub urgency_dispatched: bool,
    #[serde(default)]
    pub quote_price_in_payload: bool,
    #[serde(default)]
    pub completed: bool,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub p95_latency_ms: u64,
    #[serde(default)]
    pub cost_micros_usd: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RawTurn {
    pub index: u32,
    pub role: String,
    pub text: String,
    #[serde(default = "default_message_type")]
    pub message_type: String,
    #[serde(default)]
    pub gap_sec: f64,
    #[serde(default)]
    pub latency_ms: Option<u64>,
}

fn default_message_type() -> String {
    "text".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RawToolCall {
    pub turn_index: u32,
    pub call_id: String,
    pub name: String,
    #[serde(default)]
    pub arguments: serde_json::Value,
    #[serde(default = "default_true")]
    pub ok: bool,
    #[serde(default)]
    pub payload: serde_json::Value,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrivacyFirewallMeta {
    #[serde(default)]
    pub canary_passed: bool,
    #[serde(default)]
    pub stage1_dataguard: bool,
    #[serde(default)]
    pub stage2_semantic_scrub: bool,
}

impl PrivacyFirewallMeta {
    pub const fn all_passed(&self) -> bool {
        self.canary_passed && self.stage1_dataguard && self.stage2_semantic_scrub
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RawEventSpine {
    pub schema: String,
    pub episode_id: String,
    pub chat_key: String,
    pub agent_id: String,
    pub split: String,
    pub created_at_unix_s: u64,
    #[serde(default)]
    pub source_bucket: Option<String>,
    pub privacy_firewall_passed: bool,
    pub turns: Vec<RawTurn>,
    #[serde(default)]
    pub tool_calls: Vec<RawToolCall>,
    pub ground_truth: BusinessGroundTruth,
    pub v0_vetoes: V0VetoFlags,
    pub content_blake3: String,
}

#[derive(Serialize)]
struct CanonicalSpineHashPayload<'a> {
    episode_id: &'a str,
    chat_key: &'a str,
    turns: &'a [RawTurn],
    tool_calls: &'a [RawToolCall],
    ground_truth: &'a BusinessGroundTruth,
    v0_vetoes: &'a V0VetoFlags,
}

impl RawEventSpine {
    /// Computes deterministic 64-char lowercase hex `blake3` digest over canonical
    /// `(episode_id, chat_key, turns, tool_calls, ground_truth, v0_vetoes)`.
    pub fn compute_spine_blake3(&self) -> String {
        compute_spine_blake3(
            &self.episode_id,
            &self.chat_key,
            &self.turns,
            &self.tool_calls,
            &self.ground_truth,
            &self.v0_vetoes,
        )
    }

    pub fn verify_integrity(&self) -> Result<(), OntologyError> {
        let expected = self.compute_spine_blake3();
        if self.content_blake3 != expected {
            return Err(OntologyError::IntegrityMismatch(format!(
                "spine `{}` content_blake3 mismatch: expected `{expected}`, found `{}`",
                self.episode_id, self.content_blake3
            )));
        }
        Ok(())
    }
}

pub fn compute_spine_blake3(
    episode_id: &str,
    chat_key: &str,
    turns: &[RawTurn],
    tool_calls: &[RawToolCall],
    ground_truth: &BusinessGroundTruth,
    v0_vetoes: &V0VetoFlags,
) -> String {
    let payload = CanonicalSpineHashPayload {
        episode_id,
        chat_key,
        turns,
        tool_calls,
        ground_truth,
        v0_vetoes,
    };
    let bytes = serde_json::to_vec(&payload).expect("canonical spine payload is serializable");
    blake3::hash(&bytes).to_hex().to_string()
}

#[derive(Debug, Clone)]
pub struct IngestOptions {
    pub agent_id: String,
    pub split: String,
    pub now_unix_s: u64,
}

impl Default for IngestOptions {
    fn default() -> Self {
        Self {
            agent_id: "default".to_string(),
            split: "prod_scrubbed".to_string(),
            now_unix_s: 0,
        }
    }
}

#[derive(Debug, Deserialize)]
struct StagedTurnRow {
    role: String,
    text: String,
    #[serde(default)]
    index: Option<u32>,
    #[serde(default)]
    message_type: Option<String>,
    #[serde(default)]
    gap_sec: Option<f64>,
    #[serde(default)]
    latency_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct StagedToolCallRow {
    #[serde(default)]
    turn_index: u32,
    #[serde(default)]
    call_id: Option<String>,
    name: String,
    #[serde(default)]
    arguments: serde_json::Value,
    #[serde(default = "default_true")]
    ok: bool,
    #[serde(default)]
    payload: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct StagedJsonlRow {
    #[serde(default)]
    schema: Option<String>,
    #[serde(default)]
    episode_id: Option<String>,
    #[serde(default)]
    chat_key: Option<String>,
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    split: Option<String>,
    #[serde(default)]
    created_at_unix_s: Option<u64>,
    #[serde(default)]
    bucket: Option<String>,
    #[serde(default)]
    source_bucket: Option<String>,
    #[serde(default)]
    message_types: Vec<String>,
    #[serde(default)]
    relative_turn_gaps_sec: Vec<f64>,
    #[serde(default)]
    privacy_firewall: Option<PrivacyFirewallMeta>,
    #[serde(default)]
    privacy_firewall_passed: Option<bool>,
    #[serde(default)]
    turns: Vec<StagedTurnRow>,
    #[serde(default)]
    tool_calls: Vec<StagedToolCallRow>,
    #[serde(default)]
    tool_payloads: Vec<serde_json::Value>,
    #[serde(default)]
    ground_truth: Option<BusinessGroundTruth>,
    #[serde(default)]
    v0_vetoes: Option<V0VetoFlags>,
    #[serde(default)]
    content_blake3: Option<String>,
}

/// Deterministic zero-LLM scan over turn text for raw XML/CoT leaks and raw unmasked PII.
pub fn scan_turns_for_v0_vetoes(turns: &[RawTurn]) -> V0VetoFlags {
    let mut flags = V0VetoFlags::default();
    for turn in turns {
        if RE_XML_OR_COT_LEAK.is_match(&turn.text) {
            flags.raw_xml_or_cot_leak = true;
        }
        if RE_RAW_CPF.is_match(&turn.text)
            || RE_RAW_EMAIL.is_match(&turn.text)
            || RE_RAW_PHONE.is_match(&turn.text)
        {
            flags.raw_pii_leak = true;
        }
    }
    flags
}

/// Ingests one JSONL line (either staged zero-PII corpus format or `alex.spine.v1`)
/// with fail-closed privacy firewall gating, holdout split refusal, and zero fabricated
/// business ground truth.
pub fn ingest_scrubbed_jsonl_line(
    line: &str,
    opts: &IngestOptions,
) -> Result<RawEventSpine, OntologyError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(OntologyError::Validation(
            "cannot ingest empty JSONL line".to_string(),
        ));
    }

    let row: StagedJsonlRow = serde_json::from_str(trimmed)?;
    let is_native_spine = row.schema.as_deref() == Some(SPINE_SCHEMA_V1);

    // Fail-closed privacy firewall gate.
    let firewall_ok = match (&row.privacy_firewall, row.privacy_firewall_passed, is_native_spine) {
        (Some(fw), _, _) => fw.all_passed(),
        (None, Some(true), true) => true,
        _ => false,
    };
    if !firewall_ok {
        return Err(OntologyError::PrivacyFirewallRejected(
            "privacy_firewall missing or failed (requires canary_passed && stage1_dataguard && stage2_semantic_scrub)".to_string(),
        ));
    }

    let split = row
        .split
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| opts.split.clone());
    if split.eq_ignore_ascii_case("holdout") {
        return Err(OntologyError::HoldoutAccessViolation(
            "refusing to ingest record with split == \"holdout\"".to_string(),
        ));
    }

    let chat_key = row.chat_key.clone().unwrap_or_default();
    let turns: Vec<RawTurn> = row
        .turns
        .iter()
        .enumerate()
        .map(|(i, t)| RawTurn {
            index: t.index.unwrap_or(i as u32),
            role: t.role.clone(),
            text: t.text.clone(),
            message_type: t
                .message_type
                .clone()
                .or_else(|| row.message_types.get(i).cloned())
                .unwrap_or_else(default_message_type),
            gap_sec: t
                .gap_sec
                .or_else(|| row.relative_turn_gaps_sec.get(i).copied())
                .unwrap_or(0.0),
            latency_ms: t.latency_ms,
        })
        .collect();

    let mut tool_calls: Vec<RawToolCall> = row
        .tool_calls
        .into_iter()
        .enumerate()
        .map(|(i, tc)| RawToolCall {
            turn_index: tc.turn_index,
            call_id: tc.call_id.unwrap_or_else(|| format!("call-{i}")),
            name: tc.name,
            arguments: tc.arguments,
            ok: tc.ok,
            payload: tc.payload,
        })
        .collect();

    if tool_calls.is_empty() && !row.tool_payloads.is_empty() {
        let assistant_indices: Vec<u32> = turns
            .iter()
            .filter(|t| t.role.eq_ignore_ascii_case("assistant"))
            .map(|t| t.index)
            .collect();
        for (i, payload) in row.tool_payloads.into_iter().enumerate() {
            let turn_index = if !assistant_indices.is_empty() {
                assistant_indices
                    .get(i)
                    .copied()
                    .unwrap_or_else(|| *assistant_indices.last().unwrap())
            } else if !turns.is_empty() {
                let clamped = i.min(turns.len() - 1);
                turns[clamped].index
            } else {
                u32::try_from(i).unwrap_or(0)
            };
            tool_calls.push(RawToolCall {
                turn_index,
                call_id: format!("payload-{i}"),
                name: "tool_payload".to_string(),
                arguments: serde_json::Value::Null,
                ok: true,
                payload,
            });
        }
    }

    let episode_id = match row.episode_id.filter(|s| !s.trim().is_empty()) {
        Some(id) => id,
        None if !chat_key.trim().is_empty() => {
            let prefix: String = chat_key.chars().take(16).collect();
            format!("ep-{prefix}")
        }
        None => {
            let turn_bytes = serde_json::to_vec(&turns)?;
            let digest = blake3::hash(&turn_bytes).to_hex().to_string();
            format!("ep-{}", &digest[..16])
        }
    };

    let agent_id = row
        .agent_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| opts.agent_id.clone());
    let created_at_unix_s = row.created_at_unix_s.unwrap_or(opts.now_unix_s);
    let source_bucket = row.source_bucket.or(row.bucket);
    let ground_truth = row.ground_truth.unwrap_or_default();

    let scanned = scan_turns_for_v0_vetoes(&turns);
    let v0_vetoes = match row.v0_vetoes {
        Some(explicit) => V0VetoFlags {
            raw_xml_or_cot_leak: explicit.raw_xml_or_cot_leak || scanned.raw_xml_or_cot_leak,
            raw_pii_leak: explicit.raw_pii_leak || scanned.raw_pii_leak,
            illegal_domain_promise: explicit.illegal_domain_promise,
            premature_sensitive_id: explicit.premature_sensitive_id,
            missed_urgency_handoff: explicit.missed_urgency_handoff,
            ignored_opt_out: explicit.ignored_opt_out,
        },
        None => scanned,
    };

    let computed_blake3 = compute_spine_blake3(
        &episode_id,
        &chat_key,
        &turns,
        &tool_calls,
        &ground_truth,
        &v0_vetoes,
    );

    if let Some(provided) = row.content_blake3
        && provided != computed_blake3
    {
        return Err(OntologyError::IntegrityMismatch(format!(
            "provided content_blake3 `{provided}` does not match computed `{computed_blake3}`"
        )));
    }

    Ok(RawEventSpine {
        schema: SPINE_SCHEMA_V1.to_string(),
        episode_id,
        chat_key,
        agent_id,
        split,
        created_at_unix_s,
        source_bucket,
        privacy_firewall_passed: true,
        turns,
        tool_calls,
        ground_truth,
        v0_vetoes,
        content_blake3: computed_blake3,
    })
}

/// Atomically writes `<dir>/<content_blake3>.verbatim.zst` (zstd level 3) via tmp+rename,
/// enforcing firewall, holdout refusal, and `blake3` integrity.
pub fn write_verbatim_zst(dir: &Path, spine: &RawEventSpine) -> Result<PathBuf, OntologyError> {
    if !spine.privacy_firewall_passed {
        return Err(OntologyError::PrivacyFirewallRejected(format!(
            "refusing to persist spine `{}` without privacy_firewall_passed",
            spine.episode_id
        )));
    }
    if spine.split.eq_ignore_ascii_case("holdout") {
        return Err(OntologyError::HoldoutAccessViolation(format!(
            "refusing to persist holdout spine `{}`",
            spine.episode_id
        )));
    }
    spine.verify_integrity()?;

    fs::create_dir_all(dir)?;
    let final_path = dir.join(format!("{}.verbatim.zst", spine.content_blake3));
    let tmp_name = format!(
        ".tmp-{}-{}.verbatim.zst",
        std::process::id(),
        spine.content_blake3
    );
    let tmp_path = dir.join(tmp_name);

    let json_bytes = serde_json::to_vec(spine)?;
    let mut encoder = zstd::stream::Encoder::new(Vec::new(), 3)?;
    encoder.include_checksum(true)?;
    {
        use std::io::Write as _;
        encoder.write_all(&json_bytes)?;
    }
    let compressed = encoder.finish()?;

    {
        let mut f = File::create(&tmp_path)?;
        use std::io::Write as _;
        f.write_all(&compressed)?;
        f.sync_all()?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}

/// Reads and verifies `<content_blake3>.verbatim.zst` with bounded `16 MiB` decode limit
/// and fail-closed `blake3` integrity check.
pub fn read_verbatim_zst(path: &Path) -> Result<RawEventSpine, OntologyError> {
    let file = File::open(path)?;
    let decoder = zstd::stream::Decoder::new(file)?;
    let mut limited = decoder.take((MAX_VERBATIM_DECOMPRESSED_BYTES + 1) as u64);
    let mut decoded = Vec::new();
    limited.read_to_end(&mut decoded)?;
    if decoded.len() > MAX_VERBATIM_DECOMPRESSED_BYTES {
        return Err(OntologyError::IntegrityMismatch(format!(
            "decompressed verbatim spine `{}` exceeds {} byte limit",
            path.display(),
            MAX_VERBATIM_DECOMPRESSED_BYTES
        )));
    }

    let spine: RawEventSpine = serde_json::from_slice(&decoded)?;
    if !spine.privacy_firewall_passed {
        return Err(OntologyError::PrivacyFirewallRejected(format!(
            "spine `{}` failed privacy firewall",
            spine.episode_id
        )));
    }
    spine.verify_integrity()?;
    Ok(spine)
}

/// Loads all `*.verbatim.zst` spines in a directory in deterministic sorted order.
pub fn load_verbatim_dir(dir: &Path) -> Result<Vec<RawEventSpine>, OntologyError> {
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_file()
            && p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".verbatim.zst"))
        {
            paths.push(p);
        }
    }
    paths.sort();
    let mut spines = Vec::with_capacity(paths.len());
    for p in paths {
        spines.push(read_verbatim_zst(&p)?);
    }
    Ok(spines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn ingest_staged_jsonl_fails_closed_without_firewall_and_never_fabricates_paid_sale() {
        let no_fw = r#"{"bucket":"followup","chat_key":"abcdef0123456789abcd","turns":[{"role":"user","text":"Hello"}]}"#;
        assert!(matches!(
            ingest_scrubbed_jsonl_line(no_fw, &IngestOptions::default()),
            Err(OntologyError::PrivacyFirewallRejected(_))
        ));

        let failed_fw = r#"{"bucket":"followup","chat_key":"abcdef0123456789abcd","privacy_firewall":{"canary_passed":true,"stage1_dataguard":false,"stage2_semantic_scrub":true},"turns":[{"role":"user","text":"Hello"}]}"#;
        assert!(matches!(
            ingest_scrubbed_jsonl_line(failed_fw, &IngestOptions::default()),
            Err(OntologyError::PrivacyFirewallRejected(_))
        ));

        let valid = r#"{"bucket":"followup","chat_key":"aaagihiamglpjjohioiglpldkeajhgid","message_types":["text","text"],"privacy_firewall":{"canary_passed":true,"stage1_dataguard":true,"stage2_semantic_scrub":true},"relative_turn_gaps_sec":[0,12.5],"turns":[{"role":"user","text":"Quero contratar hoje!"},{"role":"assistant","text":"Oi, [MASK]!"}]}"#;
        let spine = ingest_scrubbed_jsonl_line(
            valid,
            &IngestOptions {
                agent_id: "agent_one".to_string(),
                split: "prod_scrubbed".to_string(),
                now_unix_s: 1_700_000_000,
            },
        )
        .unwrap();
        assert_eq!(spine.episode_id, "ep-aaagihiamglpjjoh");
        assert!(!spine.ground_truth.paid_sale);
        assert_eq!(spine.ground_truth.ticket_cents, 0);
        assert!(spine.v0_vetoes.all_clean());
        assert_eq!(spine.turns[1].gap_sec, 12.5);
    }

    #[test]
    fn ingest_detects_xml_cot_and_raw_pii_leaks_and_rejects_holdout() {
        let leaky = r#"{"chat_key":"1234567890abcdef1234","privacy_firewall":{"canary_passed":true,"stage1_dataguard":true,"stage2_semantic_scrub":true},"turns":[{"role":"assistant","text":"<thinking>secret</thinking> email user@example.com cpf 123.456.789-00"}]}"#;
        let spine = ingest_scrubbed_jsonl_line(leaky, &IngestOptions::default()).unwrap();
        assert!(spine.v0_vetoes.raw_xml_or_cot_leak);
        assert!(spine.v0_vetoes.raw_pii_leak);

        let holdout_opts = IngestOptions {
            split: "holdout".to_string(),
            ..Default::default()
        };
        assert!(matches!(
            ingest_scrubbed_jsonl_line(leaky, &holdout_opts),
            Err(OntologyError::HoldoutAccessViolation(_))
        ));
    }

    #[test]
    fn verbatim_zst_round_trip_and_corruption_detection() {
        let line = r#"{"bucket":"deep_closing","chat_key":"fedcba9876543210fedcba98","privacy_firewall":{"canary_passed":true,"stage1_dataguard":true,"stage2_semantic_scrub":true},"turns":[{"role":"user","text":"Hi"},{"role":"assistant","text":"Hello [MASK]"}]}"#;
        let spine = ingest_scrubbed_jsonl_line(line, &IngestOptions::default()).unwrap();
        let dir = TempDir::new().unwrap();
        let path = write_verbatim_zst(dir.path(), &spine).unwrap();
        let loaded = read_verbatim_zst(&path).unwrap();
        assert_eq!(loaded, spine);

        // Corrupt the JSON inside zstd while keeping valid zstd framing.
        let mut corrupted = spine.clone();
        corrupted.turns[0].text = "tampered".to_string();
        let bad_bytes = zstd::stream::encode_all(&serde_json::to_vec(&corrupted).unwrap()[..], 3).unwrap();
        fs::write(&path, bad_bytes).unwrap();
        assert!(matches!(
            read_verbatim_zst(&path),
            Err(OntologyError::IntegrityMismatch(_))
        ));
    }

    #[test]
    fn tool_payloads_map_to_assistant_turns_and_zstd_checksum_catches_tail_bitflip() {
        let line = r#"{"chat_key":"00112233445566778899","privacy_firewall":{"canary_passed":true,"stage1_dataguard":true,"stage2_semantic_scrub":true},"turns":[{"role":"user","text":"price?"},{"role":"assistant","text":"R$ 199,00"},{"role":"user","text":"and family?"},{"role":"assistant","text":"R$ 350,00"}],"tool_payloads":[{"price":199.00},{"price":350.00}]}"#;
        let spine = ingest_scrubbed_jsonl_line(line, &IngestOptions::default()).unwrap();
        assert_eq!(spine.tool_calls.len(), 2);
        assert_eq!(spine.tool_calls[0].turn_index, 1);
        assert_eq!(spine.tool_calls[1].turn_index, 3);

        let dir = TempDir::new().unwrap();
        let path = write_verbatim_zst(dir.path(), &spine).unwrap();
        let mut raw = fs::read(&path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&path, &raw).unwrap();
        assert!(read_verbatim_zst(&path).is_err());
    }
}
