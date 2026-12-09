//! Zero-ceremony configuration loaders for `.alex/dataguard.toml`, `.alex/models.toml`,
//! `.alex/pipeline.toml`, and `.alex/prompts/system1/*.md` (overlaying `~/.alex/`).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use alex_protocol::dataguard::{EnforcementMode, GuardHook};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::belt::canonical_category;
use crate::guard_pack::{GuardPolicyPack, load_guard_packs_from_dir};
use crate::tag::TokenStyle;

/// Operating mode of `alex-dataguard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardMode {
    /// Live shield with ephemeral in-RAM session vault.
    #[default]
    Protect,
    /// One-way batch dataset sanitizer (ephemeral key discarded immediately after run).
    Clean,
}

/// `.alex/dataguard.toml` — dead-simple PII & secret shield configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataGuardConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: GuardMode,
    #[serde(default = "default_true")]
    pub fail_closed: bool,
    #[serde(default)]
    pub token_style: TokenStyle,
    /// Off by default when a Tier-2 semantic model handles names; opt-in for pure-offline heuristic mode.
    #[serde(default)]
    pub heuristic_names: bool,
    #[serde(default = "default_guard_list")]
    pub guard: Vec<String>,
    /// Extra literal words or `/regex/` patterns to hide.
    #[serde(default)]
    pub custom: Vec<String>,
    /// Tools explicitly allowed to receive unscrubbed original values on outbound calls.
    #[serde(default)]
    pub allow_unscrub_tools: Vec<String>,
    /// Optional progressive rollout enforcement ceiling (`flag | alarm | mask | block | escalate`).
    /// When omitted (legacy configs), preserves full protection (`escalate`) unless a guard pack governs the hook.
    #[serde(default)]
    pub enforcement: Option<EnforcementMode>,
    /// Optional default alarm channel used when `enforcement = "alarm"` triggers.
    #[serde(default)]
    pub alarm_channel: Option<String>,
    /// Optional JSONL file path to append privacy-safe `GuardAlarmEvent` digest records.
    #[serde(default)]
    pub alarm_log_path: Option<String>,
}

impl Default for DataGuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: GuardMode::Protect,
            fail_closed: true,
            token_style: TokenStyle::Hmac,
            heuristic_names: false,
            guard: default_guard_list(),
            custom: Vec::new(),
            allow_unscrub_tools: Vec::new(),
            enforcement: None,
            alarm_channel: None,
            alarm_log_path: None,
        }
    }
}

impl DataGuardConfig {
    pub fn canonical_guard_set(&self) -> HashSet<String> {
        self.guard
            .iter()
            .map(|g| canonical_category(g).to_string())
            .collect()
    }

    pub fn allows_unscrub_tool(&self, tool_name: &str) -> bool {
        let needle = tool_name.trim();
        self.allow_unscrub_tools
            .iter()
            .any(|allowed| allowed.trim() == needle || allowed.trim() == "*")
    }
}

fn default_true() -> bool {
    true
}

fn default_timeout_ms() -> u64 {
    2500
}

fn default_guard_list() -> Vec<String> {
    [
        "person_name",
        "cpf",
        "cnpj",
        "cns",
        "phone",
        "email",
        "address",
        "cep",
        "credit_card",
        "pix",
        "dob",
        "health_condition",
        "api_key",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// Model provider backend registered inside `.alex/models.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelProvider {
    /// Built-in local zero-network Rust Tier-1 (`belt.rs` + `detect.rs` + `oracles.rs`).
    BuiltinTier1,
    /// OpenAI-compatible HTTP `/v1/chat/completions` (vLLM, SGLang, llama.cpp, Ollama, etc.).
    OpenaiCompat,
    /// Native single-pass System-1 multi-question endpoint (`vllm-sr/d3`, `Clef`, Jev SystemOne).
    D3System1,
    /// Local executable runner (ONNX / GGUF / Candle / Python script over stdin/stdout JSON).
    LocalCmd,
}

/// Core OpenAI request fields that `ModelSpec::extra_body` is NEVER allowed to overwrite.
pub const RESERVED_EXTRA_BODY_KEYS: &[&str] = &["model", "messages", "stream"];

/// Wire envelope dialect used to format the user message sent to an `openai_compat` model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserEnvelope {
    /// Language-neutral protocol envelope (`DIRECTION:` / `LOCALE:` / `GUARD:` / `RULES:` / `<DATA>`).
    #[default]
    Neutral,
    /// Exact `weunfold/zelo` PT-BR Track 2/3 envelope (`DIRECAO:` / `GUARD:` / `REGRAS:` / `CONTEXTO:` / `<DADOS>`).
    ZeloPtbr,
    /// Single-token calibrated code readout (`<<SHA256_6>>` state framing + `A/B/C/...` logprobs + selective abstention).
    MarteloCode,
}

/// One option inside a `martelo_code` single-token calibrated question.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeOptionSpec {
    pub value: String,
    pub description: String,
}

/// One single-token calibrated decision question (Track 1 `martelo_code` readout).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeQuestionSpec {
    pub name: String,
    pub instructions: String,
    pub options: Vec<CodeOptionSpec>,
    /// Optional post-hoc temperature scaling applied to option logprobs (`> 0.0`, default `1.0`).
    #[serde(default)]
    pub temperature_scale: Option<f64>,
    /// Optional selective abstention probability threshold (`0.0..=1.0`); below threshold escalates cleanly.
    #[serde(default)]
    pub abstain_threshold: Option<f64>,
}

/// Infrastructure locality classification for a System-1 model endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelLocality {
    /// Infer locality from provider & `base_url` (loopback, RFC 1918, Tailscale CGNAT, `*.arca.internal`).
    #[default]
    Auto,
    /// Explicitly co-located / loopback local model.
    Local,
    /// Explicitly operator-owned sovereign infrastructure (e.g. private vLLM/Alexandria deployment).
    Sovereign,
    /// Public third-party endpoint (never eligible to clear sovereign Wave-1 semantic-PII advisories).
    Public,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelSpec {
    pub provider: ModelProvider,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    /// Optional Arca secret filename inside `/run/arca-secrets/<name>` (ephemeral tmpfs, never persisted).
    #[serde(default)]
    pub arca_secret: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    #[serde(default)]
    pub temperature: Option<f32>,
    /// Arbitrary top-level JSON parameters merged into `/v1/chat/completions` (e.g.
    /// `chat_template_kwargs = { enable_thinking = false }`). Cannot override `model`, `messages`, or `stream`.
    #[serde(default)]
    pub extra_body: BTreeMap<String, JsonValue>,
    /// Model-native entity label -> canonical DataGuard category mapping (e.g. `PER = "person_name"`).
    #[serde(default)]
    pub label_map: BTreeMap<String, String>,
    /// Whether this model accepts multimodal `ImageAttachment` inputs on `extract`/`decide`/`rewrite`.
    #[serde(default)]
    pub supports_vision: bool,
    /// Infrastructure locality for Wave-1 raw-PII boundary checks (`auto` | `local` | `sovereign` | `public`).
    #[serde(default)]
    pub locality: ModelLocality,
    /// Optional language/locale hint (e.g. `"pt-BR"`, `"en-US"`) passed in config-driven guard envelopes.
    #[serde(default)]
    pub locale: Option<String>,
    /// User-message envelope format (`neutral` | `zelo_ptbr` | `martelo_code`).
    #[serde(default)]
    pub user_envelope: UserEnvelope,
    /// Optional custom user-message template with `{{direction}}`, `{{locale}}`, `{{guard}}`,
    /// `{{rules}}`, `{{context}}`, `{{text}}` placeholders (overrides `user_envelope` when set).
    #[serde(default)]
    pub user_template: Option<String>,
}

impl ModelSpec {
    /// Returns true if this model runs locally or on private/sovereign infrastructure eligible for
    /// Wave-1 raw-PII semantic extraction.
    pub fn is_sovereign_or_local(&self) -> bool {
        match self.provider {
            ModelProvider::BuiltinTier1 | ModelProvider::LocalCmd => true,
            ModelProvider::OpenaiCompat | ModelProvider::D3System1 => match self.locality {
                ModelLocality::Local | ModelLocality::Sovereign => true,
                ModelLocality::Public => false,
                ModelLocality::Auto => self
                    .base_url
                    .as_deref()
                    .is_some_and(base_url_is_private_or_sovereign),
            },
        }
    }
}

/// Detect loopback, RFC 1918 private, RFC 6598/Tailscale CGNAT (`100.64.0.0/10`), and sovereign
/// internal hostnames (`*.arca.internal`, `*.internal`, `*.local`).
pub fn base_url_is_private_or_sovereign(base_url: &str) -> bool {
    let trimmed = base_url.trim();
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    }
    .trim()
    .to_ascii_lowercase();

    if host.is_empty() {
        return false;
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".arca.internal")
        || host.ends_with(".internal")
        || host.ends_with(".local")
    {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                let [a, b, _, _] = v4.octets();
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || (a == 100 && (64..=127).contains(&b))
            }
            IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
        };
    }
    false
}

/// `.alex/models.toml` — zero-rebuild custom model registry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModelsConfig {
    #[serde(default)]
    pub models: BTreeMap<String, ModelSpec>,
}

/// The three composable System-1 block kinds (+ deterministic zero-LLM `oracle`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockKind {
    /// Exact span/type extraction -> Rust `tag.rs` exact byte swap & HMAC vaulting.
    Extract,
    /// Fast calibrated label/JSON decision (`ALLOW | BLOCK | ESCALATE`, tool-unlock, rule cards, hint).
    Decide,
    /// Direct safe PT-BR text emission on inbound hard blocks/urgencies/opt-outs (0 Main-Brain tokens).
    Write,
    /// Single-pass outbound compliance check (`OK` = 1 token when clean, or fixed compliant `REWRITE`).
    Rewrite,
    /// Deterministic `<0.5 ms` zero-LLM outbound oracles (`NoTechCoTLeak`, `PriceFromPayload`, `NoRawPiiEgress`).
    Oracle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockConfig {
    pub id: String,
    pub kind: BlockKind,
    /// Alias referencing `[models.<alias>]` in `.alex/models.toml` (optional for `kind = "oracle"`).
    #[serde(default)]
    pub model: Option<String>,
    /// Optional prompt/rules markdown file (e.g. `.alex/prompts/system1/zelo-inbound.md`).
    #[serde(default)]
    pub prompt_file: Option<String>,
    /// Optional explicit rules list injected into `REGRAS:` header.
    #[serde(default)]
    pub rules: Vec<String>,
    /// Optional per-block override of `fail_closed` (inherits pipeline default when omitted).
    #[serde(default)]
    pub fail_closed: Option<bool>,
    /// For `d3_system1` decide blocks: minimum probability threshold to act (`0.0..=1.0`).
    #[serde(default)]
    pub threshold: Option<f64>,
    /// Optional per-block locale/profile override (e.g. `"pt-BR"`, `"en-US"`).
    #[serde(default)]
    pub locale: Option<String>,
    /// Optional per-block user-envelope override (`neutral` | `zelo_ptbr` | `martelo_code`).
    #[serde(default)]
    pub user_envelope: Option<UserEnvelope>,
    /// Optional per-block custom user-message template override.
    #[serde(default)]
    pub user_template: Option<String>,
    /// Optional single-token calibrated questions for `user_envelope = "martelo_code"` decide blocks.
    #[serde(default)]
    pub questions: Vec<CodeQuestionSpec>,
    /// Optional per-block progressive enforcement ceiling override (`flag | alarm | mask | block | escalate`).
    #[serde(default)]
    pub enforcement: Option<EnforcementMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaveConfig {
    pub name: String,
    #[serde(default)]
    pub blocks: Vec<BlockConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectionWaves {
    #[serde(default)]
    pub wave: Vec<WaveConfig>,
}

/// `.alex/pipeline.toml` — composable parallel/sequential System-1 waves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub fail_closed: bool,
    #[serde(default)]
    pub inbound: DirectionWaves,
    #[serde(default)]
    pub outbound: DirectionWaves,
    /// Optional `[[tool.wave]]` System-1 waves executed on `tool-guard` / `BeforeToolCall`.
    #[serde(default)]
    pub tool: DirectionWaves,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            fail_closed: true,
            inbound: DirectionWaves::default(),
            outbound: DirectionWaves::default(),
            tool: DirectionWaves::default(),
        }
    }
}

/// Fully resolved runtime configuration bundle for `alex-dataguard`.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub project_root: PathBuf,
    pub dataguard: DataGuardConfig,
    pub models: ModelsConfig,
    pub pipeline: PipelineConfig,
    /// Preloaded prompt markdown contents keyed by `(direction, block_id)` (`"inbound" | "outbound" | "tool"`).
    pub block_prompts: BTreeMap<(String, String), String>,
    /// Preloaded atomic rule cards from `.alex/prompts/system1/cards/*.md` or `.alex/skills/*/SKILL.md`.
    pub rule_cards: BTreeMap<String, String>,
    /// Optional `GuardPolicyPack` definitions loaded from `.alex/guards/*.toml` / `guards/*.toml`.
    pub guard_packs: Vec<GuardPolicyPack>,
}

/// Privacy boundary & coverage diagnostics emitted by `alex-dataguard validate`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PrivacyDiagnostics {
    /// Hard privacy boundary violations (fail `validate` when `fail_closed = true`).
    pub errors: Vec<String>,
    /// Advisory coverage gaps (e.g. semantic guard categories with only Tier-1 extraction).
    pub warnings: Vec<String>,
}

impl ResolvedConfig {
    pub fn is_active(&self) -> bool {
        self.dataguard.enabled || self.pipeline.enabled || !self.guard_packs.is_empty()
    }

    pub fn fail_closed(&self) -> bool {
        self.dataguard.fail_closed || self.pipeline.fail_closed
    }

    /// Look up the preloaded prompt markdown for a block scoped by `(direction, block_id)`.
    pub fn block_prompt(&self, direction: &str, block_id: &str) -> Option<&str> {
        self.block_prompts
            .get(&(direction.to_string(), block_id.to_string()))
            .map(String::as_str)
    }

    /// Explicitly configured enforcement mode (if set via `dataguard.toml` or loaded guard packs).
    /// Returns `None` for legacy configs that have neither `enforcement` nor guard packs.
    pub fn explicit_enforcement_mode(&self) -> Option<EnforcementMode> {
        if let Some(m) = self.dataguard.enforcement {
            return Some(m);
        }
        self.guard_packs.iter().map(|p| p.guard.mode).max()
    }

    /// Effective enforcement ceiling for a specific guard hook.
    /// - `audit-guard` is ALWAYS shadow-only (`Flag`).
    /// - Explicit `dataguard.enforcement` overrides as global ceiling.
    /// - Otherwise, if any loaded `GuardPolicyPack` covers `hook`, uses the highest pack-level mode
    ///   (including hook-scoped non-precheck rule promotions such as `pii_mask_not_plain_age` -> `mask`).
    /// - Legacy configs without `enforcement` or matching packs preserve full protection (`Escalate`).
    pub fn effective_mode_for_hook(&self, hook: GuardHook) -> EnforcementMode {
        if hook == GuardHook::AuditGuard {
            return EnforcementMode::Flag;
        }
        if let Some(m) = self.dataguard.enforcement {
            return m;
        }
        let pack_mode = self
            .guard_packs
            .iter()
            .filter(|p| p.covers_hook(hook))
            .map(|p| {
                let rule_promo = p
                    .rules_for_hook(hook)
                    .filter(|r| r.deterministic_precheck.is_none())
                    .filter_map(|r| r.action)
                    .max();
                rule_promo.map_or(p.guard.mode, |rm| rm.max(p.guard.mode))
            })
            .max();
        pack_mode.unwrap_or(EnforcementMode::Escalate)
    }

    /// Effective mode for a specific `GuardPolicyPack` rule action, bounded by any explicit
    /// global `dataguard.enforcement` ceiling (and always `Flag` for `audit-guard`).
    pub fn effective_mode_for_rule(
        &self,
        hook: GuardHook,
        rule_action: EnforcementMode,
    ) -> EnforcementMode {
        if hook == GuardHook::AuditGuard {
            return EnforcementMode::Flag;
        }
        if let Some(global_cap) = self.dataguard.enforcement {
            global_cap.min(rule_action)
        } else {
            rule_action
        }
    }

    /// Resolve default alarm channel for a hook (`pack.guard.alarm_channel` -> `dataguard.alarm_channel`).
    pub fn default_alarm_channel_for_hook(&self, hook: GuardHook) -> Option<String> {
        self.guard_packs
            .iter()
            .filter(|p| p.covers_hook(hook))
            .find_map(|p| {
                p.guard
                    .alarm_channel
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim().to_string())
            })
            .or_else(|| {
                self.dataguard
                    .alarm_channel
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim().to_string())
            })
    }

    /// Resolve optional JSONL alarm digest path relative to `project_root`.
    pub fn resolved_alarm_log_path(&self) -> Option<PathBuf> {
        let raw = self
            .dataguard
            .alarm_log_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())?;
        let p = Path::new(raw);
        if p.is_absolute() {
            Some(p.to_path_buf())
        } else {
            Some(self.project_root.join(p))
        }
    }

    /// Audit models and inbound waves for privacy-boundary, reserved-key, and Tier-1/Tier-2 locality gaps.
    pub fn privacy_diagnostics(&self) -> PrivacyDiagnostics {
        let mut diag = PrivacyDiagnostics::default();
        if !self.is_active() {
            return diag;
        }

        // 1. Validate `extra_body` cannot overwrite reserved OpenAI request keys (`model`, `messages`, `stream`).
        for (alias, spec) in &self.models.models {
            for reserved in RESERVED_EXTRA_BODY_KEYS {
                if spec.extra_body.contains_key(*reserved) {
                    diag.errors.push(format!(
                        "model `{alias}` sets reserved key `{reserved}` inside `extra_body` (cannot override core request fields: {})",
                        RESERVED_EXTRA_BODY_KEYS.join(", ")
                    ));
                }
            }
        }

        let is_remote_http = |b: &BlockConfig| -> bool {
            let Some(alias) = b.model.as_deref() else {
                return false;
            };
            matches!(
                self.models.models.get(alias).map(|m| m.provider),
                Some(ModelProvider::OpenaiCompat | ModelProvider::D3System1)
            )
        };

        let first_extract_wave = self
            .pipeline
            .inbound
            .wave
            .iter()
            .position(|w| w.blocks.iter().any(|b| b.kind == BlockKind::Extract));

        for (w_idx, wave) in self.pipeline.inbound.wave.iter().enumerate() {
            let has_extract = wave.blocks.iter().any(|b| b.kind == BlockKind::Extract);
            for block in &wave.blocks {
                if block.kind == BlockKind::Extract || !is_remote_http(block) {
                    continue;
                }
                if has_extract {
                    diag.errors.push(format!(
                        "inbound wave `{}` mixes `kind = \"extract\"` with remote HTTP block `{}` in the same parallel wave (remote block receives unscrubbed input before extraction finishes); move `{}` to a subsequent wave",
                        wave.name, block.id, block.id
                    ));
                } else if first_extract_wave.is_some_and(|e_idx| w_idx < e_idx) {
                    diag.errors.push(format!(
                        "inbound wave `{}` runs remote HTTP block `{}` before the first `kind = \"extract\"` wave (receives unscrubbed PII); place PII extraction in Wave 1 first",
                        wave.name, block.id
                    ));
                }
            }
        }

        // Warn if a Wave-1 Tier-2 `extract` block sends raw unscrubbed text to a non-sovereign public endpoint.
        if let Some(wave1) = self.pipeline.inbound.wave.first() {
            for block in &wave1.blocks {
                if block.kind != BlockKind::Extract {
                    continue;
                }
                let Some(alias) = block.model.as_deref() else {
                    continue;
                };
                if let Some(spec) = self.models.models.get(alias)
                    && !spec.is_sovereign_or_local()
                {
                    diag.warnings.push(format!(
                        "wave-1 `extract` block `{}` uses model `{alias}` pointing to a non-sovereign public endpoint (raw unscrubbed PII would leave sovereign infrastructure); point it to loopback/private/`*.arca.internal` or mark `locality = \"sovereign\"` if operator-owned",
                        block.id
                    ));
                }
            }
        }

        // Check whether semantic unstructured categories are guarded with only Tier-1 regex/check-digits.
        // Only a SOVEREIGN or LOCAL Wave-1 Tier-2 `extract` model clears this advisory!
        const SEMANTIC_CATEGORIES: &[&str] = &[
            "person_name",
            "name",
            "address",
            "health_condition",
            "medical_condition",
            "dob",
        ];
        let semantic_guarded: Vec<&str> = self
            .dataguard
            .guard
            .iter()
            .filter_map(|c| {
                let norm = c.trim().to_ascii_lowercase();
                SEMANTIC_CATEGORIES
                    .iter()
                    .copied()
                    .find(|&s| s == norm)
            })
            .collect();

        if self.dataguard.enabled && !semantic_guarded.is_empty() {
            let has_sovereign_tier2_wave1_extractor = self
                .pipeline
                .inbound
                .wave
                .first()
                .is_some_and(|w| {
                    w.blocks.iter().any(|b| {
                        if b.kind != BlockKind::Extract {
                            return false;
                        }
                        let Some(alias) = b.model.as_deref() else {
                            return false;
                        };
                        self.models.models.get(alias).is_some_and(|spec| {
                            matches!(
                                spec.provider,
                                ModelProvider::LocalCmd
                                    | ModelProvider::OpenaiCompat
                                    | ModelProvider::D3System1
                            ) && spec.is_sovereign_or_local()
                        })
                    })
                });
            if !has_sovereign_tier2_wave1_extractor {
                diag.warnings.push(format!(
                    "dataguard.guard includes semantic categories [{}] but Wave 1 has no local/sovereign Tier-2 `kind = \"extract\"` model; free-text names/addresses/health conditions will pass unchanged until a local or sovereign Tier-2 extractor is added to Wave 1",
                    semantic_guarded.join(", ")
                ));
            }
        }

        diag
    }

    /// Resolve `.alex/` in `project_root` overlaying `~/.alex/` global config.
    pub fn load(project_root: &Path, global_alex_dir: Option<&Path>) -> Result<Self> {
        let project_alex = project_root.join(".alex");

        let mut dataguard = DataGuardConfig::default();
        let mut models = ModelsConfig::default();
        let mut pipeline = PipelineConfig::default();
        let mut has_explicit_pipeline = false;

        // 1. Load global `~/.alex/` base if present
        if let Some(gdir) = global_alex_dir {
            if let Some(cfg) = read_toml_if_exists::<DataGuardConfig>(&gdir.join("dataguard.toml"))? {
                dataguard = cfg;
            }
            if let Some(cfg) = read_toml_if_exists::<ModelsConfig>(&gdir.join("models.toml"))? {
                models.models.extend(cfg.models);
            }
            if let Some(cfg) = read_toml_if_exists::<PipelineConfig>(&gdir.join("pipeline.toml"))? {
                pipeline = cfg;
                has_explicit_pipeline = true;
            }
        }

        // 2. Overlay project `.alex/`
        if let Some(cfg) = read_toml_if_exists::<DataGuardConfig>(&project_alex.join("dataguard.toml"))? {
            dataguard = cfg;
        }
        if let Some(cfg) = read_toml_if_exists::<ModelsConfig>(&project_alex.join("models.toml"))? {
            models.models.extend(cfg.models);
        }
        if let Some(cfg) = read_toml_if_exists::<PipelineConfig>(&project_alex.join("pipeline.toml"))? {
            pipeline = cfg;
            has_explicit_pipeline = true;
        }

        // Always register built-in zero-network Rust Tier-1 model alias so single-file `.alex/dataguard.toml` works out of the box!
        models.models.entry("tier1_rust".to_string()).or_insert(ModelSpec {
            provider: ModelProvider::BuiltinTier1,
            base_url: None,
            model: Some("tier1_rust".into()),
            api_key_env: None,
            arca_secret: None,
            command: None,
            args: Vec::new(),
            timeout_ms: 500,
            max_tokens: None,
            temperature: None,
            extra_body: BTreeMap::new(),
            label_map: BTreeMap::new(),
            supports_vision: false,
            locality: ModelLocality::Local,
            locale: None,
            user_envelope: UserEnvelope::Neutral,
            user_template: None,
        });

        // If user dropped ONLY `.alex/dataguard.toml` with `enabled = true`, synthesize the clean default pipeline!
        if dataguard.enabled && !has_explicit_pipeline {
            pipeline = PipelineConfig {
                enabled: true,
                fail_closed: dataguard.fail_closed,
                inbound: DirectionWaves {
                    wave: vec![WaveConfig {
                        name: "trusted_perimeter".into(),
                        blocks: vec![BlockConfig {
                            id: "dataguard-tier1".into(),
                            kind: BlockKind::Extract,
                            model: Some("tier1_rust".into()),
                            prompt_file: None,
                            rules: Vec::new(),
                            fail_closed: Some(dataguard.fail_closed),
                            threshold: None,
                            locale: None,
                            user_envelope: None,
                            user_template: None,
                            questions: Vec::new(),
                            enforcement: None,
                        }],
                    }],
                },
                outbound: DirectionWaves {
                    wave: vec![WaveConfig {
                        name: "deterministic_oracles".into(),
                        blocks: vec![BlockConfig {
                            id: "oracles".into(),
                            kind: BlockKind::Oracle,
                            model: None,
                            prompt_file: None,
                            rules: Vec::new(),
                            fail_closed: Some(dataguard.fail_closed),
                            threshold: None,
                            locale: None,
                            user_envelope: None,
                            user_template: None,
                            questions: Vec::new(),
                            enforcement: None,
                        }],
                    }],
                },
                tool: DirectionWaves::default(),
            };
        }

        // 3. Validate all model aliases & preload prompt files scoped by `(direction, block_id)`
        let mut block_prompts = BTreeMap::new();
        for (direction, waves) in [
            ("inbound", &pipeline.inbound.wave),
            ("outbound", &pipeline.outbound.wave),
            ("tool", &pipeline.tool.wave),
        ] {
            for wave in waves {
                for blk in &wave.blocks {
                    if blk.kind != BlockKind::Oracle {
                        let alias = blk.model.as_deref().ok_or_else(|| {
                            anyhow::anyhow!(
                                "pipeline block `{}` (kind={:?}) must specify a `model` alias from models.toml",
                                blk.id,
                                blk.kind
                            )
                        })?;
                        if !models.models.contains_key(alias) {
                            bail!(
                                "pipeline block `{}` references unknown model alias `{alias}` (not defined in .alex/models.toml)",
                                blk.id
                            );
                        }
                    }
                    if let Some(pf) = &blk.prompt_file {
                        let resolved_path = resolve_prompt_path(project_root, global_alex_dir, pf)?;
                        let content = fs::read_to_string(&resolved_path).with_context(|| {
                            format!(
                                "failed reading prompt_file `{}` for block `{}`",
                                resolved_path.display(),
                                blk.id
                            )
                        })?;
                        block_prompts.insert((direction.to_string(), blk.id.clone()), content);
                    }
                }
            }
        }

        // 4. Preload optional atomic rule cards from `.alex/prompts/system1/cards/*.md`
        let mut rule_cards = BTreeMap::new();
        for base in [
            global_alex_dir.map(|d| d.join("prompts/system1/cards")),
            Some(project_alex.join("prompts/system1/cards")),
        ]
        .into_iter()
        .flatten()
        {
            if let Ok(entries) = fs::read_dir(&base) {
                for ent in entries.flatten() {
                    let p = ent.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("md")
                        && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
                        && let Ok(txt) = fs::read_to_string(&p)
                    {
                        rule_cards.insert(stem.to_string(), txt);
                    }
                }
            }
        }

        // 5. Preload optional Guard Policy Packs (`~/.alex/guards/*.toml` < `guards/*.toml` < `.alex/guards/*.toml`)
        let mut packs_by_id: BTreeMap<String, GuardPolicyPack> = BTreeMap::new();
        for dir in [
            global_alex_dir.map(|d| d.join("guards")),
            Some(project_root.join("guards")),
            Some(project_alex.join("guards")),
        ]
        .into_iter()
        .flatten()
        {
            for pack in load_guard_packs_from_dir(&dir)? {
                packs_by_id.insert(pack.guard.id.clone(), pack);
            }
        }
        let guard_packs: Vec<GuardPolicyPack> = packs_by_id.into_values().collect();

        Ok(Self {
            project_root: project_root.to_path_buf(),
            dataguard,
            models,
            pipeline,
            block_prompts,
            rule_cards,
            guard_packs,
        })
    }
}

fn read_toml_if_exists<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed reading config file {}", path.display()))?;
    let parsed: T = toml::from_str(&raw)
        .with_context(|| format!("invalid TOML syntax in {}", path.display()))?;
    Ok(Some(parsed))
}

fn resolve_prompt_path(
    project_root: &Path,
    global_alex_dir: Option<&Path>,
    prompt_file: &str,
) -> Result<PathBuf> {
    let p = Path::new(prompt_file);
    if p.is_absolute() && p.is_file() {
        return Ok(p.to_path_buf());
    }
    let rel_project = project_root.join(p);
    if rel_project.is_file() {
        return Ok(rel_project);
    }
    let under_prompts = project_root.join(".alex/prompts/system1").join(p);
    if under_prompts.is_file() {
        return Ok(under_prompts);
    }
    if let Some(gdir) = global_alex_dir {
        let g = gdir.join("prompts/system1").join(p);
        if g.is_file() {
            return Ok(g);
        }
    }
    bail!("prompt_file `{prompt_file}` not found in project or ~/.alex/prompts/system1/");
}

/// Default global `~/.alex` path honoring `$ALEX_HOME`.
pub fn default_global_alex_dir() -> Option<PathBuf> {
    if let Some(h) = std::env::var_os("ALEX_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(h));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".alex"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_cfg(waves: Vec<WaveConfig>, guard: Vec<&str>, extra_models: Vec<(&str, ModelProvider)>) -> ResolvedConfig {
        let mut models = BTreeMap::new();
        models.insert(
            "builtin_tier1".to_string(),
            ModelSpec {
                provider: ModelProvider::BuiltinTier1,
                base_url: None,
                model: None,
                api_key_env: None,
                arca_secret: None,
                command: None,
                args: vec![],
                timeout_ms: 1000,
                max_tokens: None,
                temperature: None,
                extra_body: BTreeMap::new(),
                label_map: BTreeMap::new(),
                supports_vision: false,
                locality: ModelLocality::Local,
                locale: None,
                user_envelope: UserEnvelope::Neutral,
                user_template: None,
            },
        );
        for (alias, provider) in extra_models {
            models.insert(
                alias.to_string(),
                ModelSpec {
                    provider,
                    base_url: Some("https://llm.example/v1".into()),
                    model: Some("guard-v1".into()),
                    api_key_env: None,
                    arca_secret: None,
                    command: Some("local-ner".into()),
                    args: vec![],
                    timeout_ms: 1000,
                    max_tokens: None,
                    temperature: None,
                    extra_body: BTreeMap::new(),
                    label_map: BTreeMap::new(),
                    supports_vision: false,
                    locality: ModelLocality::Auto,
                    locale: None,
                    user_envelope: UserEnvelope::Neutral,
                    user_template: None,
                },
            );
        }
        ResolvedConfig {
            project_root: PathBuf::from("."),
            dataguard: DataGuardConfig {
                enabled: true,
                guard: guard.into_iter().map(String::from).collect(),
                ..DataGuardConfig::default()
            },
            models: ModelsConfig { models },
            pipeline: PipelineConfig {
                enabled: true,
                fail_closed: true,
                inbound: DirectionWaves { wave: waves },
                outbound: DirectionWaves::default(),
                tool: DirectionWaves::default(),
            },
            block_prompts: BTreeMap::new(),
            rule_cards: BTreeMap::new(),
            guard_packs: Vec::new(),
        }
    }

    fn blk(id: &str, kind: BlockKind, model: &str) -> BlockConfig {
        BlockConfig {
            id: id.into(),
            kind,
            model: Some(model.into()),
            prompt_file: None,
            rules: vec![],
            fail_closed: None,
            threshold: None,
            locale: None,
            user_envelope: None,
            user_template: None,
            questions: Vec::new(),
            enforcement: None,
        }
    }

    #[test]
    fn flags_same_wave_extract_plus_remote_and_clears_when_isolated_to_wave2() {
        let bad = mk_cfg(
            vec![WaveConfig {
                name: "wave1".into(),
                blocks: vec![
                    blk("pii", BlockKind::Extract, "builtin_tier1"),
                    blk("inj", BlockKind::Decide, "remote_guard"),
                ],
            }],
            vec!["cpf", "email"],
            vec![("remote_guard", ModelProvider::OpenaiCompat)],
        );
        let d_bad = bad.privacy_diagnostics();
        assert_eq!(d_bad.errors.len(), 1);
        assert!(d_bad.errors[0].contains("wave1"));
        assert!(d_bad.errors[0].contains("inj"));
        assert!(d_bad.warnings.is_empty());

        let good = mk_cfg(
            vec![
                WaveConfig {
                    name: "wave1".into(),
                    blocks: vec![blk("pii", BlockKind::Extract, "builtin_tier1")],
                },
                WaveConfig {
                    name: "wave2".into(),
                    blocks: vec![blk("inj", BlockKind::Decide, "remote_guard")],
                },
            ],
            vec!["cpf", "email"],
            vec![("remote_guard", ModelProvider::OpenaiCompat)],
        );
        let d_good = good.privacy_diagnostics();
        assert!(d_good.errors.is_empty());
        assert!(d_good.warnings.is_empty());
    }

    #[test]
    fn warns_when_semantic_guard_categories_lack_tier2_extractor() {
        let tier1_only = mk_cfg(
            vec![WaveConfig {
                name: "wave1".into(),
                blocks: vec![blk("pii", BlockKind::Extract, "builtin_tier1")],
            }],
            vec!["cpf", "person_name", "health_condition"],
            vec![],
        );
        let d1 = tier1_only.privacy_diagnostics();
        assert!(d1.errors.is_empty());
        assert_eq!(d1.warnings.len(), 1);
        assert!(d1.warnings[0].contains("person_name"));
        assert!(d1.warnings[0].contains("health_condition"));

        let with_tier2 = mk_cfg(
            vec![WaveConfig {
                name: "wave1".into(),
                blocks: vec![
                    blk("pii_t1", BlockKind::Extract, "builtin_tier1"),
                    blk("pii_t2", BlockKind::Extract, "zelo_local"),
                ],
            }],
            vec!["cpf", "person_name", "health_condition"],
            vec![("zelo_local", ModelProvider::LocalCmd)],
        );
        let d2 = with_tier2.privacy_diagnostics();
        assert!(d2.errors.is_empty());
        assert!(d2.warnings.is_empty());
    }

    #[test]
    fn rejects_reserved_extra_body_keys_and_enforces_wave1_locality() {
        let mut cfg = mk_cfg(
            vec![WaveConfig {
                name: "wave1".into(),
                blocks: vec![
                    blk("pii_t1", BlockKind::Extract, "builtin_tier1"),
                    blk("pii_pub", BlockKind::Extract, "public_guard"),
                ],
            }],
            vec!["cpf", "person_name"],
            vec![("public_guard", ModelProvider::OpenaiCompat)],
        );
        // 1. Public third-party endpoint MUST NOT clear semantic-PII advisory AND warns about public PII egress!
        let d_pub = cfg.privacy_diagnostics();
        assert!(d_pub.errors.is_empty());
        assert_eq!(d_pub.warnings.len(), 2);

        // 2. Pointing to loopback / *.arca.internal OR marking locality="sovereign" clears BOTH warnings!
        cfg.models.models.get_mut("public_guard").unwrap().base_url =
            Some("http://127.0.0.1:8002/v1".into());
        let d_loop = cfg.privacy_diagnostics();
        assert!(d_loop.errors.is_empty());
        assert!(d_loop.warnings.is_empty());

        cfg.models.models.get_mut("public_guard").unwrap().base_url =
            Some("https://llm.automagik.si/v1".into());
        cfg.models.models.get_mut("public_guard").unwrap().locality = ModelLocality::Sovereign;
        let d_sov = cfg.privacy_diagnostics();
        assert!(d_sov.errors.is_empty());
        assert!(d_sov.warnings.is_empty());

        // 3. Reserved key inside extra_body MUST produce a hard validation error!
        cfg.models
            .models
            .get_mut("public_guard")
            .unwrap()
            .extra_body
            .insert("messages".into(), serde_json::json!([]));
        let d_res = cfg.privacy_diagnostics();
        assert_eq!(d_res.errors.len(), 1);
        assert!(d_res.errors[0].contains("messages"));
    }

    #[test]
    fn block_prompts_are_scoped_by_direction_and_block_id() {
        let tmp = std::env::temp_dir().join(format!("alex-cfg-prompts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".alex/prompts/system1")).unwrap();
        fs::write(tmp.join(".alex/prompts/system1/in.md"), "INBOUND PROMPT").unwrap();
        fs::write(tmp.join(".alex/prompts/system1/out.md"), "OUTBOUND PROMPT").unwrap();
        fs::write(tmp.join(".alex/prompts/system1/tool.md"), "TOOL PROMPT").unwrap();
        fs::write(
            tmp.join(".alex/models.toml"),
            r#"
[models.local_m]
provider = "local_cmd"
command = "true"
"#,
        )
        .unwrap();
        fs::write(
            tmp.join(".alex/pipeline.toml"),
            r#"
enabled = true

[[inbound.wave]]
name = "w_in"
[[inbound.wave.blocks]]
id = "shared-guard"
kind = "decide"
model = "local_m"
prompt_file = "in.md"

[[outbound.wave]]
name = "w_out"
[[outbound.wave.blocks]]
id = "shared-guard"
kind = "decide"
model = "local_m"
prompt_file = "out.md"

[[tool.wave]]
name = "w_tool"
[[tool.wave.blocks]]
id = "shared-guard"
kind = "decide"
model = "local_m"
prompt_file = "tool.md"
"#,
        )
        .unwrap();

        let cfg = ResolvedConfig::load(&tmp, None).unwrap();
        assert_eq!(cfg.block_prompt("inbound", "shared-guard"), Some("INBOUND PROMPT"));
        assert_eq!(cfg.block_prompt("outbound", "shared-guard"), Some("OUTBOUND PROMPT"));
        assert_eq!(cfg.block_prompt("tool", "shared-guard"), Some("TOOL PROMPT"));
        let _ = fs::remove_dir_all(&tmp);
    }
}
