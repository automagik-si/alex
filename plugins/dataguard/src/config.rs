//! Zero-ceremony configuration loaders for `.alex/dataguard.toml`, `.alex/models.toml`,
//! `.alex/pipeline.toml`, and `.alex/prompts/system1/*.md` (overlaying `~/.alex/`).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::belt::canonical_category;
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
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            fail_closed: true,
            inbound: DirectionWaves::default(),
            outbound: DirectionWaves::default(),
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
    /// Preloaded prompt markdown contents keyed by block id.
    pub block_prompts: BTreeMap<String, String>,
    /// Preloaded atomic rule cards from `.alex/prompts/system1/cards/*.md` or `.alex/skills/*/SKILL.md`.
    pub rule_cards: BTreeMap<String, String>,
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
        self.dataguard.enabled || self.pipeline.enabled
    }

    pub fn fail_closed(&self) -> bool {
        self.dataguard.fail_closed || self.pipeline.fail_closed
    }

    /// Audit inbound waves for privacy-boundary violations and Tier-1/Tier-2 semantic coverage gaps.
    pub fn privacy_diagnostics(&self) -> PrivacyDiagnostics {
        let mut diag = PrivacyDiagnostics::default();
        if !self.is_active() {
            return diag;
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

        // Check whether semantic unstructured categories are guarded with only Tier-1 regex/check-digits.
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
            let has_tier2_extractor = self.pipeline.inbound.wave.iter().any(|w| {
                w.blocks.iter().any(|b| {
                    if b.kind != BlockKind::Extract {
                        return false;
                    }
                    let Some(alias) = b.model.as_deref() else {
                        return false;
                    };
                    matches!(
                        self.models.models.get(alias).map(|m| m.provider),
                        Some(
                            ModelProvider::LocalCmd
                                | ModelProvider::OpenaiCompat
                                | ModelProvider::D3System1
                        )
                    )
                })
            });
            if !has_tier2_extractor {
                diag.warnings.push(format!(
                    "dataguard.guard includes semantic categories [{}] but inbound waves only run `builtin_tier1` (deterministic regex/check-digits); free-text names/addresses/health conditions will pass unchanged until a local Tier-2 `kind = \"extract\"` model is added to Wave 1",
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
                        }],
                    }],
                },
            };
        }

        // 3. Validate all model aliases & preload prompt files
        let mut block_prompts = BTreeMap::new();
        for wave in pipeline.inbound.wave.iter().chain(pipeline.outbound.wave.iter()) {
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
                    block_prompts.insert(blk.id.clone(), content);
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

        Ok(Self {
            project_root: project_root.to_path_buf(),
            dataguard,
            models,
            pipeline,
            block_prompts,
            rule_cards,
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
            },
            block_prompts: BTreeMap::new(),
            rule_cards: BTreeMap::new(),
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
}
