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

impl ResolvedConfig {
    pub fn is_active(&self) -> bool {
        self.dataguard.enabled || self.pipeline.enabled
    }

    pub fn fail_closed(&self) -> bool {
        self.dataguard.fail_closed || self.pipeline.fail_closed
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
