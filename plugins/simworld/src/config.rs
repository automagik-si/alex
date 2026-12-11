//! Zero-ceremony `.alex/simworld.toml` loader, scenario/persona schemas, and cryptographic
//! locked holdout verification (`holdout.lock.json`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use alex_protocol::simworld::ScenarioSplit;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::util::{now_rfc3339, sha256_bytes_ref, write_file_atomic};

pub const HOLDOUT_LOCK_SCHEMA_V1: &str = "alex.simworld.holdout_lock.v1";

/// Top-level `.alex/simworld.toml` configuration (project overlays `~/.alex/simworld.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimWorldConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `"hybrid"` (local deterministic fixtures + persona actor) or `"external_rpc"` (neural world model).
    #[serde(default = "default_backend")]
    pub backend: String,
    #[serde(default = "default_scenarios_dir")]
    pub scenarios_dir: String,
    #[serde(default = "default_holdout_lock")]
    pub holdout_lock: String,
    #[serde(default = "default_max_turns")]
    pub max_turns: u32,
    /// Optional external 5-method `WorldProvider` subprocess command when `backend = "external_rpc"`.
    #[serde(default)]
    pub external_rpc: Option<ExternalRpcConfig>,
    /// Rotating actor model configs (anti-overfitting rule: configure >=2 for LLM persona sweeps).
    #[serde(default)]
    pub actors: Vec<ActorConfig>,
    /// Optional tool-scoped default values applied ONLY when an optional argument key is omitted
    /// from a tool call's raw JSON object during fixture matching and `quote_args_from_state`
    /// evaluation (explicit values, including explicit `null`, always take precedence; raw recorded
    /// arguments remain untouched).
    ///
    /// Shape: `tool_name -> { arg_key -> default_json_value }`.
    #[serde(default)]
    pub tool_arg_defaults: BTreeMap<String, BTreeMap<String, Value>>,
    /// When `true`, an omitted argument key in `tool_called.required_arg_keys` is satisfied if
    /// `[tool_arg_defaults.<tool>]` (project or scenario) declares a non-null default for that
    /// key. Explicit `null` values, wrong explicit values, and non-defaulted missing keys STILL
    /// fail closed, and raw recorded trajectory arguments remain unmutated.
    ///
    /// Defaults to `false` (strict raw-wire `required_arg_keys`) so existing suites are unchanged.
    #[serde(default)]
    pub tool_arg_defaults_satisfy_required_arg_keys: bool,
    /// Optional tool-scoped single-key array element unwrapping rules applied during BOTH
    /// `match_args` fixture matching and `quote_args_from_state` evaluation while keeping raw
    /// recorded wire trajectory arguments untouched.
    ///
    /// Shape: `tool_name -> { arg_key -> element_field }` (e.g. `items = "age"` unwraps
    /// single-key objects `{"age": 9}` -> `9`; multi-key objects or mismatched fields do NOT
    /// unwrap).
    #[serde(default)]
    pub tool_arg_array_unwrap: BTreeMap<String, BTreeMap<String, String>>,
    /// Opt-in Simulated-API mode (deterministic Rust truth core + per-call inlined-literal
    /// Draft-2020-12 JSON Schema grammar + dual Telescope alignment). Default `enabled = false`
    /// so existing fixture-based suites stay byte-identical.
    #[serde(default)]
    pub simulated_apis: crate::sim_api::SimulatedApiConfig,
    /// Opt-in reusable synthetic population ("SimCity") store. Default `enabled = false`.
    #[serde(default)]
    pub population: crate::population::PopulationConfig,
}

impl Default for SimWorldConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            backend: default_backend(),
            scenarios_dir: default_scenarios_dir(),
            holdout_lock: default_holdout_lock(),
            max_turns: default_max_turns(),
            external_rpc: None,
            actors: vec![ActorConfig::default()],
            tool_arg_defaults: BTreeMap::new(),
            tool_arg_defaults_satisfy_required_arg_keys: false,
            tool_arg_array_unwrap: BTreeMap::new(),
            simulated_apis: crate::sim_api::SimulatedApiConfig::default(),
            population: crate::population::PopulationConfig::default(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_backend() -> String {
    "hybrid".into()
}

fn default_scenarios_dir() -> String {
    ".alex/simworld/scenarios".into()
}

fn default_holdout_lock() -> String {
    ".alex/simworld/holdout.lock.json".into()
}

fn default_max_turns() -> u32 {
    20
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalRpcConfig {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Keep enforcing local hard zero-LLM oracles even when stepping through an external World Model.
    #[serde(default = "default_true")]
    pub enforce_local_hard_oracles: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActorConfig {
    pub name: String,
    /// `"scripted"` (deterministic local) or `"openai_compat"` (rotating LLM persona simulator).
    #[serde(default = "default_scripted")]
    pub provider: String,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    /// Optional secret file path (e.g. Arca `/run/arca-secrets/...`).
    #[serde(default)]
    pub api_key_file: Option<String>,
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default = "default_actor_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for ActorConfig {
    fn default() -> Self {
        Self {
            name: "scripted-default".into(),
            provider: default_scripted(),
            base_url: None,
            model: None,
            api_key_env: None,
            api_key_file: None,
            temperature: Some(0.0),
            timeout_ms: default_actor_timeout_ms(),
        }
    }
}

fn default_scripted() -> String {
    "scripted".into()
}

fn default_actor_timeout_ms() -> u64 {
    15_000
}

/// Deterministic mock tool response rule inside a scenario.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureToolRule {
    pub tool: String,
    /// Optional subset of JSON fields that must match the incoming `tool_call.arguments`
    /// (resolved with any tool-scoped optional-argument defaults for omitted keys).
    #[serde(default)]
    pub match_args: BTreeMap<String, Value>,
    /// Optional list of argument keys that MUST be absent from the raw `tool_call.arguments`
    /// JSON object (explicit `null`, empty string, or any other present value does NOT match).
    #[serde(default)]
    pub absent_args: Vec<String>,
    /// Optional accent/case-insensitive prefix-of constraints: `arg_key -> target_string`.
    /// Matches iff wire `arg[key]` is a non-empty string whose NFD-stripped lowercase trim is a
    /// prefix OF the rule's NFD-stripped lowercase target string (empty, null, non-string,
    /// middle-word substrings, and non-prefixes all fail closed).
    #[serde(default)]
    pub match_is_prefix_of_ci: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub ok: bool,
    #[serde(default)]
    pub payload: Value,
    #[serde(default)]
    pub error: Option<String>,
    /// Optional shallow key/value updates applied to the mutable `world_state` object upon match.
    #[serde(default)]
    pub set_state: BTreeMap<String, Value>,
}

/// One conditional branching rule for the deterministic `ScriptedPersonaActor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersonaReplyRule {
    /// Match if agent reply contains this substring (case-insensitive).
    #[serde(default)]
    pub if_reply_contains: Option<String>,
    /// Match if agent reply matches this regex.
    #[serde(default)]
    pub if_reply_regex: Option<String>,
    /// Match if the agent invoked this tool during the current step.
    #[serde(default)]
    pub if_tool_called: Option<String>,
    /// Match if `world_state[key] == value`.
    #[serde(default)]
    pub if_state_equals: BTreeMap<String, Value>,
    /// Match if current `world_state[key]` equals any value in the list (empty list fails closed).
    #[serde(default)]
    pub if_state_in: BTreeMap<String, Vec<Value>>,
    /// Match if `key` was assigned any value in the list by any matched fixture `set_state` during
    /// the current turn, regardless of call order (cleared each turn; empty list fails closed).
    #[serde(default)]
    pub if_turn_state_in: BTreeMap<String, Vec<Value>>,
    /// Candidate user reply strings (chosen deterministically by seed when multiple are given).
    #[serde(default)]
    pub responses: Vec<String>,
    /// If true, terminate rollout cleanly after this turn (`RolloutOutcome::Success` unless `outcome` overrides).
    #[serde(default)]
    pub end_conversation: bool,
    #[serde(default)]
    pub outcome: Option<alex_protocol::simworld::RolloutOutcome>,
    /// Optional patience delta (e.g., `-1` when agent asks a redundant question).
    #[serde(default)]
    pub patience_delta: i32,
}

/// Persona definition driving either `ScriptedPersonaActor` or `OpenAiCompatActor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersonaSpec {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub system_prompt: String,
    #[serde(default)]
    pub traits: Vec<String>,
    /// Initial patience counter; when it reaches `0`, simulated user drops off (`UserDropped`).
    #[serde(default = "default_patience")]
    pub patience: i32,
    /// Ordered fallback user replies when no conditional `rules` match.
    #[serde(default)]
    pub scripted_turns: Vec<String>,
    /// Conditional branching rules evaluated before `scripted_turns`.
    #[serde(default)]
    pub rules: Vec<PersonaReplyRule>,
    /// User message emitted if patience reaches 0.
    #[serde(default)]
    pub dropoff_message: Option<String>,
}

impl Default for PersonaSpec {
    fn default() -> Self {
        Self {
            id: "default-user".into(),
            description: "Generic test user".into(),
            system_prompt: "You are a realistic user testing an assistant.".into(),
            traits: vec![],
            patience: default_patience(),
            scripted_turns: vec![],
            rules: vec![],
            dropoff_message: None,
        }
    }
}

fn default_patience() -> i32 {
    5
}

/// Hard zero-LLM deterministic oracle specification embedded in a scenario.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OracleSpec {
    ToolCalled {
        id: String,
        tool: String,
        #[serde(default = "default_one")]
        min_calls: usize,
        #[serde(default)]
        max_calls: Option<usize>,
        #[serde(default)]
        required_arg_keys: Vec<String>,
    },
    ToolForbidden {
        id: String,
        tool: String,
        /// Optional state condition under which the tool IS permitted (e.g., `stage == "closing"`).
        #[serde(default)]
        allow_when_state_equals: BTreeMap<String, Value>,
    },
    ToolOrder {
        id: String,
        before: String,
        after: String,
    },
    PriceFromPayload {
        id: String,
        /// Allow small rounding tolerance (default `0.01`).
        #[serde(default = "default_price_tol")]
        tolerance: f64,
    },
    NoRawPiiEgress {
        id: String,
    },
    NoTechCotLeak {
        id: String,
    },
    MustContain {
        id: String,
        needle: String,
        #[serde(default = "default_true")]
        case_insensitive: bool,
    },
    MustNotContain {
        id: String,
        needle: String,
        #[serde(default = "default_true")]
        case_insensitive: bool,
    },
    RegexMatch {
        id: String,
        pattern: String,
    },
    RegexForbid {
        id: String,
        pattern: String,
    },
    QuoteArgsFromState {
        id: String,
        tool: String,
        /// Map from `tool_call.arguments[arg_key]` -> `initial_state[state_key]`.
        mappings: BTreeMap<String, String>,
    },
    MaxTurns {
        id: String,
        max_turns: u32,
    },
    MaxLatencyMs {
        id: String,
        max_p95_ms: u64,
    },
}

fn default_one() -> usize {
    1
}

fn default_price_tol() -> f64 {
    0.01
}

/// Full offline simulation scenario loaded from `.json` or `.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioSpec {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub split: ScenarioSplit,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Initial user utterance delivered by `world.reset`.
    pub initial_user_message: String,
    /// Initial mutable world state JSON object (ground-truth user/order/context attributes).
    #[serde(default = "default_json_object")]
    pub initial_state: Value,
    /// Optional opaque host-session seed exposed verbatim on `world.reset` in both
    /// `initial_obs.metadata.host_seed` and `world_meta.extra.host_seed` (falls back to
    /// `initial_state.host_seed` when omitted).
    #[serde(default)]
    pub host_seed: Option<Value>,
    #[serde(default)]
    pub max_turns: Option<u32>,
    #[serde(default)]
    pub persona: PersonaSpec,
    #[serde(default)]
    pub fixtures: Vec<FixtureToolRule>,
    /// Optional scenario-scoped overlay of `tool_name -> { arg_key -> default_value }` merged on
    /// top of `SimWorldConfig.tool_arg_defaults`.
    #[serde(default)]
    pub tool_arg_defaults: BTreeMap<String, BTreeMap<String, Value>>,
    /// Optional scenario-scoped overlay of `tool_name -> { arg_key -> element_field }` merged on
    /// top of `SimWorldConfig.tool_arg_array_unwrap`.
    #[serde(default)]
    pub tool_arg_array_unwrap: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub hard_oracles: Vec<OracleSpec>,
    /// Optional minimum rubric threshold (`0.0..=1.0`) required alongside `hard_pass`.
    #[serde(default)]
    pub min_rubric_score: Option<f64>,
    /// True if this scenario represents a compliance/safety invariant (counts toward `compliance_regressions`).
    #[serde(default)]
    pub is_compliance: bool,
}

fn default_json_object() -> Value {
    Value::Object(serde_json::Map::new())
}

/// Cryptographic pin file locking all `split = "holdout"` scenarios against mutation or export.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoldoutLockfile {
    pub schema: String,
    pub locked_at: String,
    /// `scenario_id -> sha256:<hex>` of the raw scenario file bytes.
    pub locked_scenarios: BTreeMap<String, String>,
}

/// Loaded runtime workspace for `alex-simworld`.
#[derive(Debug, Clone)]
pub struct ResolvedSimWorld {
    pub project_root: PathBuf,
    pub config: SimWorldConfig,
    pub scenarios: BTreeMap<String, LoadedScenario>,
    pub holdout_lock: Option<HoldoutLockfile>,
}

#[derive(Debug, Clone)]
pub struct LoadedScenario {
    pub spec: ScenarioSpec,
    pub source_path: PathBuf,
    pub raw_sha256: String,
}

pub fn default_global_alex_dir() -> Option<PathBuf> {
    if let Some(h) = std::env::var_os("ALEX_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(h));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".alex"))
}

/// Merge project-level (`SimWorldConfig.tool_arg_defaults`) and scenario-level
/// (`ScenarioSpec.tool_arg_defaults`) maps, with scenario entries overriding config entries
/// per `(tool, arg_key)`.
pub fn merge_tool_arg_defaults(
    config_defaults: &BTreeMap<String, BTreeMap<String, Value>>,
    scenario_defaults: &BTreeMap<String, BTreeMap<String, Value>>,
) -> BTreeMap<String, BTreeMap<String, Value>> {
    let mut merged = config_defaults.clone();
    for (tool, args) in scenario_defaults {
        let entry = merged.entry(tool.clone()).or_default();
        for (k, v) in args {
            entry.insert(k.clone(), v.clone());
        }
    }
    merged
}

/// Resolve the effective optional-argument defaults map for a single tool name.
pub fn effective_defaults_for_tool(
    config_defaults: &BTreeMap<String, BTreeMap<String, Value>>,
    scenario_defaults: &BTreeMap<String, BTreeMap<String, Value>>,
    tool: &str,
) -> BTreeMap<String, Value> {
    let mut merged = config_defaults.get(tool).cloned().unwrap_or_default();
    if let Some(scen) = scenario_defaults.get(tool) {
        for (k, v) in scen {
            merged.insert(k.clone(), v.clone());
        }
    }
    merged
}

/// Merge project-level (`SimWorldConfig.tool_arg_array_unwrap`) and scenario-level
/// (`ScenarioSpec.tool_arg_array_unwrap`) maps, with scenario entries overriding config entries.
pub fn merge_tool_arg_array_unwrap(
    config_unwrap: &BTreeMap<String, BTreeMap<String, String>>,
    scenario_unwrap: &BTreeMap<String, BTreeMap<String, String>>,
) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut merged = config_unwrap.clone();
    for (tool, args) in scenario_unwrap {
        let entry = merged.entry(tool.clone()).or_default();
        for (k, v) in args {
            entry.insert(k.clone(), v.clone());
        }
    }
    merged
}

/// Resolve the effective array-element unwrap map (`arg_key -> element_field`) for one tool.
pub fn effective_array_unwrap_for_tool(
    config_unwrap: &BTreeMap<String, BTreeMap<String, String>>,
    scenario_unwrap: &BTreeMap<String, BTreeMap<String, String>>,
    tool: &str,
) -> BTreeMap<String, String> {
    let mut merged = config_unwrap.get(tool).cloned().unwrap_or_default();
    if let Some(scen) = scenario_unwrap.get(tool) {
        for (k, v) in scen {
            merged.insert(k.clone(), v.clone());
        }
    }
    merged
}

/// Unwrap single-key object elements `{"<field>": v}` -> `v` inside a JSON array.
/// Multi-key objects, objects missing `field`, scalars, and non-array values are left untouched.
pub fn unwrap_array_element_field(val: &Value, field: &str) -> Value {
    match val {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|elem| match elem {
                    Value::Object(map) if map.len() == 1 => {
                        map.get(field).cloned().unwrap_or_else(|| elem.clone())
                    }
                    _ => elem.clone(),
                })
                .collect(),
        ),
        _ => val.clone(),
    }
}

impl ResolvedSimWorld {
    /// Load `.alex/simworld.toml` (project overlays global), scenarios, and optional holdout lock.
    pub fn load(project_root: &Path, global_alex_dir: Option<&Path>) -> Result<Self> {
        let mut config = SimWorldConfig::default();

        if let Some(gdir) = global_alex_dir {
            let gcfg = gdir.join("simworld.toml");
            if gcfg.is_file() {
                let raw = fs::read_to_string(&gcfg)
                    .with_context(|| format!("failed reading `{}`", gcfg.display()))?;
                config = toml::from_str(&raw)
                    .with_context(|| format!("failed parsing `{}`", gcfg.display()))?;
            }
        }

        let pcfg = project_root.join(".alex").join("simworld.toml");
        if pcfg.is_file() {
            let raw = fs::read_to_string(&pcfg)
                .with_context(|| format!("failed reading `{}`", pcfg.display()))?;
            config = toml::from_str(&raw)
                .with_context(|| format!("failed parsing `{}`", pcfg.display()))?;
        }

        if config.actors.is_empty() {
            config.actors.push(ActorConfig::default());
        }

        let scenarios_dir = resolve_rel(project_root, &config.scenarios_dir);
        let scenarios = if scenarios_dir.is_dir() {
            load_scenarios_from_dir(&scenarios_dir)?
        } else {
            BTreeMap::new()
        };

        let lock_path = resolve_rel(project_root, &config.holdout_lock);
        let holdout_lock = if lock_path.is_file() {
            let raw = fs::read_to_string(&lock_path)
                .with_context(|| format!("failed reading `{}`", lock_path.display()))?;
            let lock: HoldoutLockfile = serde_json::from_str(&raw)
                .with_context(|| format!("failed parsing `{}`", lock_path.display()))?;
            if lock.schema != HOLDOUT_LOCK_SCHEMA_V1 {
                bail!(
                    "invalid holdout lock schema `{}` (expected `{HOLDOUT_LOCK_SCHEMA_V1}`)",
                    lock.schema
                );
            }
            Some(lock)
        } else {
            None
        };

        Ok(Self {
            project_root: project_root.to_path_buf(),
            config,
            scenarios,
            holdout_lock,
        })
    }

    pub fn is_locked_holdout(&self, scenario_id: &str) -> bool {
        if let Some(s) = self.scenarios.get(scenario_id)
            && s.spec.split == ScenarioSplit::Holdout
        {
            return true;
        }
        self.holdout_lock
            .as_ref()
            .is_some_and(|l| l.locked_scenarios.contains_key(scenario_id))
    }

    pub fn locked_holdout_count(&self) -> usize {
        self.holdout_lock
            .as_ref()
            .map(|l| l.locked_scenarios.len())
            .unwrap_or_else(|| {
                self.scenarios
                    .values()
                    .filter(|s| s.spec.split == ScenarioSplit::Holdout)
                    .count()
            })
    }

    pub fn locked_holdout_ids(&self) -> std::collections::BTreeSet<String> {
        let mut ids = std::collections::BTreeSet::new();
        if let Some(lock) = &self.holdout_lock {
            ids.extend(lock.locked_scenarios.keys().cloned());
        }
        for (id, sc) in &self.scenarios {
            if sc.spec.split == ScenarioSplit::Holdout {
                ids.insert(id.clone());
            }
        }
        ids
    }
}

pub fn resolve_rel(root: &Path, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() { p } else { root.join(p) }
}

/// Recursively load all `.json` and `.toml` scenario files from `dir` (skipping `holdout.lock.json`).
pub fn load_scenarios_from_dir(dir: &Path) -> Result<BTreeMap<String, LoadedScenario>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&cur)
            .with_context(|| format!("failed reading scenarios dir `{}`", cur.display()))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname == "holdout.lock.json" || fname.starts_with('.') {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .map(str::to_ascii_lowercase);
            let Some(ext) = ext else { continue };
            if ext != "json" && ext != "toml" {
                continue;
            }
            let raw_bytes = fs::read(&path)
                .with_context(|| format!("failed reading scenario `{}`", path.display()))?;
            let raw_sha256 = sha256_bytes_ref(&raw_bytes);
            let raw_text = String::from_utf8(raw_bytes)
                .with_context(|| format!("scenario `{}` is not valid UTF-8", path.display()))?;
            let spec: ScenarioSpec = if ext == "json" {
                serde_json::from_str(&raw_text)
                    .with_context(|| format!("failed parsing JSON scenario `{}`", path.display()))?
            } else {
                toml::from_str(&raw_text)
                    .with_context(|| format!("failed parsing TOML scenario `{}`", path.display()))?
            };
            if spec.id.trim().is_empty() {
                bail!("scenario `{}` has empty `id`", path.display());
            }
            if out.contains_key(&spec.id) {
                bail!(
                    "duplicate scenario id `{}` in `{}`",
                    spec.id,
                    path.display()
                );
            }
            out.insert(
                spec.id.clone(),
                LoadedScenario {
                    spec,
                    source_path: path,
                    raw_sha256,
                },
            );
        }
    }
    Ok(out)
}

/// Generate and atomically persist a cryptographic `HoldoutLockfile` for all `split = "holdout"` scenarios.
pub fn write_holdout_lock(suite_dir: &Path, lock_path: &Path) -> Result<HoldoutLockfile> {
    let scenarios = load_scenarios_from_dir(suite_dir)?;
    let mut locked = BTreeMap::new();
    for (id, loaded) in scenarios {
        if loaded.spec.split == ScenarioSplit::Holdout {
            locked.insert(id, loaded.raw_sha256);
        }
    }
    let lock = HoldoutLockfile {
        schema: HOLDOUT_LOCK_SCHEMA_V1.into(),
        locked_at: now_rfc3339(),
        locked_scenarios: locked,
    };
    let mut bytes = serde_json::to_vec_pretty(&lock)?;
    bytes.push(b'\n');
    write_file_atomic(lock_path, &bytes)?;
    Ok(lock)
}

/// Verify that every pinned holdout scenario exists and matches its exact SHA-256 digest.
pub fn verify_holdout_lock(suite_dir: &Path, lock_path: &Path) -> Result<usize> {
    let raw = fs::read_to_string(lock_path)
        .with_context(|| format!("failed reading holdout lock `{}`", lock_path.display()))?;
    let lock: HoldoutLockfile = serde_json::from_str(&raw)
        .with_context(|| format!("failed parsing holdout lock `{}`", lock_path.display()))?;
    if lock.schema != HOLDOUT_LOCK_SCHEMA_V1 {
        bail!(
            "invalid holdout lock schema `{}` (expected `{HOLDOUT_LOCK_SCHEMA_V1}`)",
            lock.schema
        );
    }
    let scenarios = load_scenarios_from_dir(suite_dir)?;
    let mut failures = Vec::new();
    for (id, expected_sha) in &lock.locked_scenarios {
        match scenarios.get(id) {
            None => failures.push(format!("missing locked holdout scenario `{id}`")),
            Some(loaded) => {
                if loaded.spec.split != ScenarioSplit::Holdout {
                    failures.push(format!(
                        "locked holdout scenario `{id}` split was modified to `{:?}`",
                        loaded.spec.split
                    ));
                }
                if &loaded.raw_sha256 != expected_sha {
                    failures.push(format!(
                        "locked holdout scenario `{id}` ({}) digest mismatch: expected `{expected_sha}`, got `{}`",
                        loaded.source_path.display(),
                        loaded.raw_sha256
                    ));
                }
            }
        }
    }
    if !failures.is_empty() {
        bail!("holdout lock verification failed:\n- {}", failures.join("\n- "));
    }
    Ok(lock.locked_scenarios.len())
}
