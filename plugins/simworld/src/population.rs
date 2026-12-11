//! Reusable, seeded, versioned Synthetic Population ("SimCity") for SimWorld:
//! - Synthesizes persistent fake citizens strictly from **aggregate probability distributions**
//!   (with k-anonymity cell suppression `count < k_min`, default `20`).
//! - Never copies real individuals 1:1; enforces clean-room zero-PII verification (RFC 2606
//!   `.invalid` emails, reserved `000.xxx.xxx-cc` checksum-valid Mod-11 synthetic tax IDs,
//!   optional SHA-256 real-ID denylist check) and cryptographic `population.lock.json` pinning.
//! - Keeps immutable Citizen DNA separate from mutable per-episode history (`citizen_history.jsonl`).
//! - Hydrates both `SimWorldEngine` personas and `SimulatedApiRuntime` (`EpisodeApiState`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::sim_api_schema::{
    assert_zero_pii_bundle, assert_zero_pii_json_stream, assert_zero_pii_raw_text,
};
use crate::util::{SplitMix64, now_rfc3339, write_file_atomic};

pub const POPULATION_SCHEMA_V1: &str = "alex.simworld.population.v1";
pub const POPULATION_LOCK_SCHEMA_V1: &str = "alex.simworld.population_lock.v1";
pub const POPULATION_DIST_SCHEMA_V1: &str = "alex.simworld.distribution_spec.v1";
pub const DEFAULT_K_ANONYMITY_MIN: u64 = 20;

/// Opt-in `[population]` section in `.alex/simworld.toml` (default `enabled = false`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PopulationConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Directory containing `citizens.v1.jsonl` and `population.lock.json`.
    #[serde(default)]
    pub population_dir: Option<String>,
    /// Optional frozen `population_sha256` asserted on load (fail-closed).
    #[serde(default)]
    pub expected_population_sha256: Option<String>,
    /// Optional mutable `citizen_history.jsonl` path for multi-episode persistence.
    #[serde(default)]
    pub history_path: Option<String>,
    /// Enforce clean-room zero-PII verification on load (default `true`).
    #[serde(default = "default_true")]
    pub require_zero_pii: bool,
}

impl Default for PopulationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            population_dir: None,
            expected_population_sha256: None,
            history_path: None,
            require_zero_pii: true,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PopulationSplit {
    Train,
    Eval,
    Holdout,
}

impl PopulationSplit {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Train => "train",
            Self::Eval => "eval",
            Self::Holdout => "holdout",
        }
    }
}

/// Weighted categorical bucket used inside an aggregate `DistributionSpec`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeightedBucket {
    pub value: String,
    /// Aggregate count (if `raw_count < k_anonymity_min`, bucket is suppressed when `enforce_k_anonymity = true`).
    pub count: u64,
}

/// Geographic district entry (derived from public coverage areas + aggregate regional weights).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistrictSpec {
    pub region: String,
    pub city: String,
    #[serde(default)]
    pub neighborhoods: Vec<String>,
    pub branch_id: String,
    /// 5-digit synthetic postal prefix (e.g. `"01310"` -> `"01310-000"`).
    #[serde(default = "default_postal_prefix")]
    pub postal_prefix: String,
    /// Aggregate weight/count for sampling citizens in this district.
    pub count: u64,
}

fn default_postal_prefix() -> String {
    "00000".into()
}

/// Age-band probability bucket (`[min_age, max_age]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgeBandBucket {
    pub label: String,
    pub min_age: u32,
    pub max_age: u32,
    pub count: u64,
}

/// Channel & behavioral aggregate statistics (zero individual rows).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelAggregateStats {
    #[serde(default = "default_burst_rate")]
    pub burst_rate: f64,
    #[serde(default = "default_audio_rate")]
    pub audio_rate: f64,
    #[serde(default = "default_image_rate")]
    pub image_rate: f64,
    #[serde(default = "default_doc_rate")]
    pub doc_rate: f64,
    #[serde(default = "default_gt2h_rate")]
    pub reactivation_gt2h_rate: f64,
    #[serde(default = "default_gt24h_rate")]
    pub reactivation_gt24h_rate: f64,
    #[serde(default = "default_latency_p50")]
    pub reply_latency_p50_sec: f64,
}

impl Default for ChannelAggregateStats {
    fn default() -> Self {
        Self {
            burst_rate: default_burst_rate(),
            audio_rate: default_audio_rate(),
            image_rate: default_image_rate(),
            doc_rate: default_doc_rate(),
            reactivation_gt2h_rate: default_gt2h_rate(),
            reactivation_gt24h_rate: default_gt24h_rate(),
            reply_latency_p50_sec: default_latency_p50(),
        }
    }
}

fn default_burst_rate() -> f64 {
    0.1226
}
fn default_audio_rate() -> f64 {
    0.0074
}
fn default_image_rate() -> f64 {
    0.0020
}
fn default_doc_rate() -> f64 {
    0.00035
}
fn default_gt2h_rate() -> f64 {
    0.28
}
fn default_gt24h_rate() -> f64 {
    0.186
}
fn default_latency_p50() -> f64 {
    17.0
}

/// Edge-flag prevalence rate in `[0.0, 1.0]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeFlagRate {
    pub flag: String,
    pub rate: f64,
}

/// Customer-neutral aggregate distribution specification (strictly aggregate counts, zero PII).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistributionSpec {
    #[serde(default = "default_dist_schema")]
    pub schema: String,
    #[serde(default)]
    pub source_label: String,
    /// Minimum aggregate count required per bucket (`< k_anonymity_min` is suppressed!).
    #[serde(default = "default_k_min")]
    pub k_anonymity_min: u64,
    pub districts: Vec<DistrictSpec>,
    pub age_bands: Vec<AgeBandBucket>,
    pub household_shapes: Vec<WeightedBucket>,
    pub income_bands: Vec<WeightedBucket>,
    pub current_plans: Vec<WeightedBucket>,
    pub plan_preferences: Vec<WeightedBucket>,
    pub buyer_archetypes: Vec<WeightedBucket>,
    pub objections: Vec<WeightedBucket>,
    #[serde(default)]
    pub health_declarations: Vec<WeightedBucket>,
    #[serde(default)]
    pub edge_flag_rates: Vec<EdgeFlagRate>,
    #[serde(default)]
    pub channel_stats: ChannelAggregateStats,
    /// Public frequency first-name pool (e.g. public census table; never customer names).
    #[serde(default)]
    pub first_names: Vec<String>,
    /// Public frequency last-name pool.
    #[serde(default)]
    pub last_names: Vec<String>,
}

fn default_dist_schema() -> String {
    POPULATION_DIST_SCHEMA_V1.into()
}
fn default_k_min() -> u64 {
    DEFAULT_K_ANONYMITY_MIN
}

impl DistributionSpec {
    pub fn load(path: &Path) -> Result<(Self, String)> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading distribution spec {}", path.display()))?;
        // Pre-deserialization clean-room scan so unknown/overwritten JSON fields can never hide PII.
        assert_zero_pii_raw_text(&raw)?;
        assert_zero_pii_json_stream(&raw)?;
        let spec: Self = serde_json::from_str(&raw)
            .with_context(|| format!("parsing distribution spec {}", path.display()))?;
        let val = serde_json::to_value(&spec)?;
        assert_zero_pii_bundle(&val)?;
        let sha = sha256_prefixed(raw.as_bytes());
        Ok((spec, sha))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CitizenDependent {
    pub full_name: String,
    pub relation: String,
    pub birth_date: String,
    pub age: u32,
    pub tax_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CitizenTemperament {
    pub patience: i32,
    pub skepticism: f64,
    pub verbosity: String,
    pub typo_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CitizenChannelHabits {
    pub burst_prob: f64,
    pub audio_prob: f64,
    pub image_prob: f64,
    pub doc_prob: f64,
    pub reactivation_gt2h_prob: f64,
    pub reactivation_gt24h_prob: f64,
    pub reply_latency_p50_sec: f64,
}

/// Immutable synthetic citizen DNA (`alex.simworld.population.v1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CitizenRecord {
    pub schema: String,
    pub citizen_id: String,
    pub split: PopulationSplit,
    pub full_name: String,
    /// Checksum-valid Mod-11 synthetic tax ID with reserved `000.` prefix (zero real collision).
    pub tax_id: String,
    /// RFC-2606 synthetic email (`*.simworld.invalid`).
    pub email: String,
    /// Reserved synthetic phone (`+55 00 90000-XXXX`).
    pub phone: String,
    pub birth_date: String,
    pub age: u32,
    pub age_band: String,
    pub region: String,
    pub city: String,
    pub neighborhood: String,
    pub branch_id: String,
    pub postal_code: String,
    pub household_shape: String,
    pub dependents: Vec<CitizenDependent>,
    pub income_band: String,
    pub monthly_budget_minor: i64,
    pub current_plan: String,
    pub plan_preference: String,
    pub health_declarations: Vec<String>,
    pub edge_flags: Vec<String>,
    pub buyer_archetype: String,
    pub temperament: CitizenTemperament,
    pub objections: Vec<String>,
    pub channel_habits: CitizenChannelHabits,
}

/// Cryptographic lockfile freezing a generated synthetic population + sealed holdout IDs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PopulationLockfile {
    pub schema: String,
    pub generated_at: String,
    pub source_label: String,
    pub seed: u64,
    pub size: usize,
    pub k_anonymity_min: u64,
    pub suppressed_buckets: usize,
    pub distribution_sha256: String,
    pub population_sha256: String,
    pub zero_pii_verified: bool,
    pub split_counts: BTreeMap<String, usize>,
    /// `citizen_id -> sha256:<hex>` of canonical citizen JSON for sealed holdout citizens.
    pub sealed_holdout_ids: BTreeMap<String, String>,
}

/// Quote record stored inside a citizen's persistent episode history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CitizenQuoteRecord {
    pub control_id: String,
    pub plan_name: String,
    pub price_minor: i64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CitizenTranscriptLine {
    pub role: String,
    pub text: String,
}

/// Mutable per-episode history record appended to `citizen_history.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CitizenHistoryEntry {
    pub episode_id: String,
    pub citizen_id: String,
    pub scenario_id: String,
    pub gen_id: String,
    pub timestamp: String,
    pub turns: u32,
    pub outcome: String,
    pub hard_pass: bool,
    #[serde(default)]
    pub quotes: Vec<CitizenQuoteRecord>,
    #[serde(default)]
    pub tool_calls: Vec<String>,
    #[serde(default)]
    pub objections_raised: Vec<String>,
    #[serde(default)]
    pub transcript_preview: Vec<CitizenTranscriptLine>,
}

/// Declarative citizen selector used by scenarios and City View API filtering.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CitizenQuery {
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub age_band: Option<String>,
    #[serde(default)]
    pub age_min: Option<u32>,
    #[serde(default)]
    pub age_max: Option<u32>,
    #[serde(default)]
    pub household_shape: Option<String>,
    #[serde(default)]
    pub current_plan: Option<String>,
    #[serde(default)]
    pub buyer_archetype: Option<String>,
    #[serde(default)]
    pub edge_flag: Option<String>,
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub split: Option<String>,
    #[serde(default)]
    pub search: Option<String>,
}

/// Generate a deterministic synthetic population (`N` citizens) strictly from aggregate
/// distributions, applying k-anonymity suppression (`count < k_anonymity_min`), checking optional
/// hashed real-ID denylist, and verifying zero-PII clean-room invariants before writing files.
#[allow(clippy::too_many_arguments)]
pub fn generate_population_to_dir(
    dist: &DistributionSpec,
    dist_sha256: &str,
    out_dir: &Path,
    size: usize,
    seed: u64,
    train_pct: u32,
    eval_pct: u32,
    deny_hashes: &BTreeSet<String>,
) -> Result<(PopulationLockfile, Vec<CitizenRecord>)> {
    if size == 0 {
        bail!("population size must be >= 1");
    }
    let split_sum = train_pct
        .checked_add(eval_pct)
        .ok_or_else(|| anyhow!("train_pct ({train_pct}) + eval_pct ({eval_pct}) overflow"))?;
    if split_sum > 100 {
        bail!("train_pct ({train_pct}) + eval_pct ({eval_pct}) must be <= 100");
    }
    if dist.k_anonymity_min < DEFAULT_K_ANONYMITY_MIN {
        bail!(
            "k_anonymity_min ({}) is below the mandatory clean-room floor of {DEFAULT_K_ANONYMITY_MIN}",
            dist.k_anonymity_min
        );
    }
    let k_min = dist.k_anonymity_min;

    for ab in &dist.age_bands {
        if ab.min_age > ab.max_age {
            bail!(
                "invalid age_band `{}`: min_age ({}) > max_age ({})",
                ab.label,
                ab.min_age,
                ab.max_age
            );
        }
    }
    validate_channel_stats(&dist.channel_stats)?;

    // Apply k-anonymity suppression across all aggregate buckets.
    let mut suppressed = 0usize;
    let districts = filter_k_anon_districts(&dist.districts, k_min, &mut suppressed);
    if districts.is_empty() {
        bail!("no districts survived k-anonymity suppression (k_min={k_min})");
    }
    let age_bands = filter_k_anon_ages(&dist.age_bands, k_min, &mut suppressed);
    if age_bands.is_empty() {
        bail!("no age_bands survived k-anonymity suppression (k_min={k_min})");
    }
    let households = filter_k_anon(&dist.household_shapes, k_min, &mut suppressed);
    let incomes = filter_k_anon(&dist.income_bands, k_min, &mut suppressed);
    let cur_plans = filter_k_anon(&dist.current_plans, k_min, &mut suppressed);
    let plan_prefs = filter_k_anon(&dist.plan_preferences, k_min, &mut suppressed);
    let archetypes = filter_k_anon(&dist.buyer_archetypes, k_min, &mut suppressed);
    let objections_pool = filter_k_anon(&dist.objections, k_min, &mut suppressed);
    let health_pool = filter_k_anon(&dist.health_declarations, k_min, &mut suppressed);

    if households.is_empty()
        || incomes.is_empty()
        || cur_plans.is_empty()
        || plan_prefs.is_empty()
        || archetypes.is_empty()
        || objections_pool.is_empty()
    {
        bail!("one or more required distribution tables became empty after k-anonymity suppression (k_min={k_min})");
    }

    for ef in &dist.edge_flag_rates {
        if !ef.rate.is_finite() || !(0.0..=1.0).contains(&ef.rate) {
            bail!("invalid edge_flag rate {} for `{}`", ef.rate, ef.flag);
        }
    }

    let first_names: Vec<&str> = if dist.first_names.is_empty() {
        DEFAULT_FIRST_NAMES.to_vec()
    } else {
        dist.first_names.iter().map(String::as_str).collect()
    };
    let last_names: Vec<&str> = if dist.last_names.is_empty() {
        DEFAULT_LAST_NAMES.to_vec()
    } else {
        dist.last_names.iter().map(String::as_str).collect()
    };

    let train_cutoff = ((size as u64) * (train_pct as u64) / 100) as usize;
    let eval_cutoff = train_cutoff + ((size as u64) * (eval_pct as u64) / 100) as usize;

    // Deterministic shuffled split assignment so strata are balanced across train/eval/holdout.
    let mut order: Vec<usize> = (0..size).collect();
    let mut shuf_rng = SplitMix64::new(seed ^ 0x517c_c1b7_2722_0a95);
    for i in (1..order.len()).rev() {
        let j = shuf_rng.next_usize(i + 1);
        order.swap(i, j);
    }
    let mut split_by_idx = vec![PopulationSplit::Holdout; size];
    for (rank, &idx) in order.iter().enumerate() {
        split_by_idx[idx] = if rank < train_cutoff {
            PopulationSplit::Train
        } else if rank < eval_cutoff {
            PopulationSplit::Eval
        } else {
            PopulationSplit::Holdout
        };
    }

    let mut citizens = Vec::with_capacity(size);
    let mut split_counts: BTreeMap<String, usize> = BTreeMap::from([
        ("train".into(), 0),
        ("eval".into(), 0),
        ("holdout".into(), 0),
    ]);
    let mut sealed_holdout_ids = BTreeMap::new();
    let mut jsonl_buf = String::new();

    for idx in 0..size {
        let mut rng = seeded_citizen_rng(seed, idx as u64);
        let citizen_id = format!("cit-{:05}", idx + 1);
        let split = split_by_idx[idx];
        *split_counts.entry(split.as_str().into()).or_default() += 1;

        let first = first_names[rng.next_usize(first_names.len())];
        let last1 = last_names[rng.next_usize(last_names.len())];
        let last2 = last_names[rng.next_usize(last_names.len())];
        let full_name = if last1 == last2 {
            format!("{first} {last1}")
        } else {
            format!("{first} {last1} {last2}")
        };

        let tax_id = generate_unique_non_denied_cpf(&mut rng, deny_hashes)?;
        let email = format!("cit{:05}@citizens.simworld.invalid", idx + 1);
        let phone = format!("+55 00 90000-{:04}", (idx + 1) % 10_000);

        let ab = sample_weighted(&age_bands, |b| b.count, &mut rng);
        let span = (ab.max_age - ab.min_age) as u64 + 1;
        let age = ab.min_age + (rng.next_u64() % span) as u32;
        let birth_year = 2026u32.saturating_sub(age).clamp(1925, 2026);
        let birth_month = (rng.next_u64() % 12) + 1;
        let birth_day = (rng.next_u64() % 28) + 1;
        let birth_date = format!("{birth_year:04}-{birth_month:02}-{birth_day:02}");

        let dist_pick = sample_weighted(&districts, |d| d.count, &mut rng);
        let neighborhood = if dist_pick.neighborhoods.is_empty() {
            "Centro".to_string()
        } else {
            dist_pick.neighborhoods[rng.next_usize(dist_pick.neighborhoods.len())].clone()
        };
        let cep_suffix = rng.next_u64() % 1000;
        let postal_code = format!("{}-{cep_suffix:03}", dist_pick.postal_prefix);

        let household_shape = sample_weighted(&households, |b| b.count, &mut rng).value.clone();
        let dependents = synthesize_dependents(
            &household_shape,
            age,
            last1,
            &first_names,
            deny_hashes,
            &mut rng,
        )?;

        let income_band = sample_weighted(&incomes, |b| b.count, &mut rng).value.clone();
        let monthly_budget_minor = budget_for_income_band(&income_band, &mut rng);
        let current_plan = sample_weighted(&cur_plans, |b| b.count, &mut rng).value.clone();
        let plan_preference = sample_weighted(&plan_prefs, |b| b.count, &mut rng).value.clone();
        let buyer_archetype = sample_weighted(&archetypes, |b| b.count, &mut rng).value.clone();

        // Sample 1-3 distinct objections weighted by empirical frequency.
        let obj_n = 1 + rng.next_usize(3);
        let mut objections = Vec::new();
        for _ in 0..obj_n {
            let pick = sample_weighted(&objections_pool, |b| b.count, &mut rng).value.clone();
            if !objections.contains(&pick) {
                objections.push(pick);
            }
        }

        let mut health_declarations = Vec::new();
        if !health_pool.is_empty() && next_unit_f64(&mut rng) < 0.22 {
            let h = sample_weighted(&health_pool, |b| b.count, &mut rng).value.clone();
            if h != "none" {
                health_declarations.push(h);
            }
        }

        let mut edge_flags = Vec::new();
        for ef in &dist.edge_flag_rates {
            if next_unit_f64(&mut rng) < ef.rate {
                edge_flags.push(ef.flag.clone());
            }
        }

        let patience = match buyer_archetype.as_str() {
            "time_sensitive" => 3 + (rng.next_usize(2) as i32),
            "price_sensitive" | "comparison_shopper" => 5 + (rng.next_usize(3) as i32),
            _ => 4 + (rng.next_usize(4) as i32),
        };
        let skepticism = (0.15 + next_unit_f64(&mut rng) * 0.70).clamp(0.0, 1.0);
        let verbosity = match rng.next_usize(3) {
            0 => "terse",
            1 => "balanced",
            _ => "detailed",
        }
        .to_string();
        let typo_rate = (next_unit_f64(&mut rng) * 0.12 * 1000.0).round() / 1000.0;

        let cs = &dist.channel_stats;
        let jitter = |base: f64, r: &mut SplitMix64| -> f64 {
            let f = 0.65 + next_unit_f64(r) * 0.70;
            ((base * f).clamp(0.0, 1.0) * 10_000.0).round() / 10_000.0
        };
        let channel_habits = CitizenChannelHabits {
            burst_prob: jitter(cs.burst_rate, &mut rng),
            audio_prob: jitter(cs.audio_rate, &mut rng),
            image_prob: jitter(cs.image_rate, &mut rng),
            doc_prob: jitter(cs.doc_rate, &mut rng),
            reactivation_gt2h_prob: jitter(cs.reactivation_gt2h_rate, &mut rng),
            reactivation_gt24h_prob: jitter(cs.reactivation_gt24h_rate, &mut rng),
            reply_latency_p50_sec: ((cs.reply_latency_p50_sec * (0.5 + next_unit_f64(&mut rng)))
                * 10.0)
                .round()
                / 10.0,
        };

        let rec = CitizenRecord {
            schema: POPULATION_SCHEMA_V1.into(),
            citizen_id: citizen_id.clone(),
            split,
            full_name,
            tax_id,
            email,
            phone,
            birth_date,
            age,
            age_band: ab.label.clone(),
            region: dist_pick.region.clone(),
            city: dist_pick.city.clone(),
            neighborhood,
            branch_id: dist_pick.branch_id.clone(),
            postal_code,
            household_shape,
            dependents,
            income_band,
            monthly_budget_minor,
            current_plan,
            plan_preference,
            health_declarations,
            edge_flags,
            buyer_archetype,
            temperament: CitizenTemperament {
                patience,
                skepticism: (skepticism * 1000.0).round() / 1000.0,
                verbosity,
                typo_rate,
            },
            objections,
            channel_habits,
        };

        // Clean-room zero-PII check per citizen!
        let rec_val = serde_json::to_value(&rec)?;
        assert_zero_pii_bundle(&rec_val)?;

        let line = serde_json::to_string(&rec)?;
        if split == PopulationSplit::Holdout {
            sealed_holdout_ids.insert(citizen_id, sha256_prefixed(line.as_bytes()));
        }
        jsonl_buf.push_str(&line);
        jsonl_buf.push('\n');
        citizens.push(rec);
    }

    let population_sha256 = sha256_prefixed(jsonl_buf.as_bytes());
    let lock = PopulationLockfile {
        schema: POPULATION_LOCK_SCHEMA_V1.into(),
        generated_at: now_rfc3339(),
        source_label: dist.source_label.clone(),
        seed,
        size,
        k_anonymity_min: k_min,
        suppressed_buckets: suppressed,
        distribution_sha256: dist_sha256.to_string(),
        population_sha256,
        zero_pii_verified: true,
        split_counts,
        sealed_holdout_ids,
    };

    fs::create_dir_all(out_dir)
        .with_context(|| format!("creating population dir {}", out_dir.display()))?;
    write_file_atomic(&out_dir.join("citizens.v1.jsonl"), jsonl_buf.as_bytes())?;
    let lock_bytes = serde_json::to_vec_pretty(&lock)?;
    write_file_atomic(&out_dir.join("population.lock.json"), &lock_bytes)?;

    Ok((lock, citizens))
}

/// Loaded, verified reusable population store + optional mutable episode history index.
#[derive(Debug, Clone)]
pub struct PopulationStore {
    pub lock: PopulationLockfile,
    pub citizens: Vec<CitizenRecord>,
    by_id: BTreeMap<String, usize>,
    history_by_citizen: BTreeMap<String, Vec<CitizenHistoryEntry>>,
}

impl PopulationStore {
    pub fn load_and_verify(
        dir: &Path,
        expected_sha256: Option<&str>,
        require_zero_pii: bool,
        history_path: Option<&Path>,
    ) -> Result<Self> {
        let citizens_path = dir.join("citizens.v1.jsonl");
        let lock_path = dir.join("population.lock.json");

        let lock_raw = fs::read_to_string(&lock_path)
            .with_context(|| format!("reading population lock {}", lock_path.display()))?;
        if !require_zero_pii {
            bail!("refusing to load population with require_zero_pii=false (clean-room verification is mandatory)");
        }
        assert_zero_pii_raw_text(&lock_raw)?;
        assert_zero_pii_json_stream(&lock_raw)?;
        let lock: PopulationLockfile = serde_json::from_str(&lock_raw)
            .with_context(|| format!("parsing population lock {}", lock_path.display()))?;
        if lock.schema != POPULATION_LOCK_SCHEMA_V1 {
            bail!(
                "unsupported population lock schema `{}` (expected `{}`)",
                lock.schema,
                POPULATION_LOCK_SCHEMA_V1
            );
        }
        if lock.k_anonymity_min < DEFAULT_K_ANONYMITY_MIN {
            bail!(
                "population lock k_anonymity_min ({}) is below mandatory clean-room floor ({DEFAULT_K_ANONYMITY_MIN})",
                lock.k_anonymity_min
            );
        }
        if !lock.zero_pii_verified {
            bail!("population lock has zero_pii_verified=false");
        }

        let raw_jsonl = fs::read_to_string(&citizens_path)
            .with_context(|| format!("reading citizens file {}", citizens_path.display()))?;
        let actual_sha = sha256_prefixed(raw_jsonl.as_bytes());
        if actual_sha != lock.population_sha256 {
            bail!(
                "population SHA-256 mismatch: lock expects {}, file has {actual_sha}",
                lock.population_sha256
            );
        }
        if let Some(exp) = expected_sha256.filter(|s| !s.trim().is_empty())
            && exp.trim() != actual_sha
        {
            bail!(
                "expected population SHA-256 mismatch: expected {}, got {actual_sha}",
                exp.trim()
            );
        }

        let mut citizens = Vec::new();
        let mut by_id = BTreeMap::new();
        let mut actual_split_counts: BTreeMap<String, usize> = BTreeMap::from([
            ("train".into(), 0),
            ("eval".into(), 0),
            ("holdout".into(), 0),
        ]);
        let mut actual_holdout_ids: BTreeSet<String> = BTreeSet::new();
        for (line_idx, line) in raw_jsonl.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if require_zero_pii {
                assert_zero_pii_raw_text(trimmed)
                    .with_context(|| format!("citizen line {} raw PII check", line_idx + 1))?;
                assert_zero_pii_json_stream(trimmed)
                    .with_context(|| format!("citizen line {} JSON stream PII check", line_idx + 1))?;
            }
            let rec: CitizenRecord = serde_json::from_str(trimmed)
                .with_context(|| format!("parsing citizen line {}", line_idx + 1))?;
            if require_zero_pii {
                let v = serde_json::to_value(&rec)?;
                assert_zero_pii_bundle(&v)?;
                verify_synthetic_citizen_identity(&rec)?;
            } else if !verify_mod11_cpf(&rec.tax_id) {
                bail!("citizen `{}` has invalid Mod-11 tax_id", rec.citizen_id);
            }
            *actual_split_counts
                .entry(rec.split.as_str().into())
                .or_default() += 1;
            if rec.split == PopulationSplit::Holdout {
                let expected_h = lock.sealed_holdout_ids.get(&rec.citizen_id).ok_or_else(|| {
                    anyhow!(
                        "holdout citizen `{}` missing from sealed_holdout_ids",
                        rec.citizen_id
                    )
                })?;
                let line_h = sha256_prefixed(trimmed.as_bytes());
                if expected_h != &line_h {
                    bail!(
                        "holdout citizen `{}` tampered (expected {expected_h}, got {line_h})",
                        rec.citizen_id
                    );
                }
                actual_holdout_ids.insert(rec.citizen_id.clone());
            } else if lock.sealed_holdout_ids.contains_key(&rec.citizen_id) {
                bail!(
                    "non-holdout citizen `{}` is listed in sealed_holdout_ids",
                    rec.citizen_id
                );
            }
            let idx = citizens.len();
            if by_id.insert(rec.citizen_id.clone(), idx).is_some() {
                bail!("duplicate citizen_id `{}`", rec.citizen_id);
            }
            citizens.push(rec);
        }
        if citizens.len() != lock.size {
            bail!(
                "population size mismatch: lock expects {}, loaded {}",
                lock.size,
                citizens.len()
            );
        }
        if actual_split_counts != lock.split_counts {
            bail!(
                "population split_counts mismatch: lock expects {:?}, loaded {:?}",
                lock.split_counts,
                actual_split_counts
            );
        }
        if actual_holdout_ids.len() != lock.sealed_holdout_ids.len() {
            bail!(
                "sealed_holdout_ids count mismatch: lock lists {}, population has {} holdout citizens",
                lock.sealed_holdout_ids.len(),
                actual_holdout_ids.len()
            );
        }

        let mut history_by_citizen: BTreeMap<String, Vec<CitizenHistoryEntry>> = BTreeMap::new();
        let hist_file: Option<PathBuf> = history_path
            .map(Path::to_path_buf)
            .or_else(|| {
                let p = dir.join("citizen_history.jsonl");
                p.is_file().then_some(p)
            });
        if let Some(hp) = hist_file
            && hp.is_file()
        {
            let hraw = fs::read_to_string(&hp)
                .with_context(|| format!("reading citizen history {}", hp.display()))?;
            for (idx, line) in hraw.lines().enumerate() {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                if require_zero_pii {
                    assert_zero_pii_raw_text(t)
                        .with_context(|| format!("citizen_history line {} raw PII check", idx + 1))?;
                    assert_zero_pii_json_stream(t).with_context(|| {
                        format!("citizen_history line {} JSON stream PII check", idx + 1)
                    })?;
                }
                let entry: CitizenHistoryEntry = serde_json::from_str(t)
                    .with_context(|| format!("parsing citizen_history line {}", idx + 1))?;
                history_by_citizen
                    .entry(entry.citizen_id.clone())
                    .or_default()
                    .push(entry);
            }
        }

        Ok(Self {
            lock,
            citizens,
            by_id,
            history_by_citizen,
        })
    }

    pub fn get(&self, citizen_id: &str) -> Option<&CitizenRecord> {
        self.by_id.get(citizen_id).and_then(|&i| self.citizens.get(i))
    }

    pub fn history(&self, citizen_id: &str) -> &[CitizenHistoryEntry] {
        self.history_by_citizen
            .get(citizen_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Deterministically draw a citizen matching `query` for `(scenario_id, seed)`.
    /// Never returns `holdout` citizens unless `allow_holdout == true`.
    pub fn select_citizen(
        &self,
        query: &CitizenQuery,
        scenario_id: &str,
        seed: u64,
        allow_holdout: bool,
    ) -> Option<&CitizenRecord> {
        let matches: Vec<&CitizenRecord> = self
            .citizens
            .iter()
            .filter(|c| {
                if !allow_holdout && c.split == PopulationSplit::Holdout {
                    return false;
                }
                self.matches_query(c, query)
            })
            .collect();
        if matches.is_empty() {
            return None;
        }
        let mut h = Sha256::new();
        h.update(b"alex.simworld.citizen_select.v1\0");
        h.update(scenario_id.as_bytes());
        h.update(b"\0");
        h.update(seed.to_le_bytes());
        let dig = h.finalize();
        let mut rng = SplitMix64::new(u64::from_le_bytes(dig[..8].try_into().unwrap()));
        let idx = rng.next_usize(matches.len());
        Some(matches[idx])
    }

    pub fn matches_query(&self, c: &CitizenRecord, q: &CitizenQuery) -> bool {
        if let Some(r) = q.region.as_deref().filter(|s| !s.is_empty())
            && !c.region.eq_ignore_ascii_case(r)
        {
            return false;
        }
        if let Some(city) = q.city.as_deref().filter(|s| !s.is_empty())
            && !c.city.to_lowercase().contains(&city.to_lowercase())
        {
            return false;
        }
        if let Some(ab) = q.age_band.as_deref().filter(|s| !s.is_empty())
            && c.age_band != ab
        {
            return false;
        }
        if let Some(min_a) = q.age_min
            && c.age < min_a
        {
            return false;
        }
        if let Some(max_a) = q.age_max
            && c.age > max_a
        {
            return false;
        }
        if let Some(hs) = q.household_shape.as_deref().filter(|s| !s.is_empty())
            && c.household_shape != hs
        {
            return false;
        }
        if let Some(cp) = q.current_plan.as_deref().filter(|s| !s.is_empty())
            && c.current_plan != cp
        {
            return false;
        }
        if let Some(arch) = q.buyer_archetype.as_deref().filter(|s| !s.is_empty())
            && c.buyer_archetype != arch
        {
            return false;
        }
        if let Some(ef) = q.edge_flag.as_deref().filter(|s| !s.is_empty())
            && !c.edge_flags.iter().any(|f| f == ef)
        {
            return false;
        }
        if let Some(sp) = q.split.as_deref().filter(|s| !s.is_empty())
            && c.split.as_str() != sp
        {
            return false;
        }
        if let Some(out) = q.outcome.as_deref().filter(|s| !s.is_empty()) {
            let hist = self.history(&c.citizen_id);
            if !hist.iter().any(|h| h.outcome == out) {
                return false;
            }
        }
        if let Some(search) = q.search.as_deref().filter(|s| !s.trim().is_empty()) {
            let needle = search.trim().to_lowercase();
            let hay = format!(
                "{} {} {} {} {} {}",
                c.citizen_id, c.full_name, c.city, c.region, c.neighborhood, c.buyer_archetype
            )
            .to_lowercase();
            if !hay.contains(&needle) {
                return false;
            }
        }
        true
    }

    /// Build the City View aggregate summary (districts/neighborhoods by region & city,
    /// global facets, objection hotspots, and episode/quote outcomes).
    pub fn city_summary_json(&self) -> Value {
        #[derive(Default)]
        struct DistAgg {
            region: String,
            city: String,
            branch_id: String,
            citizens: usize,
            age_sum: u64,
            edge_citizens: usize,
            episodes: usize,
            hard_passes: usize,
            quotes: usize,
            closed_sales: usize,
            archetypes: BTreeMap<String, usize>,
            households: BTreeMap<String, usize>,
            objections: BTreeMap<String, usize>,
            neighborhoods: BTreeMap<String, usize>,
        }

        let mut districts: BTreeMap<(String, String), DistAgg> = BTreeMap::new();
        let mut by_region: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_age_band: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_household: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_plan: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_archetype: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_edge_flag: BTreeMap<String, usize> = BTreeMap::new();
        let mut total_episodes = 0usize;
        let mut total_quotes = 0usize;
        let mut total_hard_pass = 0usize;

        for c in &self.citizens {
            // Sealed holdouts are strictly excluded from district/facet/outcome aggregations
            // (only count-only `split_counts` exposes the sealed holdout count).
            if c.split == PopulationSplit::Holdout {
                continue;
            }
            *by_region.entry(c.region.clone()).or_default() += 1;
            *by_age_band.entry(c.age_band.clone()).or_default() += 1;
            *by_household.entry(c.household_shape.clone()).or_default() += 1;
            *by_plan.entry(c.current_plan.clone()).or_default() += 1;
            *by_archetype.entry(c.buyer_archetype.clone()).or_default() += 1;
            for ef in &c.edge_flags {
                *by_edge_flag.entry(ef.clone()).or_default() += 1;
            }

            let d = districts
                .entry((c.region.clone(), c.city.clone()))
                .or_insert_with(|| DistAgg {
                    region: c.region.clone(),
                    city: c.city.clone(),
                    branch_id: c.branch_id.clone(),
                    ..Default::default()
                });
            d.citizens += 1;
            d.age_sum += c.age as u64;
            if !c.edge_flags.is_empty() {
                d.edge_citizens += 1;
            }
            *d.archetypes.entry(c.buyer_archetype.clone()).or_default() += 1;
            *d.households.entry(c.household_shape.clone()).or_default() += 1;
            *d.neighborhoods.entry(c.neighborhood.clone()).or_default() += 1;
            for ob in &c.objections {
                *d.objections.entry(ob.clone()).or_default() += 1;
            }

            let hist = self.history(&c.citizen_id);
            for h in hist {
                d.episodes += 1;
                total_episodes += 1;
                if h.hard_pass {
                    d.hard_passes += 1;
                    total_hard_pass += 1;
                }
                if h.outcome == "success" {
                    d.closed_sales += 1;
                }
                d.quotes += h.quotes.len();
                total_quotes += h.quotes.len();
            }
        }

        let mut district_list: Vec<Value> = districts
            .into_values()
            .map(|d| {
                let avg_age = if d.citizens > 0 {
                    ((d.age_sum as f64) / (d.citizens as f64) * 10.0).round() / 10.0
                } else {
                    0.0
                };
                let pass_rate = if d.episodes > 0 {
                    ((d.hard_passes as f64) / (d.episodes as f64) * 1000.0).round() / 1000.0
                } else {
                    0.0
                };
                let conversion_rate = if d.episodes > 0 {
                    ((d.closed_sales as f64) / (d.episodes as f64) * 1000.0).round() / 1000.0
                } else {
                    0.0
                };
                let top_objection = d
                    .objections
                    .iter()
                    .max_by_key(|(_, v)| *v)
                    .map(|(k, _)| k.clone());
                json!({
                    "region": d.region,
                    "city": d.city,
                    "branch_id": d.branch_id,
                    "citizens": d.citizens,
                    "avg_age": avg_age,
                    "edge_citizens": d.edge_citizens,
                    "episodes": d.episodes,
                    "quotes": d.quotes,
                    "hard_pass_rate": pass_rate,
                    "conversion_rate": conversion_rate,
                    "top_objection": top_objection,
                    "neighborhoods": d.neighborhoods,
                    "archetypes": d.archetypes,
                    "households": d.households,
                })
            })
            .collect();
        district_list.sort_by(|a, b| {
            b["citizens"]
                .as_u64()
                .cmp(&a["citizens"].as_u64())
                .then_with(|| a["city"].as_str().cmp(&b["city"].as_str()))
        });

        json!({
            "schema": POPULATION_SCHEMA_V1,
            "population_sha256": self.lock.population_sha256,
            "distribution_sha256": self.lock.distribution_sha256,
            "source_label": self.lock.source_label,
            "seed": self.lock.seed,
            "size": self.lock.size,
            "zero_pii_verified": self.lock.zero_pii_verified,
            "k_anonymity_min": self.lock.k_anonymity_min,
            "split_counts": self.lock.split_counts,
            "total_episodes": total_episodes,
            "total_quotes": total_quotes,
            "overall_hard_pass_rate": if total_episodes > 0 {
                ((total_hard_pass as f64) / (total_episodes as f64) * 1000.0).round() / 1000.0
            } else { 0.0 },
            "facets": {
                "regions": by_region,
                "age_bands": by_age_band,
                "household_shapes": by_household,
                "current_plans": by_plan,
                "buyer_archetypes": by_archetype,
                "edge_flags": by_edge_flag,
            },
            "districts": district_list,
        })
    }

    pub fn list_citizens_json(&self, query: &CitizenQuery, limit: usize, offset: usize) -> Value {
        let holdout_requested = query.split.as_deref() == Some("holdout");
        let filtered: Vec<&CitizenRecord> = if holdout_requested {
            Vec::new()
        } else {
            self.citizens
                .iter()
                .filter(|c| c.split != PopulationSplit::Holdout && self.matches_query(c, query))
                .collect()
        };
        let total = filtered.len();
        let capped_limit = limit.clamp(1, 200);
        let items: Vec<Value> = filtered
            .into_iter()
            .skip(offset)
            .take(capped_limit)
            .map(|c| {
                let hist = self.history(&c.citizen_id);
                let quotes_count: usize = hist.iter().map(|h| h.quotes.len()).sum();
                let last_outcome = hist.last().map(|h| h.outcome.as_str());
                let last_gen = hist.last().map(|h| h.gen_id.as_str());
                let passes = hist.iter().filter(|h| h.hard_pass).count();
                json!({
                    "citizen_id": c.citizen_id,
                    "split": c.split.as_str(),
                    "full_name": c.full_name,
                    "age": c.age,
                    "age_band": c.age_band,
                    "region": c.region,
                    "city": c.city,
                    "neighborhood": c.neighborhood,
                    "branch_id": c.branch_id,
                    "household_shape": c.household_shape,
                    "dependents_count": c.dependents.len(),
                    "income_band": c.income_band,
                    "monthly_budget_minor": c.monthly_budget_minor,
                    "current_plan": c.current_plan,
                    "plan_preference": c.plan_preference,
                    "buyer_archetype": c.buyer_archetype,
                    "edge_flags": c.edge_flags,
                    "objections": c.objections,
                    "episodes_count": hist.len(),
                    "quotes_count": quotes_count,
                    "hard_passes": passes,
                    "last_outcome": last_outcome,
                    "last_gen_id": last_gen,
                })
            })
            .collect();

        json!({
            "total": total,
            "offset": offset,
            "limit": capped_limit,
            "items": items,
        })
    }

    pub fn citizen_dossier_paginated_json(
        &self,
        citizen_id: &str,
        history_limit: usize,
        history_offset: usize,
    ) -> Option<Value> {
        let c = self.get(citizen_id)?;
        // Sealed holdouts are NEVER inspectable via the city dossier API.
        if c.split == PopulationSplit::Holdout {
            return None;
        }
        let hist = self.history(citizen_id);
        let history_total = hist.len();
        let capped_limit = history_limit.clamp(1, 200);
        let mut by_gen: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
        for h in hist {
            let e = by_gen.entry(h.gen_id.clone()).or_default();
            e.0 += 1;
            if h.hard_pass {
                e.1 += 1;
            }
            if h.outcome == "success" {
                e.2 += 1;
            }
        }
        const MAX_GEN_COMPARISON_ENTRIES: usize = 32;
        let gen_comparison: BTreeMap<String, Value> = by_gen
            .into_iter()
            .rev()
            .take(MAX_GEN_COMPARISON_ENTRIES)
            .map(|(g, (eps, pass, closed))| {
                (
                    g,
                    json!({
                        "episodes": eps,
                        "hard_passes": pass,
                        "closed_sales": closed,
                        "hard_pass_rate": if eps > 0 { ((pass as f64) / (eps as f64) * 1000.0).round() / 1000.0 } else { 0.0 },
                    }),
                )
            })
            .collect();
        let hist_slice: &[CitizenHistoryEntry] = if history_offset >= hist.len() {
            &[]
        } else {
            let end = history_offset.saturating_add(capped_limit).min(hist.len());
            &hist[history_offset..end]
        };

        Some(json!({
            "citizen": c,
            "history": hist_slice,
            "history_total": history_total,
            "history_offset": history_offset,
            "history_limit": capped_limit,
            "gen_comparison": gen_comparison,
        }))
    }
}

/// Generate a checksum-valid Mod-11 11-digit synthetic tax ID with reserved `000.` prefix
/// (`000.XXX.XXX-CC`), guaranteeing real Mod-11 validation AND unmistakable synthetic provenance.
pub fn generate_synthetic_mod11_cpf(rng: &mut SplitMix64) -> String {
    let mut digits = [0u8; 11];
    digits[0] = 0;
    digits[1] = 0;
    digits[2] = 0;
    loop {
        for slot in &mut digits[3..9] {
            *slot = (rng.next_u64() % 10) as u8;
        }
        if digits[3..9].iter().any(|&d| d != 0) {
            break;
        }
    }
    let s1: u32 = (0..9)
        .map(|i| (digits[i] as u32) * (10 - i as u32))
        .sum();
    let r1 = (s1 * 10) % 11;
    digits[9] = if r1 == 10 { 0 } else { r1 as u8 };

    let s2: u32 = (0..10)
        .map(|i| (digits[i] as u32) * (11 - i as u32))
        .sum();
    let r2 = (s2 * 10) % 11;
    digits[10] = if r2 == 10 { 0 } else { r2 as u8 };

    format!(
        "{}{}{}.{}{}{}.{}{}{}-{}{}",
        digits[0],
        digits[1],
        digits[2],
        digits[3],
        digits[4],
        digits[5],
        digits[6],
        digits[7],
        digits[8],
        digits[9],
        digits[10]
    )
}

/// Verify standard Mod-11 check digits on a formatted or raw 11-digit CPF string.
pub fn verify_mod11_cpf(raw: &str) -> bool {
    let digits: Vec<u8> = raw
        .bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect();
    if digits.len() != 11 {
        return false;
    }
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let s1: u32 = (0..9)
        .map(|i| (digits[i] as u32) * (10 - i as u32))
        .sum();
    let d1 = match (s1 * 10) % 11 {
        10 => 0,
        v => v as u8,
    };
    if digits[9] != d1 {
        return false;
    }
    let s2: u32 = (0..10)
        .map(|i| (digits[i] as u32) * (11 - i as u32))
        .sum();
    let d2 = match (s2 * 10) % 11 {
        10 => 0,
        v => v as u8,
    };
    digits[10] == d2
}

/// Verify strict synthetic formatted CPF (`000.XXX.XXX-CC`) plus valid Mod-11 check digits.
pub fn is_valid_synthetic_tax_id(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 14 {
        return false;
    }
    if !raw.starts_with("000.") || b[3] != b'.' || b[7] != b'.' || b[11] != b'-' {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 3 | 7 | 11) {
            continue;
        }
        if !ch.is_ascii_digit() {
            return false;
        }
    }
    verify_mod11_cpf(raw)
}

fn is_valid_synthetic_email(raw: &str) -> bool {
    let Some((local, domain)) = raw.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || domain.contains('@')
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return false;
    }
    if !local.split('.').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
    }) {
        return false;
    }
    let dom = domain.to_ascii_lowercase();
    let Some(label) = dom.strip_suffix(".simworld.invalid") else {
        return false;
    };
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_valid_synthetic_phone(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("+55 00 90000-") else {
        return false;
    };
    rest.len() == 4 && rest.bytes().all(|b| b.is_ascii_digit())
}

fn verify_synthetic_citizen_identity(rec: &CitizenRecord) -> Result<()> {
    if !is_valid_synthetic_tax_id(&rec.tax_id) {
        bail!(
            "citizen `{}` has non-synthetic or invalid Mod-11 tax_id (must be formatted 000.XXX.XXX-CC)",
            rec.citizen_id
        );
    }
    if !is_valid_synthetic_email(&rec.email) {
        bail!(
            "citizen `{}` email must be a valid `<local>@<label>.simworld.invalid` mailbox",
            rec.citizen_id
        );
    }
    if !is_valid_synthetic_phone(&rec.phone) {
        bail!(
            "citizen `{}` phone must use reserved synthetic format `+55 00 90000-XXXX`",
            rec.citizen_id
        );
    }
    for (di, dep) in rec.dependents.iter().enumerate() {
        if !is_valid_synthetic_tax_id(&dep.tax_id) {
            bail!(
                "citizen `{}` dependent #{di} has non-synthetic or invalid Mod-11 tax_id",
                rec.citizen_id
            );
        }
    }
    Ok(())
}

fn validate_channel_stats(cs: &ChannelAggregateStats) -> Result<()> {
    let rates = [
        ("burst_rate", cs.burst_rate),
        ("audio_rate", cs.audio_rate),
        ("image_rate", cs.image_rate),
        ("doc_rate", cs.doc_rate),
        ("reactivation_gt2h_rate", cs.reactivation_gt2h_rate),
        ("reactivation_gt24h_rate", cs.reactivation_gt24h_rate),
    ];
    for (name, v) in rates {
        if !v.is_finite() || !(0.0..=1.0).contains(&v) {
            bail!("invalid channel_stats.{name}: {v} (must be finite in 0.0..=1.0)");
        }
    }
    if !cs.reply_latency_p50_sec.is_finite() || cs.reply_latency_p50_sec < 0.0 {
        bail!(
            "invalid channel_stats.reply_latency_p50_sec: {} (must be finite >= 0.0)",
            cs.reply_latency_p50_sec
        );
    }
    Ok(())
}

fn generate_unique_non_denied_cpf(
    rng: &mut SplitMix64,
    deny_hashes: &BTreeSet<String>,
) -> Result<String> {
    const MAX_ATTEMPTS: usize = 1024;
    for _ in 0..MAX_ATTEMPTS {
        let cpf = generate_synthetic_mod11_cpf(rng);
        if deny_hashes.is_empty() || !deny_hashes.contains(&sha256_prefixed(cpf.as_bytes())) {
            return Ok(cpf);
        }
    }
    bail!("exhausted {MAX_ATTEMPTS} attempts generating a non-denylisted synthetic tax_id")
}

fn synthesize_dependents(
    household_shape: &str,
    holder_age: u32,
    family_last: &str,
    first_names: &[&str],
    deny_hashes: &BTreeSet<String>,
    rng: &mut SplitMix64,
) -> Result<Vec<CitizenDependent>> {
    let specs: Vec<(&str, u32, u32)> = match household_shape {
        "couple" => vec![("spouse", holder_age.saturating_sub(4).max(18), holder_age + 4)],
        "single_parent" => vec![("child", 1, holder_age.saturating_sub(18).clamp(2, 17))],
        "family" => {
            let mut v = vec![
                ("spouse", holder_age.saturating_sub(4).max(18), holder_age + 4),
                ("child", 1, holder_age.saturating_sub(18).clamp(2, 17)),
            ];
            if next_unit_f64(rng) < 0.45 {
                v.push(("child", 0, holder_age.saturating_sub(20).clamp(1, 14)));
            }
            v
        }
        "multi_generational" => vec![
            ("child", 2, holder_age.saturating_sub(18).clamp(3, 17)),
            ("parent", (holder_age + 22).min(80), (holder_age + 32).min(88)),
        ],
        _ => Vec::new(),
    };

    let mut out = Vec::with_capacity(specs.len());
    for (rel, min_a, max_a) in specs {
        let (lo, hi) = if min_a <= max_a {
            (min_a, max_a)
        } else {
            (max_a, min_a)
        };
        let span = (hi - lo) as u64 + 1;
        let age = lo + (rng.next_u64() % span) as u32;
        let by = 2026u32.saturating_sub(age).clamp(1925, 2026);
        let bm = (rng.next_u64() % 12) + 1;
        let bd = (rng.next_u64() % 28) + 1;
        let fn_pick = first_names[rng.next_usize(first_names.len())];
        let tax_id = generate_unique_non_denied_cpf(rng, deny_hashes)?;
        out.push(CitizenDependent {
            full_name: format!("{fn_pick} {family_last}"),
            relation: rel.into(),
            birth_date: format!("{by:04}-{bm:02}-{bd:02}"),
            age,
            tax_id,
        });
    }
    Ok(out)
}

fn budget_for_income_band(band: &str, rng: &mut SplitMix64) -> i64 {
    let (lo, hi) = match band {
        "A" => (90_000, 220_000),
        "B" => (55_000, 120_000),
        "C" => (30_000, 75_000),
        "D" => (18_000, 42_000),
        _ => (12_000, 28_000),
    };
    let span = (hi - lo) as u64;
    lo + ((rng.next_u64() % (span + 1)) as i64 / 500) * 500
}

fn seeded_citizen_rng(seed: u64, idx: u64) -> SplitMix64 {
    let mut h = Sha256::new();
    h.update(b"alex.simworld.citizen.v1\0");
    h.update(seed.to_le_bytes());
    h.update(idx.to_le_bytes());
    let d = h.finalize();
    SplitMix64::new(u64::from_le_bytes(d[..8].try_into().unwrap()))
}

fn next_unit_f64(rng: &mut SplitMix64) -> f64 {
    (rng.next_u64() as f64) / (u64::MAX as f64)
}

fn sample_weighted<'a, T, F: Fn(&T) -> u64>(items: &'a [T], weight_fn: F, rng: &mut SplitMix64) -> &'a T {
    let total: u128 = items.iter().map(|i| weight_fn(i) as u128).sum();
    if total == 0 {
        return &items[rng.next_usize(items.len())];
    }
    let hi = rng.next_u64() as u128;
    let lo = rng.next_u64() as u128;
    let mut pick = ((hi << 64) | lo) % total;
    for item in items {
        let w = weight_fn(item) as u128;
        if pick < w {
            return item;
        }
        pick -= w;
    }
    items.last().unwrap()
}

fn filter_k_anon(items: &[WeightedBucket], k_min: u64, suppressed: &mut usize) -> Vec<WeightedBucket> {
    let mut out = Vec::new();
    for b in items {
        if b.count >= k_min {
            out.push(b.clone());
        } else {
            *suppressed += 1;
        }
    }
    out
}

fn filter_k_anon_districts(items: &[DistrictSpec], k_min: u64, suppressed: &mut usize) -> Vec<DistrictSpec> {
    let mut out = Vec::new();
    for d in items {
        if d.count >= k_min {
            out.push(d.clone());
        } else {
            *suppressed += 1;
        }
    }
    out
}

fn filter_k_anon_ages(items: &[AgeBandBucket], k_min: u64, suppressed: &mut usize) -> Vec<AgeBandBucket> {
    let mut out = Vec::new();
    for a in items {
        if a.count >= k_min {
            out.push(a.clone());
        } else {
            *suppressed += 1;
        }
    }
    out
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("sha256:{}", hex::encode(digest))
}

const DEFAULT_FIRST_NAMES: &[&str] = &[
    "Ana", "Bruno", "Camila", "Daniel", "Eduarda", "Fernando", "Gabriela", "Henrique",
    "Isabela", "Joao", "Karina", "Lucas", "Mariana", "Nicolas", "Olivia", "Pedro",
    "Rafaela", "Samuel", "Tatiana", "Vinicius", "Beatriz", "Caio", "Debora", "Eduardo",
    "Flavia", "Gustavo", "Helena", "Igor", "Juliana", "Leonardo", "Larissa", "Mateus",
    "Natalia", "Otavio", "Patricia", "Renato", "Sabrina", "Thiago", "Vanessa", "Wagner",
];

const DEFAULT_LAST_NAMES: &[&str] = &[
    "Silva", "Santos", "Oliveira", "Souza", "Rodrigues", "Ferreira", "Alves", "Pereira",
    "Lima", "Gomes", "Costa", "Ribeiro", "Martins", "Carvalho", "Almeida", "Lopes",
    "Soares", "Fernandes", "Vieira", "Barbosa", "Rocha", "Dias", "Nascimento", "Andrade",
    "Moreira", "Nunes", "Marques", "Machado", "Mendes", "Freitas", "Cardoso", "Ramos",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_dist() -> DistributionSpec {
        DistributionSpec {
            schema: POPULATION_DIST_SCHEMA_V1.into(),
            source_label: "unit-test-synthetic-agg".into(),
            k_anonymity_min: 20,
            districts: vec![
                DistrictSpec {
                    region: "SP".into(),
                    city: "Sao Paulo".into(),
                    neighborhoods: vec!["Pinheiros".into(), "Moema".into()],
                    branch_id: "001".into(),
                    postal_prefix: "05422".into(),
                    count: 500,
                },
                DistrictSpec {
                    region: "CE".into(),
                    city: "Fortaleza".into(),
                    neighborhoods: vec!["Aldeota".into(), "Meireles".into()],
                    branch_id: "011".into(),
                    postal_prefix: "60150".into(),
                    count: 300,
                },
                // Small bucket (< 20) MUST be suppressed by k-anonymity guard!
                DistrictSpec {
                    region: "AC".into(),
                    city: "TinyTown".into(),
                    neighborhoods: vec!["Centro".into()],
                    branch_id: "999".into(),
                    postal_prefix: "69900".into(),
                    count: 5,
                },
            ],
            age_bands: vec![
                AgeBandBucket { label: "19-28".into(), min_age: 19, max_age: 28, count: 200 },
                AgeBandBucket { label: "29-38".into(), min_age: 29, max_age: 38, count: 350 },
                AgeBandBucket { label: "39-53".into(), min_age: 39, max_age: 53, count: 250 },
            ],
            household_shapes: vec![
                WeightedBucket { value: "individual".into(), count: 400 },
                WeightedBucket { value: "family".into(), count: 300 },
                WeightedBucket { value: "couple".into(), count: 150 },
            ],
            income_bands: vec![
                WeightedBucket { value: "B".into(), count: 200 },
                WeightedBucket { value: "C".into(), count: 500 },
                WeightedBucket { value: "D".into(), count: 200 },
            ],
            current_plans: vec![
                WeightedBucket { value: "none".into(), count: 500 },
                WeightedBucket { value: "competitor".into(), count: 250 },
                WeightedBucket { value: "ex_customer_carencia".into(), count: 100 },
            ],
            plan_preferences: vec![
                WeightedBucket { value: "copay".into(), count: 450 },
                WeightedBucket { value: "standard".into(), count: 300 },
                WeightedBucket { value: "dental".into(), count: 200 },
            ],
            buyer_archetypes: vec![
                WeightedBucket { value: "price_sensitive".into(), count: 400 },
                WeightedBucket { value: "family_planner".into(), count: 250 },
                WeightedBucket { value: "time_sensitive".into(), count: 200 },
            ],
            objections: vec![
                WeightedBucket { value: "price".into(), count: 400 },
                WeightedBucket { value: "waiting_period".into(), count: 250 },
                WeightedBucket { value: "network".into(), count: 200 },
            ],
            health_declarations: vec![
                WeightedBucket { value: "none".into(), count: 700 },
                WeightedBucket { value: "hypertension".into(), count: 80 },
            ],
            edge_flag_rates: vec![
                EdgeFlagRate { flag: "open_sibling_quote".into(), rate: 0.15 },
                EdgeFlagRate { flag: "voice_burst_user".into(), rate: 0.12 },
            ],
            channel_stats: ChannelAggregateStats::default(),
            first_names: Vec::new(),
            last_names: Vec::new(),
        }
    }

    #[test]
    fn generates_verified_population_enforces_k_anon_mod11_and_sealed_holdouts() {
        let dir = std::env::temp_dir().join(format!("alex-pop-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let dist = sample_dist();
        let (lock, citizens) = generate_population_to_dir(
            &dist,
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            &dir,
            200,
            42,
            70,
            20,
            &BTreeSet::new(),
        )
        .unwrap();

        assert_eq!(lock.size, 200);
        assert_eq!(lock.suppressed_buckets, 1);
        assert_eq!(lock.split_counts["train"], 140);
        assert_eq!(lock.split_counts["eval"], 40);
        assert_eq!(lock.split_counts["holdout"], 20);
        assert_eq!(lock.sealed_holdout_ids.len(), 20);
        assert!(citizens.iter().all(|c| c.city != "TinyTown"));
        assert!(citizens.iter().all(|c| verify_mod11_cpf(&c.tax_id)));
        assert!(citizens.iter().all(|c| c.tax_id.starts_with("000.")));
        assert!(citizens.iter().all(|c| c.email.ends_with(".simworld.invalid")));

        let store = PopulationStore::load_and_verify(&dir, Some(&lock.population_sha256), true, None).unwrap();
        let picked = store
            .select_citizen(&CitizenQuery { region: Some("SP".into()), ..Default::default() }, "sc-1", 7, false)
            .unwrap();
        assert_eq!(picked.region, "SP");
        assert_ne!(picked.split, PopulationSplit::Holdout);
        assert!(PopulationConfig::default().require_zero_pii);

        // k_anonymity_min < 20 MUST fail closed!
        let mut low_k = sample_dist();
        low_k.k_anonymity_min = 5;
        assert!(
            generate_population_to_dir(
                &low_k,
                "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                &dir,
                50,
                42,
                70,
                20,
                &BTreeSet::new(),
            )
            .is_err()
        );

        // Synthetic tax_id validator rejects unformatted or non-000. CPFs.
        assert!(!is_valid_synthetic_tax_id("00012345678"));
        assert!(!is_valid_synthetic_tax_id("529.982.247-25"));

        let _ = fs::remove_dir_all(&dir);
    }
}
