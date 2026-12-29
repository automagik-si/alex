# RFC 0003 — `plugins/dataguard`: Zero-Ceremony DataGuard & Composable System-1 Lego Pipeline

- **Status:** Implemented: `plugins/dataguard` merged 8 Dec 2026 (`#37`), extended since, and ships as an official plugin.
- **Target Repo:** `automagik-si/alex` (Apache-2.0)
- **Depends On:** RFC 0001 (Alex Core & Monorepo Plugins), RFC 0002 (`plugins/workflow`)
- **Core Binary Bloat Budget:** **`0 B`** heavy dependencies added to `alex-harness` (`<= 11.0 MiB` static musl invariant preserved)

---

## 1. Motivation

Production agents operating under privacy and consumer-protection frameworks (e.g., Brazil's **LGPD Lei 13.709/2018**, **Novo Decreto do SAC nº 13.135/2026**, **ANS RN nº 623/2024 & RN nº 566/2022**, **CDC**, **PL nº 2.338/2023**, GDPR, HIPAA) need two capabilities that should **never bloat `alex` Core** and **never break SGLang/vLLM's `99%+` Radix KV prefix cache**:

1. **Invisible PII & Secret Protection (`DataGuard`)** — covering both:
   - **Live Shield (`mode = "protect"`):** scrubs PII & secrets *before* they reach external LLMs, logs, or telemetry, and restores original values *only* for final user egress or explicitly allow-listed tools (fail-closed on any detector error).
   - **One-Way Dataset Sanitizer (`mode = "clean"`):** batch-scrubs transcripts, logs, or corpora into consistent anonymous placeholders and permanently discards the ephemeral session key.
2. **Composable System-1 Building Blocks (`Pipeline`)** — letting any agent compose `N` inbound and `M` outbound specialist System-1 models (parallel *within* each wave, sequential *across* privacy boundaries) for PII extraction, prompt-injection defense, regulatory compliance, MCP partial tool disclosure, rule-card injection, and single-pass safe replies/rewrites — while keeping the Main Brain's immutable prefix `H_0` **100% untouched**.

---

## 2. Zero-Ceremony Configuration (`.alex/` & `~/.alex/`)

Any user or agent opts in with plain, human-readable TOML + Markdown files inside `.alex/` (project-scoped, overlaying `~/.alex/` global defaults). Zero rebuilds, zero hidden daemons:

```text
.alex/
├── dataguard.toml          # Built-in PII & secret shield (enabled, mode, guard[], custom[], allow_unscrub_tools[])
├── models.toml             # Register ANY custom System-1 model (HTTP OpenAI-compat, d3 System-1, local CLI/ONNX/GGUF)
├── pipeline.toml           # Compose [[inbound.wave]] and [[outbound.wave]] referencing model aliases
└── prompts/
    └── system1/
        ├── zelo-inbound.md
        └── zelo-outbound.md
```

### 2.1 `.alex/dataguard.toml`
```toml
enabled = true
mode = "protect"           # "protect" (live RAM vault) | "clean" (one-way batch sanitizer)
fail_closed = true         # block on detector error instead of leaking raw text
token_style = "hmac"       # "hmac" ([PII_CPF_a1b2c3d4e5f6]) | "tokens" ([CPF_1])
heuristic_names = false    # off by default when Tier-2 semantic model handles contextual names

guard = [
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

custom = []                # exact words or /regex/ patterns
allow_unscrub_tools = []   # empty by default = maximum safety
```

### 2.2 `.alex/models.toml`
```toml
[models.tier1_rust]
provider = "builtin_tier1"

[models.zelo_extract]
provider = "openai_compat"
base_url = "http://127.0.0.1:8001/v1"
model = "weunfold/zelo"
api_key_env = "ZELO_API_KEY"
timeout_ms = 2500

[models.zelo_d3]
provider = "d3_system1"
base_url = "http://127.0.0.1:8002/v1/decide"
model = "weunfold/zelo-decide"
timeout_ms = 1000

[models.local_onnx]
provider = "local_cmd"
command = "zelo-local-runner"
args = ["--json"]
timeout_ms = 2000
```

### 2.3 `.alex/pipeline.toml` (Parallel Within Wave, Sequential Across Privacy Boundaries)
```toml
enabled = true
fail_closed = true

# WAVE 1 — Parallel, Local Trusted Perimeter (~20-30ms = max, not sum)
[[inbound.wave]]
name = "trusted_perimeter"
[[inbound.wave.blocks]]
id = "dataguard-pii"
kind = "extract"            # Tier-1 Rust + optional Tier-2 exact spans -> Rust tag.rs byte-swap & HMAC vault
model = "tier1_rust"

[[inbound.wave.blocks]]
id = "guard-injection"
kind = "decide"             # ALLOW | BLOCK | ESCALATE (short-circuits immediately on BLOCK!)
model = "zelo_d3"
prompt_file = ".alex/prompts/system1/injection.md"

# WAVE 2 — Parallel on SCRUBBED Text Only (~20-30ms; Wave 2 never sees raw PII!)
[[inbound.wave]]
name = "compliance_and_routing"
[[inbound.wave.blocks]]
id = "zelo-compliance"
kind = "decide"             # regulatory triggers + optional safe_reply / escalate
model = "zelo_d3"
prompt_file = ".alex/prompts/system1/zelo-inbound.md"

# POST-FLIGHT WAVE — Parallel Before Reply Reaches User (~20ms)
[[outbound.wave]]
name = "egress_enforcement"
[[outbound.wave.blocks]]
id = "deterministic-oracles"
kind = "oracle"             # <0.5ms zero-LLM checks: NoTechCoTLeak, PriceFromPayload, NoRawPiiEgress

[[outbound.wave.blocks]]
id = "zelo-outbound"
kind = "rewrite"            # "OK" (1 token) when clean, or direct compliant PT-BR rewrite!
model = "zelo_extract"
prompt_file = ".alex/prompts/system1/zelo-outbound.md"
```

---

## 3. Three System-1 Block Kinds

| Kind | Input | Output | Harness Action |
|---|---|---|---|
| **`extract`** | Raw text + runtime `GUARD:` list | Verbatim `(category, span)` pairs | Rust `tag.rs` performs exact character-offset swap (`[PII_<CAT>_<12hex>]` or `[CPF_1]`) into in-RAM `SessionVault` — zero LLM corruption of code/prose! |
| **`decide`** | Scrubbed text + prompt/schema | Calibrated decision (`ALLOW \| BLOCK \| ESCALATE`), `violation_code`, `unlocked_tools[]`, `disclosed_cards[]`, `smart_hint` | Short-circuits immediately on `BLOCK` / hard `ESCALATE`; otherwise appends disclosed rule cards + unlocked tool specs + 1-line hint strictly to the **turn tail** (`H_0` stays 100% immutable → `99%+` Radix KV reuse!). |
| **`write` / `rewrite`** | Inbound trigger OR outbound draft + context | `OK` (1 token when clean), `REPLY\n<safe text>`, or `REWRITE\n<compliant text>` | Eliminates a full Main-Brain round-trip on hard blocks/urgencies/opt-outs AND fixes outbound compliance violations in a single pass, always followed by `<0.5 ms` deterministic oracles (`PriceFromPayload`, `NoTechCoTLeak`, `NoRawPiiEgress`) + `dataguard` unscrub. |

---

## 4. Apache-2.0 Tier-1 Rust Detection Core (`<0.2 ms`)

Harvested cleanly under Apache-2.0 into `plugins/dataguard/src/`:
- **`detect.rs`**: literal-prefix `RegexSet` secret scanner (`openrouter`, `anthropic`, `openai`, `stripe`, `github`, `slack`, `google`, `aws`, `sendgrid`, `huggingface`, `jwt`, `pem_private_key`, `env_assignment`, `bearer_token`) + conservative Shannon entropy (`>= 3.5` bits/char, skipping pure hex/UUIDs).
- **`belt.rs`**: deterministic Brazilian check-digit validators (`CPF` mod-11, `CNPJ` mod-11, `CNS` mod-11, `Luhn` payment cards 13–19 digits, `to_e164` BR phones, `CEP`, `email`, `PIX` EVP UUID) + custom exact-word & `/regex/` patterns. Invalid check digits are **never** tagged.
- **`combine.rs`**: union combiner resolving overlaps via longest-span-wins + priority tie-break + structured-ID category promotion + strict secret precedence.
- **`tag.rs`**: per-category pinned normalization (NFC free-text, digits-only for IDs/phones, lowercase emails, verbatim URLs/PIX) + `ring::hmac::HMAC_SHA256` deterministic tags `[PII_<CAT>_<12hex>]` (or readable `[CAT_N]`), whitespace/case-tolerant `translate_back()` unscrubbing, and orphan-tag detection.
- **`oracles.rs`**: `<0.5 ms` deterministic outbound checks (`NoTechCoTLeak`, `PriceFromPayload`, `NoRawPiiEgress`).

---

## 5. Architecture Boundary & Security Invariants

1. **Zero Core Bloat:** `alex-harness` adds **zero** new crate dependencies. Shared wire types live in `crates/alex-protocol/src/dataguard.rs` (`serde`/`serde_json` only). `alex-dataguard` runs as an optional standalone binary (`~/.alex/plugins/alex-dataguard`) over newline-delimited stdio JSON-RPC (`serve-rpc`).
2. **Invisibility & KV Preservation:** The Main Brain never sees `.alex/dataguard.toml`, never sees raw guarded values, and never experiences `H_0` system-prompt mutation.
3. **Ephemeral Vault & Fail-Closed:** Live session mappings live exclusively in RAM inside `alex-dataguard serve-rpc` (wiped on `CloseSession` or process exit). When `fail_closed = true`, any plugin crash, timeout, or unconfigured required model blocks egress rather than leaking raw text.
4. **One-Way Sanitizer (`clean`):** Uses a fresh CSPRNG pepper per run and discards the mapping immediately on exit.
