# RFC 0006: External Organ Attachment & Real-Time Stimulus Bus (Cordis Soul Primitives)

- **Status:** Partly implemented: organ attachment (`PR-C1`) merged 14 Dec 2026 (`#111`). Of the stimulus bus (`PR-C2`), mounted plugins can receive events from NATS when `ALEX_NATS_URL` is set (`#128`, `#133`, build feature `mounts`). The `StimulusRouter` does not exist yet.
- **Date:** 2026-12-11
- **Core Bloat Budget:** **`0 B` added to `crates/`** (100% plugin-hosted in `plugins/organ` + `plugins/serve`; zero edits to `OFFICIAL_PLUGINS` for third-party organs)
- **Related:** RFC 0001 (Core & Plugins), RFC 0002 (Dynamic Workflows), RFC 0003 (DataGuard), RFC 0004 (SimWorld), RFC 0005 (Governed PII Store), `plugins/expert` (`alex-expert.v1.release`), `plugins/voice` (`alex.voice.audio_gate.v1`), `plugins/router` (`alex.router.fractal_decision.v1`)

---

## 1. Architectural Doctrine

1. **Unified Cognitive Substrate:** Alex standardizes on a single general MoE substrate (`RadixArk/Qwen4-35B-A3B-NVFP4`, 3B active), sculpted per domain via signed expert slices (`plugins/expert`), structured memory (`plugins/memory`), fail-closed safety/PII guards (`plugins/dataguard`), prompt-tail effort routing (`plugins/router`), and multi-tier audio gating (`plugins/voice`).
2. **Zero Forks of `automagik-si/alex`:** External domain repositories attach cleanly as verifiable **Organs** via `alex-organ attach <path>` without editing `OFFICIAL_PLUGINS` in `crates/alex-harness/src/plugins.rs` or forking Alex.
3. **Cordis Spatiotemporal Composability:**
   - **Spatial Coeffects (`[requires]`):** Organs declare required and optional versioned host capabilities. An organ activates ONLY when all required capabilities exist and reactively transitions `Active <-> Dormant(missing)` when host capabilities change.
   - **Temporal Inverses (`[teardown]`):** Every attach mutation pushes an inverse undo step onto a transactional LIFO `TeardownHandle` (`subscriptions -> routes -> prompts/tools -> workflows -> expert_slice`). If step `k` fails during attach, steps `k-1..0` automatically unwind with zero leaked listeners, routes, cards, or weight splices.

---

## 2. Primitive A — External Organ Attachment (`alex.organ.manifest.v1`)

### 2.1 Locked `alex-organ.toml` Manifest Schema

```toml
schema = "alex.organ.manifest.v1"

[organ]
id = "example-domain-organ"           # ^[a-z0-9][a-z0-9._-]{0,63}$ (no `..`)
version = "0.1.0"                     # SemVer
display_name = "Example Domain Organ"
description = "Customer-neutral external domain organ"
license = "Apache-2.0"
data_tier = "LocalPrivate"            # "LocalPrivate" | "EnterpriseDPA" | "SyntheticOnly" (default: LocalPrivate)
substrate_model = "RadixArk/Qwen4-35B-A3B-NVFP4"
substrate_revision = "b5e5f103d0413640b83981af5b9cb932fd0e6d53" # 40-hex pinned revision

[signature]                           # Fail-closed unless --allow-unsigned-dev in non-billing local dev
domain = "alex.organ.manifest.v1"
algorithm = "ed25519"
publisher_pks_hash = "sha256:..."
publisher_pubkey_hex = "..."          # 64-hex Ed25519 public key (matches pinned host pubkey when configured)
manifest_sha256 = "sha256:..."        # SHA-256 of canonical manifest JSON excluding [signature]
sig_hex = "..."                       # 128-hex Ed25519 signature over domain || "\0" || raw_32_byte_manifest_sha256

[requires]
capabilities = [
  "router.fractal.v1",
  "workflow.quickjs.v1",
]
optional_capabilities = [
  "voice.audio_gate.v1",
  "memory.telescope.v1",
  "safety.zelo.v1",
  "expert.qwen4_moe.nvfp4.v1",
]

[provides]                            # All paths strictly relative to organ root (anchored openat, no symlinks/hardlinks)
workflows_dir = ".alex/workflows"
tools_manifest = ".alex/tools/manifest.json"
prompts_dir = ".alex/prompts"
memory_schema = ".alex/memory/schema.json"
assets_sha256 = "SHA256SUMS"          # Required for signed organs; covers all provided assets
assets_sha256_digest = "sha256:..."   # Bound into signed canonical manifest JSON (prevents SHA256SUMS tampering)

[provides.expert_slice]               # Maps 1:1 to plugins/expert (`alex-expert`)
enabled = false
adapter = "qwen4_moe.nvfp4.v1"        # "qwen4_moe.nvfp4.v1" | "qwen4_moe.nvfp4.mini.v1"
release_dir = ".alex/expert/release"
anchor_file = ".alex/expert/anchor.json"
expected_release_digest = "0000000000000000000000000000000000000000000000000000000000000000" # 64-hex SHA3-256 release_digest from alex-expert (or sha3-256:<64-hex>)

[[subscribes]]
id = "inbound-messages"
topics = ["omni.message.*", "sip.inbound", "cron.followup"]
priority = 800                        # 0..=1000
route_mode = "wake_fractal_router"    # "ignore" | "listen_passively" | "run_workflow" | "wake_fractal_router" | "invoke_organ"
# workflow_id = "my_workflow"         # Required ONLY when route_mode == "run_workflow"
# handler_id = "my_handler"           # Required ONLY when route_mode == "invoke_organ"
default_effort = "low"                # "off" | "low" | "high" | "xhigh"
declared_workflows = ["lookup_quote"] # <= 64, feeds POST /v1/fractal/turn directly
debounce_ms = 800

[teardown]
policy = "lifo_strict"
drain_timeout_ms = 5000               # 1..=30000
rollback_expert_on_detach = true
```

### 2.2 Lifecycle Trait (`plugins/organ`)

- `verify(root, policy, coeffects) -> Result<VerifiedOrgan>`: validates schema, fail-closed Ed25519 signature (against pinned host pubkeys when configured), relative path containment (rejecting `..`, symlinks via `O_NOFOLLOW | O_NONBLOCK`, and hardlinks `nlink > 1`), `SHA256SUMS` asset digests, and coeffect satisfaction.
- `attach(verified, host) -> Result<AttachedOrgan, AttachError>`: transactionally executes `mount_expert_slice -> register_workflows -> register_prompts_and_tools -> register_routes -> bind_subscriptions`, pushing each inverse onto `TeardownHandle`. Failure at step `k` immediately unwinds `k-1..0` in LIFO order, returning any failed cleanup handle in `AttachError::pending_cleanup`.
- `on_coeffect_change(attached, snapshot, host) -> Result<(OrganState, Option<TeardownReceipt>)>`: reactively unwinds `Active -> Dormant(missing)` when a required capability vanishes, and re-attaches `Dormant -> Active` when all required capabilities return.
- `detach(attached, host) -> TeardownReceipt`: runs `TeardownHandle` unwind strictly in LIFO order on the live `AttachedOrgan` (moving it to `Detached` or `DetachingPending`). Offline CLI `alex-organ detach` separately removes the entry from the `flock`-locked `0600` (`O_NOFOLLOW | O_NONBLOCK`) persistent registry.

---

## 3. Primitive B — Real-Time Stimulus Bus & Ultra-Light Stimulus Router (`alex.stimulus.envelope.v1`)

> **Follow-up (`PR-C2`):** Not shipped in `PR-C1`; `PR-C1` ships Primitive A and the `OrganHost` subscription registration hooks consumed by `PR-C2`.

- **`EventEnvelope` (`alex.stimulus.envelope.v1`):** `{ schema, event_id, source, topic, subject_id, thread_id?, payload_ref, payload_sha256, priority (0..=1000), ttl_ms, emitted_at_ms, data_tier }` — keeps raw PII off the bus via `payload_ref` + `payload_sha256`.
- **`StimulusRouter` (CPU-only / Tier 0–2 gate, 0 GPU on ignore/listen/workflow):** checks TTL expiry, `data_tier` locality, per-subject debounce, topic glob + priority -> closed `StimulusDecision` (`ignore` | `listen_passively` | `run_workflow` | `wake_fractal_router(effort, declared_workflows)` | `invoke_organ`).
- **Standard Topic Roots:** `mic.audio.*`, `sip.call.*`, `omni.message.*`, `email.inbound.*`, `cron.tick.*`, `github.pr.*`, `webhook.*`.
