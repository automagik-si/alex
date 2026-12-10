# RFC 0005 — Platform-Wide Governed PII Pseudonymization Store & Automagik ID Temporary Reveal

- **Status:** Implemented (`plugins/vault` + `plugins/dataguard`)
- **Scope:** `plugins/vault` + `plugins/dataguard` (`0 B` added to `crates/alex-harness`, `RING_ZERO=OK`)
- **License:** Apache-2.0 (100% clean-room Rust implementation built on `alex-vault` `alex-pqc-v1`)
- **Customer Neutrality:** 100% platform-wide, zero tenant/vendor-specific terms or policies

## 1. Motivation & LGPD Positioning

Real-time scrubbing (`[PII_<CATEGORY>_<HEX12>]`) protects upstream LLM providers and downstream analytics from raw personal data, while still letting authorized operators inspect specific redacted fields when a legitimate business or compliance need arises (dispute resolution, regulator inquiry, escalated human handoff verification).

Following the ANPD *Estudo Técnico sobre Anonimização de Dados na LGPD* and *Guia de Anonimização e Pseudonimização*:

1. **This is reversible pseudonymization, never anonymization.** Pseudonymized records remain regulated personal data under LGPD.
2. **The tag-to-value mapping store is personal data and receives vault-grade custody:** per-tenant authenticated encryption at rest, zeroized key material, strict TTL retention, tamper-evident hash-chained post-quantum signed receipts, and fail-closed reveal governance.
3. **Blind calibration stays strictly blind:** evaluation and blind-review queues (`blind_calibration`) are enforced via a master-key-authenticated `blind_conversations` MAC plus per-entry `blind` AAD binding so reviewers never see raw PII or classifier hints and on-disk tampering fails closed.

## 2. Cryptographic & Security Invariants

All cryptographic primitives reuse `alex-vault` (`alex-pqc-v1`, FIPS 203/204/205 + RFC 8452 `AES-256-GCM-SIV` + `SHA3-512` + `CanonEncoder`) and `aws-lc-rs` (Ed25519 + HMAC-SHA256), adding **zero new third-party dependencies**.

### 2.1 Domain-Isolated Signatures (`plugins/vault/src/crypto.rs`)
Two distinct signing contexts are added to `SigDomain`:
- `SigDomain::PiiReceipt` (`b"alex-dataguard.v1.pii-receipt"`) — signs every append-only PII audit ledger receipt (`ML-DSA-87`).
- `SigDomain::PiiRevealGrant` (`b"alex-dataguard.v1.pii-reveal-grant"`) — domain-separates viewer-signed temporary reveal requests (`Ed25519` or `ML-DSA-87`).

Cross-domain signature substitution between `Manifest`, `Receipt`, `Checkpoint`, `ExpertRelease`, `PiiReceipt`, and `PiiRevealGrant` is mathematically rejected.

### 2.2 Per-Tenant Key Custody & AAD-Bound Mapping Entries
- Each tenant owns freshly minted `TenantKeyMaterial` (`aes_key: [u8; 32]` + `pepper: [u8; 32]`, `ZeroizeOnDrop`), sealed under the store's master custody key (`KeyFile` `0600` 32-byte key stored **strictly outside `store_dir`** in a separate custody domain excluded from store backups, or `PassphraseKdf` via `alex-vault` `Argon2id` + optional external device factor also strictly outside `store_dir`) using `AES-256-GCM-SIV` — **never persisted in plaintext inside `store_dir`**. The CLI refuses any `--key-file` or `--device-key-file` resolving inside `store_dir`.
- Store governance state (`reviewers.json`, `blind_conversations` inside `mappings.json`, and `nonces.json`) is authenticated with domain-separated `HMAC-SHA256` MACs derived from the master custody key and `store_id` and verified on open and reload under `store.lock`.
- Every mapping entry is sealed with **AES-256-GCM-SIV** (`alex_vault::crypto::aead_seal`) using canonical Associated Authenticated Data (`CanonEncoder("alex-dataguard.v1.pii-entry")`) binding:
  1. `tenant_id`
  2. `conversation_hmac`
  3. `tag`
  4. `category`
  5. `expires_at_unix` (0 = no expiry)
  6. `covered_categories` (when overlapping detections span multiple PII categories)
  7. `blind` (when scrubbed in a blind-calibration conversation)
- Any cross-tenant swap, cross-conversation transplant, tag/category substitution, blind-flag stripping, or on-disk TTL extension tamper fails AEAD authentication immediately.

### 2.3 Collision-Safe Deterministic Tagging & TTL Expiry
- Base tag: `[PII_<CATEGORY>_<12HEX>]` derived from `HMAC-SHA256(tenant.pepper, category || ":" || normalized_value)`.
- If a tag slot already holds a live entry for the same normalized plaintext, `put` is idempotent.
- If a tag slot holds a live entry for a **different** normalized plaintext, the incumbent is **never overwritten**: the tag is extended deterministically (`+2` hex chars per collision hop via `HMAC-SHA256(pepper, base_tag || 0x00 || norm || 0x00 || counter_le)`, up to `MAX_COLLISION_ATTEMPTS = 64`), recording a plaintext-free `CollisionFlag`.
- Expired mappings (`now >= expires_at_unix`) resolve strictly as `unmatched` and are never returned; `purge-expired` reclaims them and logs a signed `pii.purge` receipt.

### 2.4 Cryptographic Viewer Identity & Reveal Authorization
Reveal requests require a valid cryptographic signature from a registered viewer key (never a trust-on-header string). Authorized viewers are registered via `pii register-viewer` and revoked via `pii revoke-viewer`, with every registration, ACL update, and revocation recorded in a signed ledger receipt (`pii.viewer_register` / `pii.viewer_revoke`) and protected by a master-key-derived MAC over `reviewers.json`:
- `automagik_sub`: operator-asserted subject identifier bound to the viewer's registered public key at registration time (OIDC `id_token` / `~/.alex/credentials.json` attestation is deferred to the post-v1 Automagik ID integration phase).
- `key_alg`: `"ed25519"` (WebAuthn / passkey / device key) or `"ml-dsa-87"` (PQC vault key).
- `public_key_b64`: viewer's raw public key bytes.
- `viewer_fingerprint`: deterministic canonical **`aid1:<32-char-hex>`** derived via `SHA3-256(CanonEncoder("alex-automagik-id.v1.fingerprint", automagik_sub, key_alg, public_key_b64))`.
- `allowed_tenants`: explicit non-empty allowlist (empty = deny-all, fail-closed).
- `allowed_categories`: optional category allowlist (empty = all categories permitted for allowed tenants).
- `max_ttl_secs`: clamped to platform hard ceiling **`MAX_REVEAL_TTL_SECS = 300`** (5 minutes; default 60s).

Every `SignedRevealRequest` carries:
- `viewer_fingerprint` (must match registered viewer AND recomputed canonical fingerprint)
- `tenant_id` (must be in `viewer.allowed_tenants`)
- `conversation_hmac` (strictly scoped to one conversation — no global dumps)
- `tags: Vec<String>` (explicit bounded list, `1..=32`, **zero wildcards `*`**)
- `reason: String` (`8..=240` chars, scanned by deterministic `alex-dataguard` detector so raw PII cannot be smuggled into the audit ledger via `reason`)
- `ttl_secs: u64` (`1..=min(viewer.max_ttl_secs, 300)`)
- `context_mode: String` (`"blind_calibration"` is **hard-refused** before audit/decrypt!)
- `nonce: String` (single-use anti-replay nonce persisted in consumed-nonce ledger)
- `issued_at_unix: u64` (bounded to `±60s` clock skew against `now`)
- `signature_b64: String` (verified over `CanonEncoder("alex-dataguard.v1.pii-reveal-grant")` with `SigDomain::PiiRevealGrant`)

### 2.5 Fail-Closed Audit-Before-Decrypt & Independent Verification
1. Every `pii.scrub`, `pii.reveal`, `pii.reveal_denied`, `pii.purge`, `pii.viewer_register`, and `pii.viewer_revoke` event is recorded under a cross-process advisory `flock` lock (`store.lock`) in append-only `0600` + `O_NOFOLLOW` + `fsync` `pii_receipts.jsonl` with:
   - Strictly monotonic `seq`
   - `prev_hash` (`SHA3-512`, genesis = 128 zeros)
   - `event_hash = SHA3-512(CanonEncoder("alex-dataguard.v1.pii-receipt-event", ...))`
   - `ml_dsa_87_sig_b64` (`SigDomain::PiiReceipt`)
   - Signed monotonic tail anchor `ledger.head.json` (`0600` + parent-dir `fsync`) enabling O(1) tail verification on append and detecting full-file deletion or tail truncation during `audit-verify`
   - **Zero plaintext PII anywhere in the ledger** (all receipt metadata including `policy_version`, `tenant_id`, and `reason` is scanned before append).
2. **Strict Reveal & Purge Ordering (Fail-Closed):**
   - Authorize viewer signature, fingerprint, nonce, clock skew, tenant/category ACL, non-blind context, and PII-free reason (`8..=240` Unicode characters). Denied attempts record a best-effort sanitized `pii.reveal_denied` receipt (never containing `reason`, and releasing zero plaintext even if the ledger is unwritable).
   - Verify requested tags exist and are unexpired in the specified `(tenant_id, conversation_hmac)`.
   - **Persist consumed nonce (`0600` + `fsync` + parent-dir `fsync`) and atomically append + `fsync` `RevealReceipt` to `pii_receipts.jsonl` FIRST** (holding `store.lock`).
   - **ONLY after `fsync` succeeds**, re-check live expiry and decrypt the requested tags into `Zeroizing<String>` spans and return the ephemeral `RevealSessionResponse`.
   - If the ledger append or `fsync` fails for any reason, decryption is **aborted** and zero plaintext is released. Likewise, `purge-expired` persists a durable `purge.intent.json` (tracking `mappings_deleted` and re-verifying `is_expired_at(intent.ts) && created_at_unix <= intent.ts` before deleting on resume) so crashes, concurrent re-scrubs, or unwritable-ledger retries never delete live mappings, double-count, or lose deletion counts.
3. **`alex-dataguard pii audit-verify`:** Independently walks genesis → head (taking a lock-consistent snapshot on live stores) verifying monotonic `seq`, `prev_hash`, recomputed `SHA3-512` `event_hash`, every `ML-DSA-87` signature against the store's signing public key, signed `ledger.head.json` completeness (detecting tail truncation or deleted ledger), AND runs deterministic PII canary detection over every serialized receipt row (failing if any raw PII appears in the ledger). Note that `ledger.head.json` alone cannot detect a full backup restore that rolls both `pii_receipts.jsonl` and `ledger.head.json` back to an identical earlier signed state; for restored stores, retain `(seq, head_hash)` out of band and pass `--expected-seq N --expected-head HEX`.

## 3. CLI Surface (`alex-dataguard pii ...`)

```text
alex-dataguard pii init --store DIR --tenant ID (--key-file EXTERNAL_PATH | --passphrase-env VAR) [--device-key-file EXTERNAL_PATH] [--json]
alex-dataguard pii register-viewer --store DIR --sub SUB --alg ed25519|ml-dsa-87 --pubkey-file PATH --tenants CSV [--categories CSV] [--max-ttl SECS] (--key-file PATH | --passphrase-env VAR) [--json]
alex-dataguard pii revoke-viewer --store DIR --fingerprint AID1 (--key-file PATH | --passphrase-env VAR) [--json]
alex-dataguard pii scrub --store DIR --tenant ID --conversation HMAC (--text TEXT | --file PATH) [--ttl SECS] [--policy-version VER] [--blind] (--key-file PATH | --passphrase-env VAR) [--json]
alex-dataguard pii reveal --store DIR --request FILE (--key-file PATH | --passphrase-env VAR) [--json]
alex-dataguard pii purge-expired --store DIR --tenant ID (--key-file PATH | --passphrase-env VAR) [--json]
alex-dataguard pii audit-verify --store DIR [--pubkey-file PATH] [--expected-seq N --expected-head HEX] [--json]
```

## 4. Web UI Post-v1 Governed Reveal Seam (Not Enabled on Blind Queues)

When enabled post-v1 on authorized inspection views (explicitly disabled on `Para revisar` blind calibration queues):
- Default rendering remains 100% pseudonymized (`[PII_*]` pills).
- Unlock flow posts a viewer-signed `SignedRevealRequest` to `POST /api/pii/reveal`, which invokes `alex-dataguard pii reveal` and responds with `Cache-Control: no-store, no-cache, must-revalidate, max-age=0` and `Pragma: no-cache`.
- Frontend holds revealed spans strictly in transient React component state with automatic countdown zeroing on TTL expiry, drawer close, route change, or `document.visibilitychange === "hidden"` — never written to `localStorage`, `sessionStorage`, IndexedDB, or logs.

## 5. Secondary Assessment: Egress Firewall (`sigil-egress`)

- **Already covered in `automagik-si/alex`:**
  - Blind secret injection & FQDN pinning: `plugins/tools-js` + `plugins/vault` (PR #45 / PR #51).
  - Tool-call secret exfiltration blocking: `plugins/dataguard/src/tool_guard.rs` (PR #58 / PR #64, 100% Canary Arena kill rate).
  - Container/VM network egress isolation: Arca Living Box microVM network namespaces.
- **Narrow remaining gap (separate future optional plugin, non-blocking):** A local `HTTPS_PROXY` HTTP `CONNECT` observe-first domain allowlist proxy for bare-metal shell subprocesses running outside Arca microVMs. Kept cleanly out of scope for RFC 0005 so governed PII custody ships lean and focused.
