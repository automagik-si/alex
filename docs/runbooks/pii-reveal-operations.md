# Governed PII Reveal Operations Runbook (`alex-dataguard pii`, RFC 0005)

> **Default posture:** `POST /api/pii/reveal` (`alex-dataguard pii serve-reveal`) starts **disabled (`enabled=false`)** and returns `503 {"error":"reveal_endpoint_disabled"}` until an operator explicitly enables it after verifying every control in this runbook.

---

## 1. Custody Layout, Trust Boundary & ACLs

Place the out-of-store high-water mark (`reveal.hwm.json`) **beside the master key file** with the **exact same restrictive filesystem ACL**, strictly outside `--store DIR` and strictly outside the write boundary of any unprivileged store/backup writer. Scope the TLS server private key (`server.key`) **exclusively** to `alex-pii-reveal` in its own `0700` directory so ingest workers and operators cannot read the TLS key.

```text
/etc/alex-dataguard/custody/             # mode 0700, owner root:alex-custody (separate volume/ACL from store_dir!)
├── master.key                           # mode 0600 (master custody key, or use --passphrase-env + device.key)
└── reveal.hwm.json                      # mode 0600 (out-of-store monotonic high-water mark, SAME ACL as key)

/etc/alex-dataguard/reveal-tls/          # mode 0700, owner alex-pii-reveal:alex-pii-reveal ONLY
├── server.crt                           # mode 0644 (TLS server cert)
├── server.key                           # mode 0600 (TLS private key — readable ONLY by alex-pii-reveal; refused inside store_dir)
└── client-ca.pem                        # mode 0644 (mTLS client CA bundle for operator/gateway certs)

/var/lib/alex-dataguard/pii-store/       # mode 0700, store_dir (NO key, NO HWM, NO TLS key inside!)
├── store.meta.json                      # mode 0600
├── mappings.json                        # mode 0600
├── reviewers.json                       # mode 0600
├── nonces.json                          # mode 0600
├── ledger.head.json                     # mode 0600 (ML-DSA-87 signed, hwm_bound=true)
└── pii_receipts.jsonl                   # mode 0600 (append-only hash-chained ML-DSA-87 audit ledger)
```

### Trust Boundary (Custody Dir vs. Store / Backup Writer)

The security guarantee of Gate B Option A relies on separating **custody state** (`/etc/alex-dataguard/custody/`) from **store/backup state** (`/var/lib/alex-dataguard/pii-store/`):
- Backup agents, snapshot restore jobs, and any unprivileged storage-layer operator that can write to or restore `pii-store/` MUST have **zero write access** (and ideally zero read access) to `/etc/alex-dataguard/custody/`.
- Because `reveal.hwm.json` shares the exact same custody directory and ACL as `master.key`, an attacker who tampers with or rolls back `pii-store/` cannot forge, delete, or roll back `reveal.hwm.json`; `alex-pii-reveal` and every HWM-attached writer fail closed with `RollbackDetected` (`503`).

### Service Identity Ownership

| Identity / Role | Allowed Commands | Custody & TLS Access |
|---|---|---|
| `alex-pii-ingest` (dedicated ingest/scrub worker) | `pii scrub`, `pii scrub --blind`, `pii purge-expired` | Accesses `custody/` (`master.key` + `reveal.hwm.json` via canonical `ALEX_DATAGUARD_PII_HWM_FILE`) so every `scrub --blind` advances `blind_gen` atomically under `store.lock`. **Zero access** to `reveal-tls/server.key`. |
| `alex-pii-reveal` (reveal HTTPS/mTLS daemon) | `pii serve-reveal` | Accesses `custody/` (`master.key` + `reveal.hwm.json`) AND **exclusive** read access to `reveal-tls/server.key` (+ `server.crt`, `client-ca.pem`). |
| `alex-pii-operator` (break-glass governance shell) | `pii init`, `pii register-viewer`, `pii revoke-viewer`, `pii rebaseline-hwm` | Accesses `custody/` via exact same `ALEX_DATAGUARD_PII_HWM_FILE`. **Zero access** to `reveal-tls/server.key`. |
| `alex-pii-auditor` (independent verifier) | `pii audit-verify --pubkey-file ...` or `--expected-signing-pks-hash ...` | Read-only access to `pii-store/` + out-of-band pinned ledger public key / hash (**zero access** to `custody/` or `reveal-tls/`). |

> **Never** store `master.key`, `device.key`, `reveal.hwm.json`, or `server.key` inside `--store DIR`, and never link them into `--store DIR` via symlinks or hard links (all refused fail-closed by `alex-dataguard`).

---

## 2. Single Canonical `ALEX_DATAGUARD_PII_HWM_FILE` Everywhere

Export **one identical path** in every operator shell profile, systemd unit, and container environment that touches the store:

```bash
export ALEX_DATAGUARD_PII_HWM_FILE=/etc/alex-dataguard/custody/reveal.hwm.json
```

Rules:
1. **Never point two services or operators at different HWM files** for the same store (until signed `hwm_id` pinning lands in issue #92, pointing an operator at a second HWM path advances the wrong file without advancing the reveal service's mark).
2. **Never pass `--no-high-water-mark` in production.** Once a store is initialized or synced with an HWM (`hwm_bound = true` in signed `ledger.head.json`), `alex-dataguard` refuses every write and reveal without an attached HWM even if `--no-high-water-mark` is passed.
3. Verify the environment variable is exported before running any governance command (`register-viewer`, `revoke-viewer`, `scrub --blind`, `purge-expired`):
   ```bash
   test -n "${ALEX_DATAGUARD_PII_HWM_FILE:-}" && ls -l "$ALEX_DATAGUARD_PII_HWM_FILE"
   ```

---

## 3. Transport Deployment (`alex-dataguard pii serve-reveal`)

Mandatory transport controls enforced by `alex-dataguard pii serve-reveal`:
- **TLS + mTLS required on any non-loopback bind:** always pass `--tls-cert`, `--tls-key`, and `--tls-client-ca` (mTLS). Plaintext HTTP is refused by default and refused unconditionally on non-loopback addresses.
- **Non-rotatable `client_key`:** rate limiting keys on `mtls:sha256:<leaf_cert_sha256>` when `--tls-client-ca` is set (or canonical TCP peer IP `peer:<ip>` otherwise). `X-Forwarded-For`, `X-Real-IP`, and ephemeral TCP ports are **never** used. Do **not** terminate TLS at an untrusted shared proxy that collapses all clients onto one loopback IP without mTLS.
- **Streaming 64 KiB cap:** `Content-Length > 65536` and `Transfer-Encoding: chunked` streams exceeding 64 KiB are aborted mid-stream with `413 {"error":"payload_too_large"}` before buffering.
- **Zero error echo & no-store headers:** all responses return static JSON bodies with `Cache-Control: no-store, no-cache, must-revalidate, max-age=0`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`, and `Connection: close`.
- **Disabled by default:** omitting `--enable-reveal-endpoint` keeps the server bound for health/TLS verification while returning `503 {"error":"reveal_endpoint_disabled"}` on every `POST /api/pii/reveal`.

Example systemd invocation (keep `--enable-reveal-endpoint` **omitted** until pre-flight verification passes):

```bash
ALEX_DATAGUARD_PII_HWM_FILE=/etc/alex-dataguard/custody/reveal.hwm.json \
alex-dataguard pii serve-reveal \
  --store /var/lib/alex-dataguard/pii-store \
  --key-file /etc/alex-dataguard/custody/master.key \
  --bind 127.0.0.1:8443 \
  --tls-cert /etc/alex-dataguard/reveal-tls/server.crt \
  --tls-key /etc/alex-dataguard/reveal-tls/server.key \
  --tls-client-ca /etc/alex-dataguard/reveal-tls/client-ca.pem \
  --rate-limit-max 10 \
  --rate-limit-window 60
  # Add --enable-reveal-endpoint ONLY after pre-flight checklist passes.
```

---

## 4. Backup-Restore Recovery Procedure (Strict Order — Zero-Window Fail-Closed!)

> **CRITICAL:** Restoring an older backup of `pii-store/` causes the live out-of-store HWM (`reveal.hwm.json`) to refuse all operations with `RollbackDetected` (`503`). **NEVER re-baseline the live `ALEX_DATAGUARD_PII_HWM_FILE` before re-applying every revocation and blind-conversation marking that occurred after the backup timestamp.** Keeping the live `reveal.hwm.json` untouched until after revokes are re-applied guarantees that even an accidental restart of `alex-pii-reveal` mid-recovery still fails closed (`503`).

Follow this exact sequence (**restore -> re-apply revokes -> re-baseline live HWM**):

1. **Stop all writers and the reveal service** (`alex-pii-reveal` and `alex-pii-ingest`).
2. **Collect post-backup governance events** from your out-of-band ticket log / archived ledger replica:
   - Every viewer `aid1:...` fingerprint revoked after the backup timestamp.
   - Every `(tenant_id, conversation_hmac)` marked blind after the backup timestamp.
3. **Restore the coherent `pii-store/` backup snapshot** (all files together: `store.meta.json`, `mappings.json`, `reviewers.json`, `nonces.json`, `ledger.head.json`, `pii_receipts.jsonl`; verify `0700`/`0600` permissions). **Leave the live `reveal.hwm.json` untouched** so `alex-pii-reveal` stays hard-blocked (`503`) throughout step 4.
4. **Re-apply every post-backup revocation and blind marking using a temporary offline staging HWM** (inside the custody dir, `0600`), then delete the staging file:
   ```bash
   STAGING_HWM=/etc/alex-dataguard/custody/recovery-staging.hwm.json
   rm -f "$STAGING_HWM"

   # 4a. Initialize staging HWM on the restored store (live reveal.hwm.json remains untouched!)
   alex-dataguard pii rebaseline-hwm \
     --store /var/lib/alex-dataguard/pii-store \
     --key-file /etc/alex-dataguard/custody/master.key \
     --high-water-file "$STAGING_HWM" \
     --reason "OPS_SUPPORT:INC-1234 staging restore before re-applying revokes"

   # 4b. Re-apply EVERY viewer revocation that occurred after the backup
   alex-dataguard pii revoke-viewer \
     --store /var/lib/alex-dataguard/pii-store \
     --key-file /etc/alex-dataguard/custody/master.key \
     --high-water-file "$STAGING_HWM" \
     --fingerprint "aid1:<revoked-fingerprint>"

   # 4c. Re-apply EVERY post-backup blind-calibration conversation marking
   #     (advances `blind_gen` and marks the conversation permanently non-revealable)
   alex-dataguard pii scrub \
     --store /var/lib/alex-dataguard/pii-store \
     --key-file /etc/alex-dataguard/custody/master.key \
     --high-water-file "$STAGING_HWM" \
     --tenant "<tenant-id>" \
     --conversation "<blind-conversation-hmac>" \
     --blind \
     --text "blind calibration restore marker"
   ```
5. **Re-baseline the live `ALEX_DATAGUARD_PII_HWM_FILE` ONLY AFTER all post-backup revocations and blinds are applied**, and remove the staging HWM:
   ```bash
   export ALEX_DATAGUARD_PII_HWM_FILE=/etc/alex-dataguard/custody/reveal.hwm.json

   alex-dataguard pii rebaseline-hwm \
     --store /var/lib/alex-dataguard/pii-store \
     --key-file /etc/alex-dataguard/custody/master.key \
     --high-water-file "$ALEX_DATAGUARD_PII_HWM_FILE" \
     --reason "OPS_SUPPORT:INC-1234 verified restore with post-backup revokes re-applied"

   rm -f "$STAGING_HWM"
   ```
6. **Verify the restored ledger independently** using the out-of-band pinned ledger public key or `signing_pks_hash` (never rely on `--allow-self-attested-key` in production):
   ```bash
   alex-dataguard pii audit-verify \
     --store /var/lib/alex-dataguard/pii-store \
     --expected-signing-pks-hash "<pinned-sha3-256-hex>" \
     --json
   ```
   Confirm `"valid": true`, `"pii_leak_findings": 0`, `"head_anchor_verified": true`, and that every re-applied `pii.viewer_revoke` receipt is present before the final `pii.hwm_rebaseline` receipt.
7. **Start `alex-pii-ingest` and `alex-pii-reveal`** only after Step 6 passes completely.

---

## 5. Pre-Flight Checklist Before Enabling `--enable-reveal-endpoint`

- [ ] `master.key` (or passphrase + `device.key`) and `reveal.hwm.json` reside in `custody/` outside `store_dir` (`0700`/`0600`), and `reveal-tls/server.key` is readable ONLY by `alex-pii-reveal`.
- [ ] `ALEX_DATAGUARD_PII_HWM_FILE` is identical across `alex-pii-ingest`, `alex-pii-reveal`, and every operator shell.
- [ ] `--tls-cert`, `--tls-key`, and `--tls-client-ca` (mTLS) are configured; `--allow-insecure-loopback-http` is NOT used.
- [ ] Out-of-band pinned `signing_pks_hash` (or `ledger_mldsa87.pk`) is recorded in auditor storage and `pii audit-verify` passes cleanly.
- [ ] Backup-restore drill (restore -> re-apply revokes -> `rebaseline-hwm` -> `audit-verify`) verified in staging.

---

## 6. Tracked Non-Blocking Follow-Up Hardening

- **#83:** Roll-forward recovery if a crash occurs between ledger append and state/HWM write.
- **#84:** Master-key MAC authentication and `intent.ts <= now` check on `purge.intent.json`.
- **#91:** Dedicated signed `pii.hwm_bind` ledger receipt when transitioning `hwm_bound: false -> true`.
- **#92:** Signed `hwm_id` pinning inside `ledger.head.json` and `HighWaterMark` MAC.
