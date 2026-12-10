# Governed PII Reveal Operations Runbook (`alex-dataguard pii`, RFC 0005)

> **Default posture:** `POST /api/pii/reveal` (`alex-dataguard pii serve-reveal`) starts **disabled (`enabled=false`)** and returns `503 {"error":"reveal_endpoint_disabled"}`. Enabling the endpoint (`--enable-reveal-endpoint`) is refused fail-closed by `RevealHttpServer::bind` unless **`transport=mtls`** (`--tls-cert`, `--tls-key`, and `--tls-client-ca`) is active.

---

## 1. Custody Layout, Single Custody UID & Trust Boundary (B7-1)

`alex-dataguard` writes `reveal.hwm.json` and store files atomically with mode **`0600` owned by the writing UID** (`write_private_atomic`). Separate OS UIDs writing `reveal.hwm.json` (for example, a distinct ingest UID running `pii scrub --blind`) would leave `reveal.hwm.json` unreadable (`0600`) to the reveal daemon and cause every reveal to fail closed (`503`).

Use **one dedicated custody UID (`alex-pii-custody`)** for all custody-side writers and the reveal daemon, while keeping backup/storage agents and auditors on separate unprivileged UIDs:

```text
/etc/alex-dataguard/custody/             # mode 0700, owner alex-pii-custody:alex-pii-custody (SEPARATE backup policy from store_dir!)
├── master.key                           # mode 0600, owner alex-pii-custody (master custody key, or use --passphrase-env + device.key)
└── reveal.hwm.json                      # mode 0600, owner alex-pii-custody (out-of-store monotonic HWM, SAME ACL as key)

/etc/alex-dataguard/reveal-tls/          # mode 0700, owner alex-pii-custody:alex-pii-custody
├── server.crt                           # mode 0644 (TLS server cert)
├── server.key                           # mode 0600 (TLS private key; refused inside store_dir)
└── client-ca.pem                        # mode 0644 (dedicated mTLS client CA bundle)

/var/lib/alex-dataguard/pii-store/       # mode 0700, owner alex-pii-custody:alex-pii-custody (NO key, NO HWM, NO TLS key inside!)
├── store.meta.json                      # mode 0600
├── mappings.json                        # mode 0600
├── reviewers.json                       # mode 0600
├── nonces.json                          # mode 0600
├── ledger.head.json                     # mode 0600 (ML-DSA-87 signed, hwm_bound=true)
└── pii_receipts.jsonl                   # mode 0600 (append-only hash-chained ML-DSA-87 audit ledger)
```

### Role Execution & Plain Trust-Boundary Statement

| Role | Execution Identity | Allowed Commands & Access |
|---|---|---|
| Reveal daemon (`alex-pii-reveal.service`) | Runs directly as `User=alex-pii-custody` | `pii serve-reveal` (reads `custody/master.key`, `reveal-tls/server.key`, `reveal-tls/client-ca.pem`; reads/writes `custody/reveal.hwm.json` and `pii-store/`). |
| Ingest / scrub worker | Scoped `sudo -u alex-pii-custody` (only `alex-dataguard pii scrub ...` and `purge-expired`) | Advances `pii-store/` and `custody/reveal.hwm.json` (including `scrub --blind`) as `alex-pii-custody` so `0600` atomic rewrites stay readable by the reveal daemon. |
| Break-glass governance operator | Scoped `sudo -u alex-pii-custody` | `pii init`, `pii register-viewer`, `pii revoke-viewer`, `pii rebaseline-hwm` via the exact same `ALEX_DATAGUARD_PII_HWM_FILE`. |
| Host backup / snapshot agent | Volume/filesystem snapshot of the dedicated `pii-store/` mount, OR a scoped `sudo -u alex-pii-custody` export script restricted solely to `/var/lib/alex-dataguard/pii-store/` | Backs up/restores `pii-store/` ONLY; **zero write access** and **zero read access** to `/etc/alex-dataguard/custody/` or `reveal-tls/` (which reside on a separate mount/backup policy). |
| Independent auditor | Separate read-only UID (`alex-pii-auditor`) | Runs `pii audit-verify` against a read-only replica/export of `pii-store/` (or via scoped read-only `sudo -u alex-pii-custody alex-dataguard pii audit-verify ...`) with an out-of-band pinned ledger public key or `signing_pks_hash` (**zero access** to `custody/` or `reveal-tls/`). |

- **Plain scope disclosure:** Because `alex-pii-reveal`, ingest, and break-glass operator commands all execute as `alex-pii-custody`, any role holding that UID can also read `reveal-tls/server.key`. This does **not** widen the Gate B D1 trust boundary, because those roles already hold the master custody key (`custody/master.key`).
- **Store/backup writer boundary:** Any host backup agent, storage operator, or compromised process outside `alex-pii-custody` that can write to or restore `pii-store/` has **zero access** to `/etc/alex-dataguard/custody/` (neither `master.key` nor `reveal.hwm.json`).
- **Never** place `master.key`, `device.key`, `reveal.hwm.json`, or `server.key` inside `--store DIR` (or link them into `--store DIR` via symlinks/hard links — all refused fail-closed).

---

## 2. Single Canonical `ALEX_DATAGUARD_PII_HWM_FILE` Everywhere

Export **one identical path** in the `alex-pii-reveal.service` unit, every `sudo -u alex-pii-custody` wrapper, and every operator shell:

```bash
export ALEX_DATAGUARD_PII_HWM_FILE=/etc/alex-dataguard/custody/reveal.hwm.json
```

Rules:
1. **Never point two services or operators at different HWM files** for the same store (until signed `hwm_id` pinning lands in issue #92, writing to a second HWM path advances the wrong file without advancing the reveal daemon's mark).
2. **Never pass `--no-high-water-mark` in production.** Once `hwm_bound = true` is signed in `ledger.head.json`, `alex-dataguard` refuses every write and reveal without an attached HWM even if `--no-high-water-mark` is passed.
3. **Record every governance head and recovery event off-host:** After every `init`, `register-viewer`, `revoke-viewer`, `scrub --blind`, or `rebaseline-hwm`, record in an **off-host append-only audit log / ticketing system**:
   - The resulting `(seq, head_hash)` (use `--json` on `rebaseline-hwm` / `audit-verify` to capture `seq` and `head_hash`).
   - Every revoked viewer `aid1:...` fingerprint and every `(tenant_id, conversation_hmac)` marked `--blind` (`pii.scrub` receipts do not carry a blind flag, so the off-host log is authoritative for blind replay in Section 4).

---

## 3. Transport & mTLS Policy (`alex-dataguard pii serve-reveal`)

Mandatory controls enforced by `alex-dataguard pii serve-reveal`:
- **mTLS mandatory whenever enabled (B7-3):** `RevealHttpServer::bind` refuses `--enable-reveal-endpoint` unless `--tls-cert`, `--tls-key`, and `--tls-client-ca` are all configured and startup logs `transport=mtls`. Plaintext HTTP is refused by default and refused unconditionally on non-loopback binds.
- **Dedicated client CA & revocation policy (R7-8):**
  - Issue operator/gateway client certificates from a **dedicated mTLS client CA** used exclusively for `alex-dataguard pii serve-reveal` (never a general-purpose org/mesh CA).
  - Because `rustls` WebPKI does not query CRL/OCSP online, **revoking a compromised client cert requires rotating `--tls-client-ca`** (issuing fresh short-lived client certs under a new CA and restarting `alex-pii-reveal` with the new `--tls-client-ca` bundle; also immediately run `pii revoke-viewer` for that viewer's Automagik ID fingerprint).
  - **No TLS-terminating shared proxy:** clients MUST terminate mTLS directly at `alex-dataguard pii serve-reveal` (or pass through L4 TCP/SNI without terminating TLS) so every client's `client_key` is its own verified `mtls:sha256:<leaf_cert_sha256>`. `X-Forwarded-For`, `X-Real-IP`, and ephemeral ports are **never** used.
- **Streaming 64 KiB cap:** `Content-Length > 65536` and `Transfer-Encoding: chunked` streams exceeding 64 KiB abort mid-stream with `413 {"error":"payload_too_large"}` before buffering.
- **Zero error echo & no-store headers:** all responses return static JSON bodies with `Cache-Control: no-store, no-cache, must-revalidate, max-age=0`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`, and `Connection: close`.

Example systemd invocation (keep `--enable-reveal-endpoint` **omitted** until pre-flight verification passes, and confirm startup logs `transport=mtls`):

```bash
# Runs as User=alex-pii-custody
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
  # Add --enable-reveal-endpoint ONLY after pre-flight checklist passes and startup prints transport=mtls.
```

---

## 4. Backup-Restore Recovery Procedure (Mandatory Trigger & Strict Order, B7-2)

> **CRITICAL — Backup Exclusion & Mandatory Trigger:**
> 1. **Exclude `custody/reveal.hwm.json` from any backup or snapshot restore set that includes `pii-store/`.** Keep `custody/` on a separate backup policy/volume.
> 2. **NEVER rely solely on `RollbackDetected` (`503`) to tell you a restore happened.** A full host, VM, or volume restore that brings back `custody/` alongside `pii-store/` restores a stale `reveal.hwm.json` matching the old store — **silently undoing every viewer revocation and blind-conversation marking applied after the backup** with ZERO error from the local HWM!
> 3. **ANY restore of `pii-store/`, `custody/`, or the host/VM is a MANDATORY trigger for this entire section with all services stopped**, including verification against your **off-host `(seq, head_hash)` record** before starting services.

Follow this exact sequence (**stop services -> restore -> re-apply revokes & blinds -> re-baseline live HWM -> off-host head audit -> start**):

1. **Stop all writers and the reveal service** (`alex-pii-reveal.service` and all ingest cron/workers). Keep them stopped until Step 7.
2. **Collect post-backup governance events & off-host head record** from your out-of-band ticket log / archived ledger replica:
   - The last known off-host `(expected_seq, expected_head)` recorded before the incident/restore.
   - Every viewer `aid1:...` fingerprint revoked after the backup timestamp.
   - Every `(tenant_id, conversation_hmac)` marked blind after the backup timestamp.
3. **Inspect `pii-store/` against the pre-incident off-host head BEFORE deciding whether to overwrite it:**
   - **Check the live store first** (critical on a custody-only or host/VM restore so you never overwrite a healthy up-to-date store!):
     ```bash
     sudo -u alex-pii-custody alex-dataguard pii audit-verify \
       --store /var/lib/alex-dataguard/pii-store \
       --expected-signing-pks-hash "<pinned-sha3-256-hex>" \
       --expected-seq "<pre-incident-seq>" \
       --expected-head "<pre-incident-head-sha3-512-hex>" \
       --json
     ```
   - **Case A — Custody-only restore (store is intact and matches `<pre-incident-seq>` / `<pre-incident-head>`):** Do **NOT** overwrite `pii-store/` from backup (doing so would lose post-backup mappings and registrations). Skip Step 4 and proceed directly to Step 5 (`rebaseline-hwm --json`) to rebuild `custody/reveal.hwm.json` from the verified live store head!
   - **Case B — Store or full host/VM rollback (`pii-store/` is lost, corrupted, or behind `<pre-incident-seq>` / `<pre-incident-head>`):** Restore the coherent `pii-store/` backup snapshot if needed (all files together: `store.meta.json`, `mappings.json`, `reviewers.json`, `nonces.json`, `ledger.head.json`, `pii_receipts.jsonl`; verify `0700`/`0600` owned by `alex-pii-custody:alex-pii-custody`). Do **NOT** restore `custody/reveal.hwm.json` from the store backup — leave the live `reveal.hwm.json` untouched so `alex-pii-reveal` stays hard-blocked (`503`) throughout Step 4, and proceed to Step 4 to replay every post-backup revocation and blind marking.
4. **Re-apply every post-backup revocation and blind marking using a temporary offline staging HWM** (Case B only; owned by `alex-pii-custody`, `0600`, keeping live `reveal.hwm.json` untouched):
   ```bash
   STAGING_HWM=/etc/alex-dataguard/custody/recovery-staging.hwm.json
   sudo -u alex-pii-custody rm -f "$STAGING_HWM"

   # 4a. Initialize staging HWM on the restored store (live reveal.hwm.json stays untouched!)
   sudo -u alex-pii-custody alex-dataguard pii rebaseline-hwm \
     --store /var/lib/alex-dataguard/pii-store \
     --key-file /etc/alex-dataguard/custody/master.key \
     --high-water-file "$STAGING_HWM" \
     --reason "OPS_SUPPORT:INC-1234 staging restore before re-applying revokes"

   # 4b. Re-apply EVERY viewer revocation that occurred after the backup
   sudo -u alex-pii-custody alex-dataguard pii revoke-viewer \
     --store /var/lib/alex-dataguard/pii-store \
     --key-file /etc/alex-dataguard/custody/master.key \
     --high-water-file "$STAGING_HWM" \
     --fingerprint "aid1:<revoked-fingerprint>"

   # 4c. Re-apply EVERY post-backup blind-calibration conversation marking
   sudo -u alex-pii-custody alex-dataguard pii scrub \
     --store /var/lib/alex-dataguard/pii-store \
     --key-file /etc/alex-dataguard/custody/master.key \
     --high-water-file "$STAGING_HWM" \
     --tenant "<tenant-id>" \
     --conversation "<blind-conversation-hmac>" \
     --blind \
     --text "blind calibration restore marker"
   ```
5. **Re-baseline the live `ALEX_DATAGUARD_PII_HWM_FILE` ONLY AFTER Step 3 (Case A) or Step 4 (Case B) is complete**, capture the new `seq` and `head_hash` from `--json`, and remove the staging HWM:
   ```bash
   sudo -u alex-pii-custody \
     ALEX_DATAGUARD_PII_HWM_FILE=/etc/alex-dataguard/custody/reveal.hwm.json \
     alex-dataguard pii rebaseline-hwm \
       --store /var/lib/alex-dataguard/pii-store \
       --key-file /etc/alex-dataguard/custody/master.key \
       --high-water-file /etc/alex-dataguard/custody/reveal.hwm.json \
       --reason "OPS_SUPPORT:INC-1234 verified restore with post-backup revokes re-applied" \
       --json

   sudo -u alex-pii-custody rm -f "$STAGING_HWM"
   ```
   Record the `seq` and `head_hash` fields from the JSON output above into your off-host audit log as the new authoritative head.
6. **Verify the final ledger independently** (running via `sudo -u alex-pii-custody` on the live `0700` store or from the read-only auditor replica) using the out-of-band pinned `signing_pks_hash` AND the post-rebaseline `(seq, head_hash)` recorded in Step 5:
   ```bash
   sudo -u alex-pii-custody alex-dataguard pii audit-verify \
     --store /var/lib/alex-dataguard/pii-store \
     --expected-signing-pks-hash "<pinned-sha3-256-hex>" \
     --expected-seq "<post-rebaseline-seq>" \
     --expected-head "<post-rebaseline-head-sha3-512-hex>" \
     --json
   ```
   Confirm `"valid": true`, `"pii_leak_findings": 0`, `"head_anchor_verified": true`, and (in Case B) that every re-applied `pii.viewer_revoke` and blind `pii.scrub` receipt is present before the final `pii.hwm_rebaseline` receipt.
7. **Start ingest workers and `alex-pii-reveal.service`** only after Step 6 passes completely (and verify startup prints `transport=mtls`).

---

## 5. Pre-Flight Checklist Before Enabling `--enable-reveal-endpoint`

- [ ] One dedicated custody UID (`alex-pii-custody`) owns `/etc/alex-dataguard/custody/`, `/etc/alex-dataguard/reveal-tls/`, and `/var/lib/alex-dataguard/pii-store/` (`0700`/`0600`), while backup agents and auditors run under separate UIDs with zero access to `custody/`.
- [ ] `custody/reveal.hwm.json` is excluded from backup/restore sets that include `pii-store/`, and an off-host `(seq, head_hash)` log is active.
- [ ] `ALEX_DATAGUARD_PII_HWM_FILE` is identical across `alex-pii-reveal.service` and every `sudo -u alex-pii-custody` ingest/operator command.
- [ ] Dedicated mTLS client CA (`--tls-client-ca`) is configured with no shared TLS-terminating proxy; startup prints `transport=mtls`.
- [ ] Out-of-band pinned `signing_pks_hash` (or `ledger_mldsa87.pk`) is recorded in auditor storage and `pii audit-verify --expected-seq ... --expected-head ...` passes cleanly.
- [ ] Backup-restore drill (stop -> restore -> re-apply revokes & blinds -> `rebaseline-hwm` -> `audit-verify` against off-host head -> start) verified in staging.

---

## 6. Tracked Non-Blocking Follow-Up Hardening

- **#83:** Roll-forward recovery if a crash occurs between ledger append and state/HWM write.
- **#84:** Master-key MAC authentication and `intent.ts <= now` check on `purge.intent.json`.
- **#91:** Dedicated signed `pii.hwm_bind` ledger receipt when transitioning `hwm_bound: false -> true`.
- **#92:** Signed `hwm_id` pinning inside `ledger.head.json` and `HighWaterMark` MAC.
- **#94:** Transport P3 residuals (`127.0.0.0/8` loopback mask, pre-handshake slot isolation, `spawn_blocking`, `SIGTERM` + accept backoff, strict chunk-size parsing, TLS 1.3-only + handshake failure accounting).
