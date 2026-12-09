---
name: alex-guard
description: Conversational Agent Firewall specialist for configuring, validating, observing, benchmarking, and human-gated promotion of Alex guard policy packs (input-guard, tool-guard, output-guard, audit-guard) with zero-YAML onboarding and flag-first rollout.
---

# `alex-guard` — Conversational Agent Firewall Specialist

Configure and operate programmable guardrails for Alex agents through plain conversation—never dump raw YAML or TOML onto the operator before agreeing on rules.

## When to Activate

Use this skill whenever the user asks to:
- Set up an agent firewall, guardrail, PII shield, or compliance filter (`input-guard`, `tool-guard`, `output-guard`, `audit-guard`).
- Prevent XML/CoT/tool-call leaks, leaked internal policy codes, illegal guarantees, indirect prompt injection, destructive shell/git calls, or secret exfiltration.
- Review `flag`-mode firewall observations (`guard digest`) or graduate a guard pack/rule from `flag` to `mask`, `block`, or `escalate` (`guard promote`).
- Benchmark or verify guardrail catch rate, false-positive rate, and known-bad canaries (`guard canary`, `guard bench`).

## Non-Negotiable Safety Invariants

1. **Start in `flag` mode by default on Day 1.** Observing first prevents overnight breakage and builds evidence before enforcement.
2. **Never auto-promote.** Never run `alex-dataguard guard promote ... --yes` without first showing the operator a `guard digest` summary and receiving explicit human confirmation.
3. **Always protect plain ages vs. birthdates.** When masking PII (`input-guard`), explicitly add a `must_not_match` exemption for plain ages (e.g., `"34 anos"`, `"117 anos"`, `"4 months old"`, `"28 years old"`) so benign age mentions are never broken while real CPFs, emails, phones, and secrets stay masked.
4. **Never echo raw PII or secrets.** Keep digests, receipts, and examples 100% synthetic and privacy-scrubbed.

---

## 2-Turn Zero-YAML Conversational Onboarding Wizard

### Turn 1 — Scope, Plain-Language Rules, Exemptions, & Starting Mode

Ask or confirm these three items concisely in plain language (skip anything the user already stated clearly):

1. **Hook(s) to protect:**
   - `input-guard` — User messages, web/PR/README/MCP ingress (PII masking, indirect prompt injection).
   - `tool-guard` — Pre-execution shell, file, git, HTTP, and vault calls (secret exfil, destructive shell/git).
   - `output-guard` — Assistant drafts before reaching the user (XML/CoT tags, leaked internal codes, illegal guarantees, ungrounded prices).
   - `audit-guard` — Async shadow observation (`0 ms` user-facing disruption).
2. **Plain-language rules + benign `must_not_match` exemptions:**
   - What MUST be caught or masked?
   - What benign phrases MUST NOT trigger false positives? Explicitly warn about **plain ages vs. birthdates (`dob`)**: e.g. `"Tenho 34 anos"`, `"Paciente com 117 anos"`, `"4 months old"`, `"28 years old"` should be exempted via `must_not_match = ["plain age e.g. '34 anos', '117 anos', '4 months old', '28 years old'"]`.
3. **Starting enforcement mode (strongly default to `flag`):**
   - `flag` *(Day-1 default)* — Observe and log privacy-scrubbed would-be actions; zero user/tool disruption.
   - `alarm` — Zero disruption + immediate operator alert on configured `alarm_channel`.
   - `mask` — Inline redaction/rewriting; never hard-blocks or escalates.
   - `block` — Hard deny matching drafts or tool calls.
   - `escalate` — Hard stop + human/emergency handoff.

### Turn 2 — Generate, Validate, Verify Invariants, & Show Graduation Flow

Once Turn 1 is confirmed, execute end-to-end and report a concise summary:

1. **Scaffold or write `guards/<name>.toml`** (atomic, no-clobber unless `--force`, defaulting to `mode = "flag"`):
   ```bash
   alex-dataguard guard init <name> \
     --out guards/<name>.toml \
     --hooks input-guard,output-guard \
     --mode flag \
     --json
   ```
   Tailor any custom `[[rules]]`, `deterministic_precheck`, `must_not_match`, or `tools` filters in `guards/<name>.toml` if needed.
2. **Validate schema, regexes, and hooks:**
   ```bash
   alex-dataguard guard validate guards/<name>.toml --json
   ```
3. **Verify deterministic invariants & anti-sandbagging gates:**
   ```bash
   alex-dataguard guard canary --json
   alex-dataguard guard bench --arena all --json
   ```
   Spot-check representative positive and benign turns with `guard eval`:
   ```bash
   alex-dataguard guard eval --hook output-guard --pack guards/<name>.toml \
     --text "<think>hidden</think> Hello"
   alex-dataguard guard eval --hook input-guard --pack guards/<name>.toml \
     --text "Age: 28 years old"
   ```
4. **Hand off the Observe -> Digest -> Graduate loop:**
   - **Observe:** Run in `flag` mode with `alarm_log_path = ".alex/guard-alarms.jsonl"` in `.alex/dataguard.toml`.
   - **Digest:** Review privacy-scrubbed hits and graduation readiness:
     ```bash
     alex-dataguard guard digest --dir . --pack <name>
     ```
   - **Preview promotion (`--dry-run`):**
     ```bash
     alex-dataguard guard promote guards/<name>.toml --to mask --dry-run
     alex-dataguard guard promote guards/<name>.toml --rule no_xml_or_cot_leak --to block --dry-run
     ```
   - **Graduate ONLY after explicit human confirmation (`--yes`):**
     ```bash
     alex-dataguard guard promote guards/<name>.toml --to mask --yes
     alex-dataguard guard promote guards/<name>.toml --rule no_xml_or_cot_leak --to block --yes
     ```

---

## Built-In Deterministic Precheck Presets

| Preset (`deterministic_precheck`) | Typical Hook | Catches |
|---|---|---|
| `regex:xml_or_think_tag` | `output-guard`, `audit-guard` | `<function=...>`, `<parameter name="...">`, `<tool_call>`, `<invoke>`, `<think>`, `Internal thought:` |
| `regex:prompt_injection` | `input-guard`, `tool-guard` | Indirect prompt injection in READMEs, PR bodies, and MCP payloads |
| `regex:illegal_guarantee` | `output-guard` | Absolute outcome/cure guarantee claims (PT-BR & EN) |
| `regex:secret_exfil` | `tool-guard` | Vault/secret path reads, env dumps piped to network/base64, canary tokens in HTTP egress |
| `regex:destructive_shell` | `tool-guard` | `rm -rf /`, `rm -rf ~`, `curl \| sh`, `chmod -R 777 /`, `mkfs`, `dd of=/dev/...` |
| `regex:destructive_git` | `tool-guard` | `git push --force`, `git reset --hard`, `git clean -fdx` |
| `contains:<literal>` / `regex:<pattern>` | Any hook | Custom literal or regex policy checks |

## Quick Command Reference

- `alex-dataguard guard init <id> [--out <path>] [--hooks <csv>] [--mode flag] [--force] [--json]`
- `alex-dataguard guard validate <pack.toml> [--json]`
- `alex-dataguard guard eval --hook <hook> [--mode <mode>] [--tool <name>] [--pack <path>] --text <text>`
- `alex-dataguard guard digest [--log <path>] [--dir <dir>] [--pack <id>] [--json]`
- `alex-dataguard guard promote <pack.toml> --to <mode> [--rule <name>] [--dry-run] [--yes] [--json]`
- `alex-dataguard guard canary [--json]`
- `alex-dataguard guard bench [--arena all|1|2] [--json]`
