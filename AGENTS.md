# Alex

Alex is a Rust agent runtime: a small Core (`crates/`) plus optional plugins (`plugins/`). This repository is public.
Pull request rules are in `CONTRIBUTING.md`; read them before opening or updating one.

## Boundaries

- **Core stays small.** Optional features go in `plugins/`, not in `crates/`. The reasons and the plugin contract are in
  `docs/rfcs/0001-core-and-plugins.md`.
- **Customer-neutral.** No customer, tenant or client names, data or policies in code, tests, fixtures, docs, commits or
  pull requests.
- **New external crates** need a reason in the pull request. Prefer what the workspace already uses.
- **TLS uses `aws_lc_rs`.** CI fails if any `rustls` dependency pulls in `ring`.
- **The prompt prefix must stay byte-identical.** The system prompt and tool schemas are shared through the KV cache, so
  repository, task and session context goes in the first user message, never in the system prompt
  (`crates/alex-harness/src/prompt.rs`, RFC 0001 section 3).
- **Secrets under `/run/arca-secrets/` are read in memory only.** Never copy them to `~/.alex` or `/data`, because those
  volumes get exported.

## Where things live

| What | Where |
|------|-------|
| The `alex` binary: agent loop, tools, prompts, compaction, plugin loader | `crates/alex-harness` |
| Terminal interface | `crates/alex-tui` |
| Model client and catalog, sign-in, updater | `crates/alex-agentd` |
| Wire protocol | `crates/alex-protocol` |
| Voice signal processing | `crates/alex-voice` (the audio plugin's crate is `alex-voice-plugin`, in `plugins/voice`) |
| HTTP server and app-server | `plugins/serve` |
| Web app, with Bun and Vite | `apps/web` |
| Automagik plugin | `plugins/alex-harness-dsh` |
| Decisions | `docs/rfcs/`. Check a document's status line: several are drafts, not shipped behaviour |

## Checks

While working, test the crate you changed: `cargo test -p <crate>`. Before opening a pull request, run the commands in
`CONTRIBUTING.md`. Some checks are easy to miss:

- CI does not run clippy, so a clippy failure shows up only if you run it.
- CI does not build or test `apps/web`. After changing it, run `scripts/local-gate.sh --skip-rust`.
- CI runs the workspace tests on Linux and macOS. Guard platform-specific code.
- `plugins/serve` has features the default test run skips:
  `cargo test -p alex-serve --features mounts,live-tsx --test escape_velocity_e2e`.
- `plugins/alex-harness-dsh/client.js` is generated and committed. In that folder, run `npm run build` after changing its
  source, then `npm test`.

`scripts/local-gate.sh` is a fast subset of the Rust tests plus the web checks. It does not replace the workspace tests.

## Versions

Every merge to `dev` publishes a release. The patch number is counted from the commits (`scripts/version.sh`), so never
edit it. To start a new minor version, set `version` in the root `Cargo.toml` to `X.Y.0` in a pull request.
