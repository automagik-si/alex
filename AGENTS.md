# Alex

Alex is a Rust agent runtime: a small Core (`crates/`) plus optional plugins (`plugins/`). This repository is public.
Pull request rules are in `CONTRIBUTING.md`; read them before opening or updating one.

## Boundaries

- **Core stays small.** Optional features go in `plugins/`, not in `crates/`. The reasons and the plugin contract are in
  `docs/rfcs/0001-core-and-plugins.md`.
- **Customer-neutral.** No customer, tenant, client or vendor-specific names, data or policies in code, tests, fixtures,
  docs, commits or pull requests.
- **New external crates** need a reason in the pull request. Prefer what the workspace already uses.
- **TLS uses `aws_lc_rs`.** CI fails if any `rustls` dependency pulls in `ring`.
- **The prompt prefix must stay byte-identical.** The system prompt and tool schemas are shared through the KV cache, so
  context never goes in the system prompt. Workspace, project instructions and the task go in the first user message
  (`crates/alex-harness/src/prompt.rs`, RFC 0001 section 3). Context that appears later is appended as a new user
  message, not edited into an earlier one.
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

- CI runs clippy with `-D warnings`, but only on Linux. Read every change `cargo clippy --fix` makes: it cannot see code for
  other systems, and has removed a macOS-only check and casts that macOS needs.
- CI does not build or test `apps/web`. After changing it, run `bun install --frozen-lockfile` in
  `apps/web`, then `scripts/local-gate.sh --skip-rust` from the root. The gate does not install packages.
- CI runs only on Linux, but releases also ship a macOS build. Guard platform-specific code, and test macOS-only changes on
  a Mac.
- The default test run skips the feature-gated tests in `plugins/serve`. Run them with
  `cargo test -p alex-serve --features mounts,live-tsx`. CI runs only part of them.
- `plugins/alex-harness-dsh/client.js` is generated and committed. After changing its source, run `npm ci` and
  `npm run build` in that folder. `npm test` there also needs the binaries, built from the root with
  `cargo build -p alex-harness --bin alex -p alex-serve --bin alex-serve`.

`scripts/local-gate.sh` is a fast subset of the Rust tests plus the web checks. It does not replace the workspace tests.

## Versions

Merges to `dev` publish a release on their own; a newer merge replaces one that is still building. The patch number is
counted from the commits (`scripts/version.sh`), so never edit it. To start a new minor version, set `version` in the
root `Cargo.toml` to `X.Y.0` in a pull request.

GitHub builds and publishes Linux only. A Mac then runs `scripts/release-mac.sh`, which adds the macOS build to the same
release. Until it finishes, `alex update` on macOS reports that the release has no prebuilt archive.
