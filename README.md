# Alex

[![CI](https://github.com/automagik-si/alex/actions/workflows/ci.yml/badge.svg)](https://github.com/automagik-si/alex/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Alex is a coding agent for the terminal, written in Rust. It reads and edits files, runs commands, looks at images and
hands work to parallel workers. It is one program of about 12 MB. Everything optional (a server, voice, MCP tools, a
sandbox) is a plugin that is downloaded only when you use it.

## Install

Linux (`x86_64`) and macOS (Apple Silicon):

```bash
curl -fsSL https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh | bash
```

Other ways, with the same script:

```bash
... | bash -s -- --edge                      # newest commit on `dev`, already built
... | bash -s -- --version v0.6.9            # one exact version
... | bash -s -- --from-source --ref dev     # compile it yourself (needs Rust)
```

Update later with `alex update`; `alex update --check` only looks.

## Start

```bash
alex login            # sign in with Automagik ID
alex                  # open Alex in this folder
alex "Summarize the crates in this workspace in 3 bullets."
alex help             # and `alex help run`, `alex help run limits`, ...
```

Use your own key, and optionally the gateway it belongs to:

```bash
alex login --api-key KEY --base-url https://gateway.example/v1
```

`alex whoami` shows who is signed in and where the key is sent. `alex logout` forgets both.

## Models

| Model | For |
|---|---|
| `alex` | the default, paid |
| `alex-eco` | lowest energy use and cost |
| `alex-free` | the free community tier |

Choose one with `-m`, for example `alex -m alex-eco "..."`. `alex models` lists what your endpoint offers, and any other
model ID works too. `--fast` is a paid speed mode for `alex` only; with the other two it stops with an error instead of
costing money.

## Plugins

`alex plugins` lists them. Running one, such as `alex serve`, downloads it the first time and checks its signature.

| Plugin | What it adds |
|---|---|
| `mcp` | pair external tools and MCP servers |
| `serve` | a server for apps, editors and the web interface (`alex daemon`, `alex app-server`) |
| `bridges` | run Codex or Claude Code on Alex's models (`alex codex`, `alex claude`) |
| `sandbox` | limits what Alex can touch; portable boxes |
| `voice` | live conversation by microphone |
| `workflow` | repeatable multi-step workflows |
| `dataguard` | keeps personal data and secrets out of prompts |
| `simworld` | practice worlds with simulated people |
| `bench` | measure models and agents |

More plugins live in [`plugins/`](plugins) and are not released yet.

## Make it yours

- **Project instructions:** Alex reads `AGENTS.md` in the folder it works in.
- **Who Alex is:** replace the system prompt with `.alex/SYSTEM.md` in a project, or `~/.alex/SYSTEM.md` for all of them.
- **Your own workers:** put a plain Markdown file in `.alex/tasks/<name>.md` or `~/.alex/tasks/<name>.md`.

## Your data

Alex keeps its files in `~/.alex/`; the saved key can be read only by you. Every request asks the provider not to store
the conversation (`"store": false`). What a provider really keeps is up to that provider.

## Work on Alex

```bash
./install.sh --symlink          # build this checkout and link it into ~/.local/bin
cargo test -p <crate>
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the rules, [AGENTS.md](AGENTS.md) shows where things live, [docs/rfcs](docs/rfcs)
holds the decisions, and [ROADMAP.md](ROADMAP.md) what comes next.

## License

[Apache License 2.0](LICENSE)
