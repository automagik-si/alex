---
name: alex-settings-forge
description: Create, validate, and hot-reload new dynamic Alex settings in `.alex/settings/<id>.json` (`alex.setting.v1`) so anything in the UI or behavior becomes live-switchable with zero permanent settings chrome.
---

# Alex Settings Forge (`alex.setting.v1`)

Alex has **zero permanent settings menus in the UI chrome**. Every preference — visual, animation, observability, or behavioral — lives in the Dynamic Settings Ontology under `<alex_dir>/repo/.alex/settings/` (definitions in `<id>.json`, active values in `values.json`) and hot-reloads into every connected browser tab via `GET /_alex/settings/events`.

## Workflow when a user asks to change or create a setting

1. **Inspect existing settings first** (`GET /_alex/settings`).
   - Built-ins already include:
     - `appearance.theme` (`night` | `day`)
     - `appearance.colors` (`enabled`, `ground`, `text`, `accent` — WCAG 2.2 AA enforced)
     - `experience.stream-animation` (`mode`: `instant` | `fade` | `word` | `syllable` | `typewriter`, `fade`, `speed_limit`, `units_per_sec`, `fade_ms`)
     - `observability.tool-calls` (`visible`, `expand_by_default`, `show_args`, `show_output`)
     - `observability.spawned-children` (`visible`, `expand_by_default`, `show_child_tools`)
     - `experience.telemetry-strip` (`show` | `compact` | `hide`)
     - `experience.motion` (`auto` | `full` | `reduced`)
     - `runtime.model` (`alex` | `alex-talk` | `alex-code` | `alex-eco`)
     - `dev.json-stream` (boolean)
     - `supervision.training-xray` (boolean)
   - If the setting already exists, update its active value via `PATCH /_alex/settings/<id>/value` with `{ "value": ... }`.

2. **If the setting does NOT exist yet, classify honestly across 2 paths:**

   ### Path A — Declarative Hot-Reload (instant, zero rebuild)
   Use this whenever the requested behavior can be expressed via one or more safe binding targets:
   - `css_var` — binds a CSS custom property (`--[a-z0-9-]+`, optional `template` like `"{{value}}px"` or `"{{value}}ms"`). Examples: `--column` (column width), `--radius-card`, `--stream-fade-ms`, typography scale, spacing, custom accent colors.
   - `dom_attr` — binds an attribute on `<html>` (`data-theme`, `data-telemetry`, `data-motion`, `data-stream-*`, or `data-alex-*`).
   - `runtime_knob` — binds an existing reactive runtime knob (`stream.*`, `observability.*`, `ui.*`, `runtime.*`, `supervision.*`).
   - `prompt_context` — injects a templated instruction into Alex's live system prompt (e.g., response verbosity, preferred language, bullet style, strict citation mode, tone).

   Forge a strict `alex.setting.v1` JSON manifest and persist via `PUT /_alex/settings/<id>`:
   ```json
   {
     "definition": {
       "schema": "alex.setting.v1",
       "id": "appearance.column-width",
       "category": "appearance",
       "label": "Largura da coluna",
       "description": "Controla a largura máxima da conversa em pixels.",
       "scope": "owner",
       "control": { "kind": "range", "min": 600, "max": 1040, "step": 20, "unit": "px" },
       "default": 720,
       "bindings": [
         { "target": "css_var", "name": "--column", "template": "{{value}}px" }
       ]
     },
     "value": 840,
     "commit_message": "settings(forge): add appearance.column-width"
   }
   ```
   - Every `PUT` is validated by the **Inner Ring** (strict `deny_unknown_fields`, safe IDs, finite range bounds, WCAG 2.2 AA `>= 4.5:1` text / `>= 3.0:1` accent contrast, zero script/HTML/CSS-injection patterns), atomically Git-committed in `IdentityRepo`, and broadcast over `/_alex/settings/events` so the browser hot-reloads the new setting and renders its inline `SettingControlCard` immediately.

   ### Path B — New Engine Hook Needed
   If the requested setting requires a genuinely new JS/WebGL/Audio/Rust primitive not yet exposed by `css_var`, `dom_attr`, `prompt_context`, or existing `runtime_knob` hooks:
   - Be transparent with the user.
   - Propose a scoped `code.delegate` / `alex-plugin-creator` task to add the new runtime hook and pair it with its `.alex/settings/<id>.json` descriptor.

## Hard Safety Rules (Inner Ring — Never Bypass)
- Never emit raw `<script>`, `javascript:`, `url(...)`, `@import`, or unvalidated CSS strings.
- Never allow custom color pairs below WCAG 2.2 AA (`4.5:1` text, `3.0:1` controls/accents).
- Never store secrets or tokens in `.alex/settings/` (this directory is Git-committed in `/alex/repo/`).
- Keep all mutations Owner-scoped (`PUT` / `PATCH` / `DELETE` require same-origin cookie + `X-Alex-Csrf`).
