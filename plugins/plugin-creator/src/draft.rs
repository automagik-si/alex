//! Draft generator and prose Cordis creator playbook for `alex-plugin-creator`.

use alex_tools_js::contract::{is_valid_egress_host, is_valid_secret_name, is_valid_tool_name};
use anyhow::{Result, bail};

pub const CREATOR_PLAYBOOK_MD: &str = r#"# Alex Plugin Creator Playbook (Operator-Only Cordis Mode)

> Never load `alex-plugin-creator` on customer turns. Customer turns run strictly `alex-tools-js --locked`.

## 5-Entry Corpo Leve Specialist Contract
```
SOUL.md
rules/*.md
flows/*.md
tools/*.js
.alex/{alex.lock, pipeline.toml}
```

## Tool Creation Loop
1. **Draft** (`alex-plugin-creator draft <name> --host <fqdn>`):
   - Single-file ES module `tools/<name>.js` exporting static `meta`, inline `examples`, and `export default async function run(args, ctx)`.
   - Zero `fs`, `process`, `require`, `eval`, or `fetch`.
   - Use `ctx.http({ method, url, headers, body })`, `ctx.secret("NAME")` (opaque host-side header handle only), and `ctx.fail("CODE", "message")`.
2. **Offline Shadow Verify** (`alex-plugin-creator verify tools/<name>.js --tenant <8-base32> --service <slug>`):
   - Runs all 5 offline gates with zero live network: static audit, inline `FixtureTransport` replay, 4-fault CORE-008 chaos injection + mutation kill, a scan of the outputs for the canary secret (with `--dataguard-bin <path>` also for secrets and personal data), and canonical Arca `tool_attest` v1 payload check.
3. **Passkey Attestation** (ONLY when `httpWrite: true` or `allowPiiUnscrub: true`):
   - `alex-plugin-creator attest tools/<name>.js --tenant <8-base32> --service <slug> --json` prints `payload` and `argsDigest`. Get them approved in Arca and save both with the receipt, `passkeyReceipt`, as one JSON record.
   - Pure read-only tools (`httpWrite: false`, `allowPiiUnscrub: false`) require zero Passkey ceremony.
4. **Lock & Hot-Load** (`alex-plugin-creator load tools/<name>.js`, plus `--attestation <record>` for a tool from step 3):
   - Re-runs the verification (give `--dataguard-bin` here too, or personal data is not scanned), pins `sha256:<64hex>` in `.alex/alex.lock`, and emits an append-only tail `<tool_disclosure>` block for `>=99%` Radix KV cache preservation.
   - The record must match the tool's source and flags. `load` keeps a copy at `.alex/attestations/<name>.tool_attest.json` and its `argsDigest` in the lockfile.
   - The runtime compares each source file with its pinned hash. It does not read the attestation again.
   - Customer runtime hot-swaps between turns via static dispatcher `tools_js_reload`.
"#;

/// Render a clean, valid single-file `tools/<name>.js` skeleton that passes all 5 offline
/// verification gates out-of-the-box.
pub fn draft_tool_source(
    name: &str,
    description: &str,
    egress_hosts: &[String],
    secrets: &[String],
    http_write: bool,
    allow_pii_unscrub: bool,
) -> Result<String> {
    if !is_valid_tool_name(name) {
        bail!("invalid tool name `{name}` (must match ^[a-z][a-z0-9_]{{0,63}}$)");
    }
    let desc = if description.trim().is_empty() {
        format!("Custom sandboxed tool `{name}`.")
    } else {
        description.trim().to_string()
    };
    let host = if egress_hosts.is_empty() {
        "api.example.com".to_string()
    } else {
        for h in egress_hosts {
            if !is_valid_egress_host(h) {
                bail!("invalid egress host `{h}` (must be lowercase FQDN, no wildcards/IPs)");
            }
        }
        egress_hosts[0].clone()
    };
    let mut hosts_list: Vec<String> = if egress_hosts.is_empty() {
        vec![host.clone()]
    } else {
        egress_hosts.to_vec()
    };
    hosts_list.sort();
    hosts_list.dedup();

    let mut secrets_list = secrets.to_vec();
    for s in &secrets_list {
        if !is_valid_secret_name(s) {
            bail!("invalid secret name `{s}` (must match ^[A-Z][A-Z0-9_]{{0,63}}$)");
        }
    }
    secrets_list.sort();
    secrets_list.dedup();

    let method = if http_write { "POST" } else { "GET" };
    let hosts_json = serde_json::to_string(&hosts_list)?;
    let secrets_json = serde_json::to_string(&secrets_list)?;
    let desc_json = serde_json::to_string(&desc)?;
    let auth_header_line = if let Some(sec) = secrets_list.first() {
        format!("      Authorization: `Bearer ${{ctx.secret(\"{sec}\")}}`,\n")
    } else {
        String::new()
    };
    let body_line = if http_write {
        "    body: { query },\n"
    } else {
        ""
    };

    Ok(format!(
        r#"// Single-file sandboxed Alex tool (`tools/{name}.js`).
// Verify offline with: alex-plugin-creator verify tools/{name}.js

export const meta = {{
  name: "{name}",
  description: {desc_json},
  parameters: {{
    type: "object",
    required: ["query"],
    properties: {{
      query: {{ type: "string", description: "Input lookup key" }}
    }}
  }},
  egressHosts: {hosts_json},
  secrets: {secrets_json},
  httpWrite: {http_write},
  allowPiiUnscrub: {allow_pii_unscrub}
}};

export const examples = [
  {{
    name: "happy_path",
    args: {{ query: "sample-123" }},
    fixtures: [
      {{
        method: "{method}",
        url: "https://{host}/v1/items/sample-123",
        status: 200,
        json: {{ id: "sample-123", label: "Example item" }}
      }}
    ],
    expect: {{
      ok: true,
      contains: {{ id: "sample-123", label: "Example item" }}
    }}
  }},
  {{
    name: "empty_query_rejected",
    args: {{ query: "" }},
    fixtures: [],
    expect: {{
      ok: false,
      errorCode: "INVALID_QUERY"
    }}
  }}
];

export default async function run(args, ctx) {{
  const query = String(args?.query ?? "").trim();
  if (!query || !/^[a-zA-Z0-9_-]{{1,64}}$/.test(query)) {{
    return ctx.fail("INVALID_QUERY", "query must be 1..64 alphanumeric, dash, or underscore chars");
  }}
  const resp = await ctx.http({{
    method: "{method}",
    url: `https://{host}/v1/items/${{query}}`,
    headers: {{
      Accept: "application/json",
{auth_header_line}    }},
{body_line}  }});
  if (!resp.ok) {{
    return ctx.fail("UPSTREAM_HTTP_ERROR", `Upstream returned HTTP ${{resp.status}}`);
  }}
  const data = resp.json;
  if (!data || typeof data !== "object" || !data.id || !data.label) {{
    return ctx.fail("UPSTREAM_INCOMPLETE_SCHEMA", "Upstream response missing required id/label fields");
  }}
  return {{
    id: String(data.id),
    label: String(data.label)
  }};
}}
"#
    ))
}
