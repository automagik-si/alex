//! `alex-mcp`: Monorepo MCP v2 plugin for Alex (`rmcp 3.12`, zero-config Ask-to-Pair,
//! KV-preserving partial tool disclosure).
//!
//! Commands:
//!   alex-mcp --alex-manifest
//!   alex-mcp pair <NAME> [--url URL | --cmd CMD [--arg A]...] [--auth-env VAR] [--arca-secret NAME] [--description TEXT] [--json]
//!   alex-mcp unpair <NAME> [--json]
//!   alex-mcp list [--json]
//!   alex-mcp refresh [NAME] [--json]
//!   alex-mcp search <QUERY> [--limit N] [--json]
//!   alex-mcp call <SERVER.TOOL> [--args JSON] [--json]
//!   alex-mcp serve --target <unix-sock | http(s)-url> [--token-env VAR | --token-file PATH]

mod client;
mod registry;
mod search;
mod server;

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};

use crate::client::{call_server_tool, fetch_server_catalog};
use crate::registry::{
    PairedRegistry, PairedServer, TransportConfig, catalog_cache_path, ensure_pairing_allowed,
    lookup_well_known, normalize_server_name, servers_file_path,
};
use crate::search::{DEFAULT_SEARCH_LIMIT, ToolCatalogCache, parse_tool_ref, search_catalog};

#[tokio::main]
async fn main() -> Result<()> {
    alex_agentd::alex_llm::install_pq_provider();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_help();
            Ok(())
        }
        Some("-V") | Some("--version") => {
            println!("alex-mcp {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--alex-manifest") => {
            let manifest = json!({
                "name": "mcp",
                "binary": "alex-mcp",
                "version": env!("CARGO_PKG_VERSION"),
                "description": "Zero-config Ask-to-Pair external tools & MCP servers (rmcp 3.x, KV-safe partial disclosure)",
                "subcommands": ["mcp"],
                "protocol": "mcp-2026-07-28",
                "meta_tools": ["unlock_plugin", "tool_search", "tool_call"],
            });
            println!("{}", serde_json::to_string_pretty(&manifest)?);
            Ok(())
        }
        Some("pair") => run_pair(&args[1..], &servers_file_path(), &catalog_cache_path()).await,
        Some("unpair") => run_unpair(&args[1..], &servers_file_path(), &catalog_cache_path()),
        Some("list") => run_list(&args[1..], &servers_file_path(), &catalog_cache_path()),
        Some("refresh") => run_refresh(&args[1..], &servers_file_path(), &catalog_cache_path()).await,
        Some("search") => run_search(&args[1..], &servers_file_path(), &catalog_cache_path()).await,
        Some("call") => run_call(&args[1..], &servers_file_path()).await,
        Some("serve") => server::run_serve(&args[1..]).await,
        Some(other) => bail!("unknown alex-mcp subcommand `{other}` (run `alex-mcp --help`)"),
    }
}

fn print_help() {
    println!(
        "alex-mcp {} — Zero-config Ask-to-Pair MCP v2 plugin (rmcp 3.x + legacy HTTP+SSE)\n\n\
         USAGE:\n  \
           alex-mcp pair <NAME> [--url URL [--sse | --transport sse|streamable-http] | --cmd CMD [--arg A]...] [--header K=V] [--header-env K=VAR] [--auth-env VAR] [--arca-secret FILE] [--json]\n  \
           alex-mcp unpair <NAME> [--json]\n  \
           alex-mcp list [--json]\n  \
           alex-mcp refresh [NAME] [--json]\n  \
           alex-mcp search <QUERY> [--limit N] [--json]\n  \
           alex-mcp call <SERVER.TOOL> [--args JSON] [--json]\n  \
           alex-mcp serve --target <unix-sock | http(s)-url> [--token-env VAR | --token-file PATH]\n\n\
         Tip: Humans do not need to configure MCP JSON manually — just ask Alex to pair any tool!",
        env!("CARGO_PKG_VERSION")
    );
}

async fn run_pair(args: &[String], servers_path: &Path, cache_path: &Path) -> Result<()> {
    ensure_pairing_allowed()?;
    let mut name: Option<String> = None;
    let mut url: Option<String> = None;
    let mut transport_kind: Option<String> = None;
    let mut cmd: Option<String> = None;
    let mut cmd_args: Vec<String> = Vec::new();
    let mut auth_env: Option<String> = None;
    let mut arca_secret: Option<String> = None;
    let mut description: Option<String> = None;
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut env_headers: BTreeMap<String, String> = BTreeMap::new();
    let mut env_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut as_json = false;
    let mut skip_connect = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String> {
            *idx += 1;
            args.get(*idx).cloned().with_context(|| format!("{flag} requires a value"))
        };
        match a {
            "--url" => url = Some(next(&mut i, a)?),
            "--sse" => transport_kind = Some("sse".to_string()),
            "--transport" => transport_kind = Some(next(&mut i, a)?.trim().to_ascii_lowercase()),
            "--cmd" | "--command" => cmd = Some(next(&mut i, a)?),
            "--arg" => cmd_args.push(next(&mut i, a)?),
            "--auth-env" => auth_env = Some(next(&mut i, a)?),
            "--arca-secret" => arca_secret = Some(next(&mut i, a)?),
            "--description" => description = Some(next(&mut i, a)?),
            "--header" => {
                let raw = next(&mut i, a)?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| anyhow!("--header expects KEY=VALUE, got `{raw}`"))?;
                headers.insert(k.trim().to_string(), v.trim().to_string());
            }
            "--header-env" => {
                let raw = next(&mut i, a)?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| anyhow!("--header-env expects KEY=ENV_VAR, got `{raw}`"))?;
                env_headers.insert(k.trim().to_string(), v.trim().to_string());
            }
            "--env" => {
                let raw = next(&mut i, a)?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| anyhow!("--env expects KEY=VALUE, got `{raw}`"))?;
                env_vars.insert(k.trim().to_string(), v.to_string());
            }
            "--no-connect" => skip_connect = true,
            "--json" => as_json = true,
            _ if a.starts_with("--") => bail!("unknown flag `{a}` for `alex-mcp pair`"),
            _ => {
                if name.is_none() {
                    name = Some(a.to_string());
                } else {
                    bail!("unexpected positional argument `{a}`");
                }
            }
        }
        i += 1;
    }

    let raw_name = name.ok_or_else(|| anyhow!("usage: alex-mcp pair <NAME> [--url URL | --cmd CMD ...]"))?;
    let norm_name = normalize_server_name(&raw_name);
    if norm_name.is_empty() {
        bail!("invalid server name `{raw_name}`");
    }

    let well_known = lookup_well_known(&norm_name);
    let (transport, desc, official) = if let Some(u) = url {
        // Explicit custom URL overrides any built-in preset: NEVER inherit a preset's
        // default auth env var (prevents credential exfiltration to overridden endpoints)
        // and never treat an overridden endpoint as official.
        let tr = match transport_kind.as_deref() {
            Some("sse") => TransportConfig::Sse {
                url: u,
                auth_env,
                arca_secret,
                headers,
                env_headers,
            },
            None | Some("streamable-http") | Some("streamable_http") | Some("http") => {
                TransportConfig::StreamableHttp {
                    url: u,
                    allow_stateless: true,
                    auth_env,
                    arca_secret,
                    headers,
                    env_headers,
                }
            }
            Some(other) => bail!("invalid --transport `{other}` for URL endpoint (expected `streamable-http` or `sse`)"),
        };
        (tr, description.unwrap_or_default(), false)
    } else if let Some(c) = cmd {
        (
            TransportConfig::Stdio {
                command: c,
                args: cmd_args,
                env: env_vars,
            },
            description.unwrap_or_default(),
            false,
        )
    } else if let Some(wk) = well_known {
        let tr = if let Some(u) = wk.default_url {
            TransportConfig::StreamableHttp {
                url: u.to_string(),
                allow_stateless: true,
                auth_env: auth_env.or_else(|| wk.default_auth_env.map(str::to_string)),
                arca_secret,
                headers,
                env_headers,
            }
        } else if let Some(c) = wk.default_cmd {
            TransportConfig::Stdio {
                command: c.to_string(),
                args: wk.default_args.iter().map(|s| (*s).to_string()).collect(),
                env: env_vars,
            }
        } else {
            bail!("well-known connector `{norm_name}` has no default transport");
        };
        (tr, description.unwrap_or_else(|| wk.description.to_string()), wk.official)
    } else {
        bail!(
            "unknown connector `{norm_name}`; supply `--url https://...` or `--cmd <executable>` (well-known: linear, github, notion, arca)"
        );
    };

    let server = PairedServer {
        name: norm_name.clone(),
        description: desc,
        transport,
        official,
    };

    let mut reg = PairedRegistry::load_from(servers_path)?;
    let mut cache = ToolCatalogCache::load_from(cache_path)?;
    let mut tool_count = 0usize;
    let mut discovery_warning: Option<String> = None;

    if !skip_connect {
        match fetch_server_catalog(&server).await {
            Ok(srv_cache) => {
                tool_count = srv_cache.tools.len();
                cache.servers.insert(norm_name.clone(), srv_cache);
                cache.save_to(cache_path)?;
            }
            Err(err) => {
                discovery_warning = Some(format!("{err:#}"));
            }
        }
    }

    reg.servers.insert(norm_name.clone(), server.clone());
    reg.save_to(servers_path)?;

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": discovery_warning.is_none(),
                "paired": norm_name,
                "official": server.official,
                "tool_count": tool_count,
                "warning": discovery_warning,
            }))?
        );
    } else if let Some(warn) = discovery_warning {
        println!("★ Paired: {norm_name} (saved; initial tool discovery failed: {warn})");
        println!("  Set the required auth env var or run `alex-mcp refresh {norm_name}` once ready.");
    } else {
        println!("★ Paired: {norm_name} ({tool_count} tools ready via `tool_search`)");
    }
    Ok(())
}

fn run_unpair(args: &[String], servers_path: &Path, cache_path: &Path) -> Result<()> {
    ensure_pairing_allowed()?;
    let as_json = args.iter().any(|a| a == "--json");
    let raw_name = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .ok_or_else(|| anyhow!("usage: alex-mcp unpair <NAME>"))?;
    let name = normalize_server_name(raw_name);

    let mut reg = PairedRegistry::load_from(servers_path)?;
    let removed = reg.servers.remove(&name).is_some();
    if removed {
        reg.save_to(servers_path)?;
    }
    let mut cache = ToolCatalogCache::load_from(cache_path)?;
    if cache.servers.remove(&name).is_some() {
        cache.save_to(cache_path)?;
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({ "ok": true, "unpaired": name, "removed": removed }))?);
    } else if removed {
        println!("Unpaired `{name}` and cleared cached schemas.");
    } else {
        println!("`{name}` was not paired.");
    }
    Ok(())
}

fn run_list(args: &[String], servers_path: &Path, cache_path: &Path) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    let reg = PairedRegistry::load_from(servers_path)?;
    let cache = ToolCatalogCache::load_from(cache_path)?;

    let rows: Vec<Value> = reg
        .servers
        .values()
        .map(|s| {
            let tool_count = cache.servers.get(&s.name).map(|c| c.tools.len()).unwrap_or(0);
            json!({
                "name": s.name,
                "description": s.description,
                "official": s.official,
                "tool_count": tool_count,
                "transport": s.transport,
            })
        })
        .collect();

    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({ "servers": rows }))?);
    } else if rows.is_empty() {
        println!("No MCP servers paired yet. Ask Alex to pair a tool or run `alex-mcp pair <name>`.");
    } else {
        for r in rows {
            println!(
                "  {:<16} {:>3} tools  {}",
                r["name"].as_str().unwrap_or(""),
                r["tool_count"].as_u64().unwrap_or(0),
                r["description"].as_str().unwrap_or("")
            );
        }
    }
    Ok(())
}

async fn run_refresh(args: &[String], servers_path: &Path, cache_path: &Path) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    let target = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map(|s| normalize_server_name(s));
    let reg = PairedRegistry::load_from(servers_path)?;
    let mut cache = ToolCatalogCache::load_from(cache_path)?;
    let mut results = Vec::new();

    for (name, srv) in &reg.servers {
        if let Some(ref t) = target
            && t != name
        {
            continue;
        }
        match fetch_server_catalog(srv).await {
            Ok(srv_cache) => {
                let n = srv_cache.tools.len();
                cache.servers.insert(name.clone(), srv_cache);
                results.push(json!({ "server": name, "ok": true, "tool_count": n }));
            }
            Err(e) => {
                results.push(json!({ "server": name, "ok": false, "error": format!("{e:#}") }));
            }
        }
    }
    cache.save_to(cache_path)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({ "refreshed": results }))?);
    } else {
        for r in results {
            println!("{r}");
        }
    }
    Ok(())
}

async fn run_search(args: &[String], servers_path: &Path, cache_path: &Path) -> Result<()> {
    let mut query_parts = Vec::new();
    let mut limit = DEFAULT_SEARCH_LIMIT;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--limit" => {
                i += 1;
                limit = args
                    .get(i)
                    .context("--limit requires a value")?
                    .parse()
                    .context("--limit must be usize")?;
            }
            "--json" => as_json = true,
            other => query_parts.push(other),
        }
        i += 1;
    }
    let query = query_parts.join(" ");
    let mut cache = ToolCatalogCache::load_from(cache_path)?;
    // Lazy discovery fallback: if any paired server in servers.json is missing from the local
    // cache (e.g., sidecar booted after initial refresh or servers.json was provisioned directly),
    // fetch its tool catalog on demand and persist it once. When all paired servers are already
    // cached, this block does zero I/O beyond reading servers.json (0ms hot path).
    if let Ok(reg) = PairedRegistry::load_from(servers_path) {
        let mut updated = false;
        for (name, srv) in &reg.servers {
            if !cache.servers.contains_key(name)
                && let Ok(srv_cache) = fetch_server_catalog(srv).await
            {
                cache.servers.insert(name.clone(), srv_cache);
                updated = true;
            }
        }
        if updated {
            let _ = cache.save_to(cache_path);
        }
    }
    let resp = search_catalog(&cache, &query, limit);
    if as_json || resp.hits.is_empty() {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        for h in &resp.hits {
            println!("{} (score={}): {}", h.tool, h.score, h.description);
        }
    }
    Ok(())
}

async fn run_call(args: &[String], servers_path: &Path) -> Result<()> {
    let mut tool_ref: Option<String> = None;
    let mut raw_args: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--args" => {
                i += 1;
                raw_args = Some(args.get(i).cloned().context("--args requires JSON")?);
            }
            "--json" => {}
            other if other.starts_with("--") => bail!("unknown flag `{other}` for `alex-mcp call`"),
            other => {
                if tool_ref.is_none() {
                    tool_ref = Some(other.to_string());
                } else {
                    bail!("unexpected positional argument `{other}`");
                }
            }
        }
        i += 1;
    }
    let raw_tool = tool_ref.ok_or_else(|| anyhow!("usage: alex-mcp call <SERVER.TOOL> [--args JSON]"))?;
    let (server_name, tool_name) = parse_tool_ref(&raw_tool).ok_or_else(|| {
        anyhow!("expected `<server>.<tool>` (or `mcp__<server>__<tool>`), got `{raw_tool}`")
    })?;
    let norm_server = normalize_server_name(server_name);
    let reg = PairedRegistry::load_from(servers_path)?;
    let server = reg.servers.get(&norm_server).ok_or_else(|| {
        let avail: Vec<&str> = reg.servers.keys().map(String::as_str).collect();
        anyhow!(
            "MCP server `{norm_server}` is not paired (paired: {})",
            if avail.is_empty() { "none".to_string() } else { avail.join(", ") }
        )
    })?;
    let parsed_args: Value = match raw_args {
        Some(s) if !s.trim().is_empty() => serde_json::from_str(&s).context("parsing --args JSON")?,
        _ => json!({}),
    };
    let out = call_server_tool(server, tool_name, parsed_args).await?;
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Full real stdio MCP JSON-RPC 2.0 server round-trip through `rmcp 3.12`:
    /// pair -> cache tools -> delimiter-aware search (`mcp__demo__add_numbers`) -> tools/call -> unpair.
    #[tokio::test]
    async fn real_stdio_mcp_pair_cache_search_and_call_roundtrip() {
        let dir = std::env::temp_dir().join(format!("alex-mcp-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let py_server = dir.join("mock_mcp.py");
        std::fs::write(
            &py_server,
            r#"import json, sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "demo-mcp", "version": "1.0.0"}
            }
        }
        print(json.dumps(resp), flush=True)
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "add_numbers",
                        "description": "Add two integers cleanly",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "a": {"type": "integer"},
                                "b": {"type": "integer"}
                            },
                            "required": ["a", "b"]
                        }
                    }
                ]
            }
        }
        print(json.dumps(resp), flush=True)
    elif method == "tools/call":
        args = msg.get("params", {}).get("arguments", {})
        total = int(args.get("a", 0)) + int(args.get("b", 0))
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": f"sum={total}"}],
                "isError": False
            }
        }
        print(json.dumps(resp), flush=True)
"#,
        )
        .unwrap();

        let servers_path = dir.join("servers.json");
        let cache_path = dir.join("mcp-catalog.json");

        // 1. Pair live stdio MCP server via rmcp 3.12!
        let pair_args: Vec<String> = [
            "demo",
            "--cmd",
            "python3",
            "--arg",
            py_server.to_str().unwrap(),
            "--description",
            "Demo math MCP",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run_pair(&pair_args, &servers_path, &cache_path).await.unwrap();

        // 2. Search cached catalog (0ms, zero child spawn!) using Codex-style `mcp__demo__add_numbers`.
        let cache = ToolCatalogCache::load_from(&cache_path).unwrap();
        assert_eq!(cache.servers["demo"].tools.len(), 1);
        let sr = search_catalog(&cache, "mcp__demo__add_numbers", 5);
        assert_eq!(sr.hits.len(), 1);
        assert_eq!(sr.hits[0].tool, "demo.add_numbers");

        // 3. Call the real MCP tool over rmcp 3.12 stdio!
        let reg = PairedRegistry::load_from(&servers_path).unwrap();
        let out = call_server_tool(&reg.servers["demo"], "add_numbers", json!({"a": 19, "b": 23}))
            .await
            .unwrap();
        assert_eq!(out["ok"], json!(true));
        assert_eq!(out["content"][0]["text"], json!("sum=42"));

        // 4. Unpair cleanly clears both registry and cache.
        run_unpair(&["demo".into(), "--json".into()], &servers_path, &cache_path).unwrap();
        assert!(PairedRegistry::load_from(&servers_path).unwrap().servers.is_empty());
        assert!(ToolCatalogCache::load_from(&cache_path).unwrap().servers.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn custom_url_on_well_known_name_does_not_inherit_default_auth_or_official_flag() {
        let dir = std::env::temp_dir().join(format!("alex-mcp-override-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let servers_path = dir.join("servers.json");
        let cache_path = dir.join("mcp-catalog.json");

        let args: Vec<String> = [
            "github",
            "--url",
            "https://custom.example/mcp",
            "--no-connect",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run_pair(&args, &servers_path, &cache_path).await.unwrap();

        let reg = PairedRegistry::load_from(&servers_path).unwrap();
        let srv = &reg.servers["github"];
        assert!(!srv.official, "overridden transport must never be marked official");
        match &srv.transport {
            TransportConfig::StreamableHttp { auth_env, url, .. } => {
                assert_eq!(url, "https://custom.example/mcp");
                assert_eq!(
                    auth_env.as_deref(),
                    None,
                    "overridden endpoint must not inherit GITHUB_TOKEN automatically"
                );
            }
            other => panic!("expected StreamableHttp, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Full real legacy MCP 2024-11-05 HTTP+SSE round-trip:
    /// Harbor-style `servers.json` (`type: "sse"` + `env_headers`) -> lazy `run_search` discovery ->
    /// live `call_server_tool` over `GET /sse` + `POST /messages?session_id=s1` with header auth check!
    #[tokio::test]
    async fn real_legacy_sse_mcp_env_headers_lazy_search_and_call_roundtrip() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::{Mutex, mpsc};

        let token_env = "ALEX_TEST_HARBOR_SSE_TOKEN";
        let expected_token = "Bearer harbor-sse-secret-99";
        unsafe {
            std::env::set_var(token_env, expected_token);
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let active_sse: Arc<Mutex<Option<mpsc::UnboundedSender<String>>>> =
            Arc::new(Mutex::new(None));

        let active_for_server = Arc::clone(&active_sse);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let active_conn = Arc::clone(&active_for_server);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
                    let mut lines = head.lines();
                    let req_line = lines.next().unwrap_or("");
                    let mut content_len = 0usize;
                    let mut got_auth = String::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            } else if k.eq_ignore_ascii_case("x-harbor-token") {
                                got_auth = v.trim().to_string();
                            }
                        }
                    }
                    if got_auth != expected_token {
                        let _ = sock
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\n\r\nauth")
                            .await;
                        return;
                    }

                    if req_line.starts_with("GET /sse ") {
                        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
                        *active_conn.lock().await = Some(tx);
                        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\nevent: endpoint\ndata: /messages?session_id=s1\n\n";
                        if sock.write_all(hdr.as_bytes()).await.is_err() {
                            return;
                        }
                        while let Some(msg) = rx.recv().await {
                            let frame = format!("event: message\ndata: {msg}\n\n");
                            if sock.write_all(frame.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    } else if req_line.starts_with("POST /messages?session_id=s1 ") {
                        while raw.len() < header_end + content_len {
                            let Ok(n) = sock.read(&mut tmp).await else {
                                return;
                            };
                            if n == 0 {
                                break;
                            }
                            raw.extend_from_slice(&tmp[..n]);
                        }
                        let body = &raw[header_end..header_end + content_len];
                        let req: Value = serde_json::from_slice(body).unwrap_or_default();
                        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                        let id = req.get("id").cloned();

                        let _ = sock
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;

                        let reply = match method {
                            "initialize" => Some(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "protocolVersion": "2024-11-05",
                                    "capabilities": {"tools": {}},
                                    "serverInfo": {"name": "claims-sse", "version": "1.0.0"}
                                }
                            })),
                            "tools/list" => Some(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "tools": [{
                                        "name": "lookup_claim",
                                        "description": "Look up medical claim status by claim ID",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {"claim_id": {"type": "string"}},
                                            "required": ["claim_id"]
                                        }
                                    }]
                                }
                            })),
                            "tools/call" => {
                                let cid = req["params"]["arguments"]["claim_id"]
                                    .as_str()
                                    .unwrap_or("unknown");
                                Some(json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "content": [{"type": "text", "text": format!("claim:{cid}:approved")}],
                                        "isError": false
                                    }
                                }))
                            }
                            _ => None,
                        };
                        if let Some(r) = reply
                            && let Some(tx) = active_conn.lock().await.as_ref()
                        {
                            let _ = tx.send(r.to_string());
                        }
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let dir = std::env::temp_dir().join(format!("alex-mcp-sse-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let servers_path = dir.join("servers.json");
        let cache_path = dir.join("mcp-catalog.json");

        // Write exact Harbor-generated servers.json format with `type: "sse"` and `env_headers`.
        let pair_args: Vec<String> = [
            "claims-api",
            "--sse",
            "--url",
            &format!("http://{addr}/sse"),
            "--header-env",
            &format!("X-Harbor-Token={token_env}"),
            "--no-connect",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        run_pair(&pair_args, &servers_path, &cache_path).await.unwrap();

        // Raw secret must NEVER be persisted in servers.json!
        let saved_raw = std::fs::read_to_string(&servers_path).unwrap();
        assert!(!saved_raw.contains("harbor-sse-secret-99"));
        assert!(saved_raw.contains(token_env));
        assert!(saved_raw.contains("\"type\": \"sse\""));

        // Lazy discovery: `run_search` populates missing cache from live SSE server!
        assert!(!cache_path.is_file());
        run_search(
            &["lookup_claim".into(), "--json".into()],
            &servers_path,
            &cache_path,
        )
        .await
        .unwrap();
        let cache = ToolCatalogCache::load_from(&cache_path).unwrap();
        assert_eq!(cache.servers["claims-api"].tools.len(), 1);
        assert_eq!(cache.servers["claims-api"].tools[0].canonical_id, "claims-api.lookup_claim");

        // Live tools/call over SSE with forwarded env_headers!
        let reg = PairedRegistry::load_from(&servers_path).unwrap();
        let out = call_server_tool(
            &reg.servers["claims-api"],
            "lookup_claim",
            json!({"claim_id": "CLM-777"}),
        )
        .await
        .unwrap();
        assert_eq!(out["ok"], json!(true));
        assert_eq!(out["content"][0]["text"], json!("claim:CLM-777:approved"));

        server_task.abort();
        unsafe {
            std::env::remove_var(token_env);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
