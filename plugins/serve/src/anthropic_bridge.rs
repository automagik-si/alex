//! Anthropic Messages API (`/v1/messages` & `/v1/messages/count_tokens`) bridge
//! powering `alex claude` (official Claude Code harness running over Alex / Qwen4)
//! and any Anthropic SDK client pointing at `alex app-server`.
//!
//! Solves the two bugs that break direct Claude Code -> Qwen4 connections:
//! 1. **Dynamic context clamping (`clamp_max_tokens`):** Claude Code requests large
//!    `max_tokens` (16k-64k) even at high context usage; clamping cleanly against the
//!    131k Qwen4 window eliminates `"Prompt too long"` crashes.
//! 2. **Full-Think `reasoning_content` replay + exact Anthropic SSE framing:** preserves
//!    Qwen4 thinking across every tool turn and emits strict `message_start` ->
//!    `content_block_start/delta/stop` (`thinking`, `text`, `tool_use`) -> `message_delta` ->
//!    `message_stop` frames so Claude Code never exits silently with 0.0.

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, ChatMessage, ContentPart, StreamEvent, StreamTurnOpts,
    ThinkingLevel, TokenUsage, ToolCall, ToolDef, default_context_window_for_model,
    default_max_tokens_for_model, estimate_messages_tokens, resolve_api_key_with_source,
};
use alex_protocol::utc_ms;
use serde_json::{Value, json};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Configuration needed by the Anthropic Messages bridge.
#[derive(Debug, Clone)]
pub struct AnthropicBridgeConfig {
    pub base_url: String,
    pub default_model: String,
    pub default_thinking: ThinkingLevel,
    pub api_key_env: Option<String>,
    pub max_tokens: Option<u32>,
    pub context_window: Option<u32>,
}

/// Map incoming Anthropic model IDs cleanly to canonical Alex aliases on `https://llm.automagik.si/v1`.
pub fn resolve_alex_model(requested: Option<&str>, default_model: &str) -> String {
    let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return default_model.to_string();
    };
    let lower = raw.to_ascii_lowercase();
    if lower == "alex" || lower.starts_with("alex-") {
        return raw.to_string();
    }
    if lower.contains("haiku") {
        return "alex-fast".to_string();
    }
    if lower.contains("sonnet") || lower.contains("opus") || lower.starts_with("claude") {
        return default_model.to_string();
    }
    raw.to_string()
}

/// Parse an Anthropic `/v1/messages` request body into Alex `ChatMessage`s and `ToolDef`s.
#[allow(clippy::type_complexity)]
pub fn parse_anthropic_request(
    body: &Value,
    default_thinking: ThinkingLevel,
) -> Result<(Vec<ChatMessage>, Vec<ToolDef>, ThinkingLevel, Option<u32>), String> {
    let mut messages: Vec<ChatMessage> = Vec::new();

    // 1. System prompt (string or array of `{type:"text", text:"..."}`).
    if let Some(sys) = body.get("system") {
        let sys_text = extract_anthropic_system(sys);
        if !sys_text.trim().is_empty() {
            messages.push(ChatMessage::System(sys_text));
        }
    }

    // 2. Tools (`[{ name, description, input_schema }]`).
    let mut tools: Vec<ToolDef> = Vec::new();
    if let Some(arr) = body.get("tools").and_then(Value::as_array) {
        for t in arr {
            let Some(name) = t.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                continue;
            };
            // Skip Anthropic server-side built-ins that have no JSON input_schema.
            let Some(schema) = t.get("input_schema").filter(|v| v.is_object()) else {
                continue;
            };
            let description = t
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            tools.push(ToolDef {
                name: name.to_string(),
                description,
                parameters: schema.clone(),
            });
        }
    }

    // 3. Messages array.
    let raw_msgs = body
        .get("messages")
        .and_then(Value::as_array)
        .ok_or_else(|| "`messages` must be a non-empty array".to_string())?;
    if raw_msgs.is_empty() {
        return Err("`messages` must not be empty".to_string());
    }

    // Track tool_use id -> tool name so `ChatMessage::Tool` always has an accurate `name`.
    let mut tool_names: std::collections::HashMap<String, String> = std::collections::HashMap::new();

    for m in raw_msgs {
        let role = m.get("role").and_then(Value::as_str).unwrap_or("user");
        let content = m.get("content");
        match role {
            "assistant" => {
                let mut text_parts = Vec::new();
                let mut thinking_parts = Vec::new();
                let mut calls = Vec::new();
                match content {
                    Some(Value::String(s)) => {
                        if !s.is_empty() {
                            text_parts.push(s.clone());
                        }
                    }
                    Some(Value::Array(blocks)) => {
                        for b in blocks {
                            match b.get("type").and_then(Value::as_str).unwrap_or("") {
                                "text" => {
                                    if let Some(t) = b.get("text").and_then(Value::as_str) {
                                        text_parts.push(t.to_string());
                                    }
                                }
                                "thinking" => {
                                    if let Some(t) = b.get("thinking").and_then(Value::as_str) {
                                        thinking_parts.push(t.to_string());
                                    }
                                }
                                "tool_use" => {
                                    let id = b
                                        .get("id")
                                        .and_then(Value::as_str)
                                        .unwrap_or("call_1")
                                        .to_string();
                                    let name = b
                                        .get("name")
                                        .and_then(Value::as_str)
                                        .unwrap_or("tool")
                                        .to_string();
                                    let input = b.get("input").cloned().unwrap_or_else(|| json!({}));
                                    let arguments = serde_json::to_string(&input).unwrap_or_else(|_| "{}".into());
                                    tool_names.insert(id.clone(), name.clone());
                                    calls.push(ToolCall { id, name, arguments });
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
                let joined_text = text_parts.join("");
                let joined_thinking = thinking_parts.join("\n");
                messages.push(ChatMessage::Assistant {
                    content: if joined_text.is_empty() { None } else { Some(joined_text) },
                    reasoning_content: if joined_thinking.is_empty() { None } else { Some(joined_thinking) },
                    tool_calls: calls,
                });
            }
            _ => {
                // User messages in Anthropic can mix `tool_result` blocks AND normal user text/image/document blocks.
                // Emit `ChatMessage::Tool` blocks FIRST (matching OpenAI adjacency rules right after assistant tool_calls),
                // then any trailing user multimodal parts as a `ChatMessage::User`.
                match content {
                    Some(Value::String(s)) => {
                        messages.push(ChatMessage::user_text(s.clone()));
                    }
                    Some(Value::Array(blocks)) => {
                        let mut user_parts: Vec<ContentPart> = Vec::new();
                        let mut tool_msgs: Vec<ChatMessage> = Vec::new();
                        for b in blocks {
                            match b.get("type").and_then(Value::as_str).unwrap_or("") {
                                "tool_result" => {
                                    let tool_use_id = b
                                        .get("tool_use_id")
                                        .and_then(Value::as_str)
                                        .unwrap_or("call_1")
                                        .to_string();
                                    let name = tool_names
                                        .get(&tool_use_id)
                                        .cloned()
                                        .unwrap_or_else(|| "tool".into());
                                    let is_error = b.get("is_error").and_then(Value::as_bool).unwrap_or(false);
                                    let (txt, extra_media) = extract_tool_result_content(b.get("content"));
                                    let final_txt = if is_error && !txt.starts_with("ERROR") {
                                        format!("ERROR: {txt}")
                                    } else {
                                        txt
                                    };
                                    tool_msgs.push(ChatMessage::Tool {
                                        tool_call_id: tool_use_id,
                                        name,
                                        content: final_txt,
                                    });
                                    user_parts.extend(extra_media);
                                }
                                "text" => {
                                    if let Some(t) = b.get("text").and_then(Value::as_str)
                                        && !t.is_empty()
                                    {
                                        user_parts.push(ContentPart::Text(t.to_string()));
                                    }
                                }
                                "image" => {
                                    if let Some(part) = parse_anthropic_image_block(b) {
                                        user_parts.push(part);
                                    }
                                }
                                "document" => {
                                    if let Some(part) = parse_anthropic_document_block(b) {
                                        user_parts.push(part);
                                    }
                                }
                                _ => {}
                            }
                        }
                        messages.extend(tool_msgs);
                        if !user_parts.is_empty() {
                            messages.push(ChatMessage::user_parts(user_parts));
                        }
                    }
                    _ => {
                        messages.push(ChatMessage::user_text(""));
                    }
                }
            }
        }
    }

    // 4. Thinking level override from Anthropic `thinking` field.
    let thinking = match body.get("thinking").and_then(|t| t.get("type")).and_then(Value::as_str) {
        Some("disabled") => ThinkingLevel::Off,
        Some("enabled") | Some("adaptive") => {
            if default_thinking == ThinkingLevel::Off {
                ThinkingLevel::High
            } else {
                default_thinking
            }
        }
        _ => default_thinking,
    };

    let max_tokens = body
        .get("max_tokens")
        .and_then(Value::as_u64)
        .map(|n| n.min(u32::MAX as u64) as u32);

    Ok((messages, tools, thinking, max_tokens))
}

fn extract_anthropic_system(val: &Value) -> String {
    if let Some(s) = val.as_str() {
        return s.to_string();
    }
    if let Some(arr) = val.as_array() {
        let chunks: Vec<&str> = arr
            .iter()
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .collect();
        return chunks.join("\n\n");
    }
    String::new()
}

fn extract_tool_result_content(val: Option<&Value>) -> (String, Vec<ContentPart>) {
    let Some(v) = val else {
        return (String::new(), Vec::new());
    };
    if let Some(s) = v.as_str() {
        return (s.to_string(), Vec::new());
    }
    if let Some(arr) = v.as_array() {
        let mut texts = Vec::new();
        let mut media = Vec::new();
        for b in arr {
            match b.get("type").and_then(Value::as_str).unwrap_or("") {
                "text" => {
                    if let Some(t) = b.get("text").and_then(Value::as_str) {
                        texts.push(t.to_string());
                    }
                }
                "image" => {
                    if let Some(p) = parse_anthropic_image_block(b) {
                        media.push(p);
                    }
                }
                _ => {}
            }
        }
        return (texts.join("\n"), media);
    }
    (v.to_string(), Vec::new())
}

fn parse_anthropic_image_block(block: &Value) -> Option<ContentPart> {
    let src = block.get("source")?;
    match src.get("type").and_then(Value::as_str).unwrap_or("") {
        "base64" => {
            let mime = src.get("media_type").and_then(Value::as_str).unwrap_or("image/png");
            let data = src.get("data").and_then(Value::as_str)?;
            Some(ContentPart::ImageUrl {
                url: format!("data:{mime};base64,{data}"),
                detail: Some("high".into()),
            })
        }
        "url" => {
            let url = src.get("url").and_then(Value::as_str)?;
            Some(ContentPart::ImageUrl {
                url: url.to_string(),
                detail: Some("high".into()),
            })
        }
        _ => None,
    }
}

fn parse_anthropic_document_block(block: &Value) -> Option<ContentPart> {
    let src = block.get("source")?;
    let mime = src.get("media_type").and_then(Value::as_str).unwrap_or("application/pdf");
    let data = src.get("data").and_then(Value::as_str)?;
    Some(ContentPart::MediaFile {
        mime_type: mime.to_string(),
        filename: block.get("title").and_then(Value::as_str).map(str::to_string),
        url_or_data: format!("data:{mime};base64,{data}"),
    })
}

/// Handle `POST /v1/messages/count_tokens`.
pub async fn handle_count_tokens<S: AsyncWrite + Unpin>(
    raw_body: &[u8],
    default_thinking: ThinkingLevel,
    stream: &mut S,
) {
    let Ok(body) = serde_json::from_slice::<Value>(raw_body) else {
        let _ = write_anthropic_error(stream, 400, "invalid_request_error", "Invalid JSON body").await;
        return;
    };
    let input_tokens = match parse_anthropic_request(&body, default_thinking) {
        Ok((messages, tools, _, _)) => estimate_messages_tokens(&messages, &tools),
        Err(_) => (raw_body.len() as u64).div_ceil(4),
    };
    let _ = write_http_json(stream, 200, &json!({ "input_tokens": input_tokens })).await;
}

/// Handle `POST /v1/messages` (streaming SSE & non-streaming JSON) directly over `AlexLlmClient`.
pub async fn handle_anthropic_messages<S: AsyncWrite + Unpin>(
    cfg: &AnthropicBridgeConfig,
    raw_body: &[u8],
    stream: &mut S,
) {
    let Ok(body) = serde_json::from_slice::<Value>(raw_body) else {
        let _ = write_anthropic_error(stream, 400, "invalid_request_error", "Invalid JSON body").await;
        return;
    };
    let (messages, tools, thinking, req_max_tokens) =
        match parse_anthropic_request(&body, cfg.default_thinking) {
            Ok(parsed) => parsed,
            Err(msg) => {
                let _ = write_anthropic_error(stream, 400, "invalid_request_error", &msg).await;
                return;
            }
        };

    let requested_model = body.get("model").and_then(Value::as_str);
    let alex_model = resolve_alex_model(requested_model, &cfg.default_model);
    let requested_model_trimmed = requested_model.map(str::trim).filter(|s| !s.is_empty());
    let actual_model_hdr = sanitize_header_value(&alex_model);
    let requested_model_hdr = requested_model_trimmed
        .filter(|req| *req != alex_model.as_str())
        .map(sanitize_header_value);
    let want_stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);

    let ctx_window = cfg
        .context_window
        .unwrap_or_else(|| default_context_window_for_model(&alex_model));
    let mut llm_cfg = AlexLlmConfig::new(cfg.base_url.clone(), alex_model.clone(), thinking);
    llm_cfg.api_key = resolve_api_key_with_source(None, cfg.api_key_env.as_deref()).map(|(k, _)| k);
    llm_cfg.context_window = ctx_window;
    llm_cfg.max_tokens = req_max_tokens
        .or(cfg.max_tokens)
        .unwrap_or_else(|| default_max_tokens_for_model(&alex_model));

    let client = match AlexLlmClient::new(llm_cfg) {
        Ok(c) => c,
        Err(e) => {
            let _ = write_anthropic_error(stream, 500, "api_error", &format!("{e:#}")).await;
            return;
        }
    };

    let est_in = estimate_messages_tokens(&messages, &tools);
    let opts = StreamTurnOpts {
        known_input_tokens: Some(est_in),
        context_window_override: Some(ctx_window),
        ..Default::default()
    };

    let msg_id = format!("msg_alex_{}", utc_ms());

    if want_stream {
        let mut headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nX-Alex-Actual-Model: {actual_model_hdr}\r\n"
        );
        if let Some(ref req_hdr) = requested_model_hdr {
            headers.push_str(&format!("X-Alex-Requested-Model: {req_hdr}\r\n"));
        }
        headers.push_str("Connection: close\r\n\r\n");
        if stream.write_all(headers.as_bytes()).await.is_err() {
            return;
        }

        let start_ev = json!({
            "type": "message_start",
            "message": {
                "id": msg_id,
                "type": "message",
                "role": "assistant",
                "model": alex_model,
                "content": [],
                "stop_reason": Value::Null,
                "stop_sequence": Value::Null,
                "usage": {
                    "input_tokens": est_in,
                    "cache_creation_input_tokens": 0,
                    "output_tokens": 1,
                }
            }
        });
        if write_sse_event(stream, "message_start", &start_ev).await.is_err() {
            return;
        }

        enum BridgeDelta {
            Thinking(String),
            Text(String),
        }

        let (tx, mut rx) = mpsc::unbounded_channel::<BridgeDelta>();
        let client_fut = tokio::spawn(async move {
            client
                .stream_turn_with_opts(&messages, &tools, opts, |ev| match ev {
                    StreamEvent::ReasoningDelta(rc) => {
                        let _ = tx.send(BridgeDelta::Thinking(rc.to_string()));
                    }
                    StreamEvent::ContentDelta(t) => {
                        let _ = tx.send(BridgeDelta::Text(t.to_string()));
                    }
                    StreamEvent::RetryIncident(_) => {}
                })
                .await
        });

        let mut next_block_idx: usize = 0;
        let mut active_kind: Option<&'static str> = None; // "thinking" | "text"
        let mut active_idx: usize = 0;

        while let Some(delta) = rx.recv().await {
            match delta {
                BridgeDelta::Thinking(chunk) => {
                    if active_kind != Some("thinking") {
                        if active_kind.is_some()
                            && write_sse_event(
                                stream,
                                "content_block_stop",
                                &json!({ "type": "content_block_stop", "index": active_idx }),
                            )
                            .await
                            .is_err()
                        {
                            client_fut.abort();
                            return;
                        }
                        active_idx = next_block_idx;
                        next_block_idx += 1;
                        active_kind = Some("thinking");
                        if write_sse_event(
                            stream,
                            "content_block_start",
                            &json!({
                                "type": "content_block_start",
                                "index": active_idx,
                                "content_block": { "type": "thinking", "thinking": "" }
                            }),
                        )
                        .await
                        .is_err()
                        {
                            client_fut.abort();
                            return;
                        }
                    }
                    if write_sse_event(
                        stream,
                        "content_block_delta",
                        &json!({
                            "type": "content_block_delta",
                            "index": active_idx,
                            "delta": { "type": "thinking_delta", "thinking": chunk }
                        }),
                    )
                    .await
                    .is_err()
                    {
                        client_fut.abort();
                        return;
                    }
                }
                BridgeDelta::Text(chunk) => {
                    if active_kind != Some("text") {
                        if active_kind.is_some()
                            && write_sse_event(
                                stream,
                                "content_block_stop",
                                &json!({ "type": "content_block_stop", "index": active_idx }),
                            )
                            .await
                            .is_err()
                        {
                            client_fut.abort();
                            return;
                        }
                        active_idx = next_block_idx;
                        next_block_idx += 1;
                        active_kind = Some("text");
                        if write_sse_event(
                            stream,
                            "content_block_start",
                            &json!({
                                "type": "content_block_start",
                                "index": active_idx,
                                "content_block": { "type": "text", "text": "" }
                            }),
                        )
                        .await
                        .is_err()
                        {
                            client_fut.abort();
                            return;
                        }
                    }
                    if write_sse_event(
                        stream,
                        "content_block_delta",
                        &json!({
                            "type": "content_block_delta",
                            "index": active_idx,
                            "delta": { "type": "text_delta", "text": chunk }
                        }),
                    )
                    .await
                    .is_err()
                    {
                        client_fut.abort();
                        return;
                    }
                }
            }
        }

        if active_kind.is_some() {
            let _ = write_sse_event(
                stream,
                "content_block_stop",
                &json!({ "type": "content_block_stop", "index": active_idx }),
            )
            .await;
        }

        match client_fut.await {
            Ok(Ok(turn)) => {
                for tc in &turn.tool_calls {
                    if let Err(reason) = parse_anthropic_tool_input(&tc.arguments) {
                        let _ = write_sse_event(
                            stream,
                            "error",
                            &json!({
                                "type": "error",
                                "error": {
                                    "type": "api_error",
                                    "message": format!("upstream returned invalid JSON arguments for tool `{}`: {reason}", tc.name)
                                }
                            }),
                        )
                        .await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                }
                for tc in &turn.tool_calls {
                    let idx = next_block_idx;
                    next_block_idx += 1;
                    let _ = write_sse_event(
                        stream,
                        "content_block_start",
                        &json!({
                            "type": "content_block_start",
                            "index": idx,
                            "content_block": {
                                "type": "tool_use",
                                "id": tc.id,
                                "name": tc.name,
                                "input": {}
                            }
                        }),
                    )
                    .await;
                    let args_json = if tc.arguments.trim().is_empty() {
                        "{}"
                    } else {
                        tc.arguments.as_str()
                    };
                    let _ = write_sse_event(
                        stream,
                        "content_block_delta",
                        &json!({
                            "type": "content_block_delta",
                            "index": idx,
                            "delta": { "type": "input_json_delta", "partial_json": args_json }
                        }),
                    )
                    .await;
                    let _ = write_sse_event(
                        stream,
                        "content_block_stop",
                        &json!({ "type": "content_block_stop", "index": idx }),
                    )
                    .await;
                }

                let stop_reason = map_stop_reason(&turn.tool_calls, turn.finish_reason.as_deref());
                let _ = write_sse_event(
                    stream,
                    "message_delta",
                    &json!({
                        "type": "message_delta",
                        "delta": { "stop_reason": stop_reason, "stop_sequence": Value::Null },
                        "usage": anthropic_usage_json(&turn.usage),
                    }),
                )
                .await;
                let _ = write_sse_event(stream, "message_stop", &json!({ "type": "message_stop" })).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            }
            Ok(Err(e)) => {
                let _ = write_sse_event(
                    stream,
                    "error",
                    &json!({
                        "type": "error",
                        "error": { "type": "api_error", "message": format!("{e:#}") }
                    }),
                )
                .await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            }
            Err(e) => {
                let _ = write_sse_event(
                    stream,
                    "error",
                    &json!({
                        "type": "error",
                        "error": { "type": "api_error", "message": format!("upstream task error: {e}") }
                    }),
                )
                .await;
            }
        }
        return;
    }

    // Non-streaming JSON response.
    match client.stream_turn_with_opts(&messages, &tools, opts, |_| {}).await {
        Ok(turn) => {
            let mut content_blocks: Vec<Value> = Vec::new();
            if let Some(rc) = &turn.reasoning_content
                && !rc.is_empty()
            {
                content_blocks.push(json!({ "type": "thinking", "thinking": rc }));
            }
            if !turn.content.is_empty() {
                content_blocks.push(json!({ "type": "text", "text": turn.content }));
            }
            for tc in &turn.tool_calls {
                let parsed_input = match parse_anthropic_tool_input(&tc.arguments) {
                    Ok(v) => v,
                    Err(reason) => {
                        let _ = write_anthropic_error(
                            stream,
                            502,
                            "api_error",
                            &format!(
                                "upstream returned invalid JSON arguments for tool `{}`: {reason}",
                                tc.name
                            ),
                        )
                        .await;
                        return;
                    }
                };
                content_blocks.push(json!({
                    "type": "tool_use",
                    "id": tc.id,
                    "name": tc.name,
                    "input": parsed_input,
                }));
            }
            let stop_reason = map_stop_reason(&turn.tool_calls, turn.finish_reason.as_deref());
            let resp = json!({
                "id": msg_id,
                "type": "message",
                "role": "assistant",
                "model": alex_model,
                "content": content_blocks,
                "stop_reason": stop_reason,
                "stop_sequence": Value::Null,
                "usage": anthropic_usage_json(&turn.usage),
            });
            let mut extra_headers = vec![("X-Alex-Actual-Model", actual_model_hdr.as_str())];
            if let Some(ref req_hdr) = requested_model_hdr {
                extra_headers.push(("X-Alex-Requested-Model", req_hdr.as_str()));
            }
            let _ = write_http_json_with_headers(stream, 200, &resp, &extra_headers).await;
        }
        Err(e) => {
            let _ = write_anthropic_error(stream, 502, "api_error", &format!("{e:#}")).await;
        }
    }
}

fn map_stop_reason(tool_calls: &[ToolCall], finish_reason: Option<&str>) -> &'static str {
    if !tool_calls.is_empty() || finish_reason == Some("tool_calls") {
        "tool_use"
    } else if finish_reason == Some("length") {
        "max_tokens"
    } else {
        "end_turn"
    }
}

fn anthropic_usage_json(u: &TokenUsage) -> Value {
    let uncached = u.prompt_tokens.saturating_sub(u.cached_tokens);
    let mut obj = json!({
        "input_tokens": uncached,
        "cache_creation_input_tokens": 0,
        "output_tokens": u.completion_tokens,
    });
    if u.cached_tokens_reported {
        obj["cache_read_input_tokens"] = json!(u.cached_tokens);
    }
    obj
}

async fn write_sse_event<S: AsyncWrite + Unpin>(
    stream: &mut S,
    event: &str,
    payload: &Value,
) -> std::io::Result<()> {
    let frame = format!(
        "event: {event}\ndata: {}\n\n",
        serde_json::to_string(payload).unwrap_or_else(|_| "{}".into())
    );
    stream.write_all(frame.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

fn sanitize_header_value(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(128)
        .collect()
}

/// Strictly parse tool arguments JSON for Anthropic `tool_use.input` (must be a valid JSON object;
/// empty/whitespace maps to `{}` for zero-argument tools, malformed JSON returns `Err`).
fn parse_anthropic_tool_input(raw: &str) -> Result<Value, String> {
    if raw.trim().is_empty() {
        return Ok(json!({}));
    }
    let val: Value = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    if !val.is_object() {
        return Err("tool arguments must be a JSON object".into());
    }
    Ok(val)
}

async fn write_http_json<S: AsyncWrite + Unpin>(
    stream: &mut S,
    code: u16,
    body: &Value,
) -> std::io::Result<()> {
    write_http_json_with_headers(stream, code, body, &[]).await
}

async fn write_http_json_with_headers<S: AsyncWrite + Unpin>(
    stream: &mut S,
    code: u16,
    body: &Value,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let payload = serde_json::to_vec(body).unwrap_or_default();
    let mut header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n"
    );
    for (k, v) in extra_headers {
        header.push_str(&format!("{k}: {v}\r\n"));
    }
    header.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    ));
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn write_anthropic_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    code: u16,
    err_type: &str,
    message: &str,
) -> std::io::Result<()> {
    write_http_json(
        stream,
        code,
        &json!({
            "type": "error",
            "error": {
                "type": err_type,
                "message": message,
            }
        }),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_claude_aliases_and_preserves_alex_models() {
        assert_eq!(resolve_alex_model(Some("claude-haiku-4-5-20251001"), "alex-swarm"), "alex-fast");
        assert_eq!(resolve_alex_model(Some("claude-sonnet-4-6"), "alex-swarm"), "alex-swarm");
        assert_eq!(resolve_alex_model(Some("claude-opus-4-6"), "alex-code"), "alex-code");
        assert_eq!(resolve_alex_model(Some("alex-vision"), "alex-swarm"), "alex-vision");
        assert_eq!(resolve_alex_model(None, "alex-swarm"), "alex-swarm");
    }

    #[test]
    fn parses_anthropic_multimodal_thinking_and_tool_roundtrip() {
        let body = json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 4096,
            "system": [{ "type": "text", "text": "You are concise." }],
            "tools": [{
                "name": "read_file",
                "description": "Read a file",
                "input_schema": { "type": "object", "properties": { "path": { "type": "string" } } }
            }],
            "messages": [
                {
                    "role": "user",
                    "content": [
                        { "type": "text", "text": "Check this screenshot" },
                        { "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": "AAAA" } }
                    ]
                },
                {
                    "role": "assistant",
                    "content": [
                        { "type": "thinking", "thinking": "I should read Cargo.toml" },
                        { "type": "tool_use", "id": "toolu_1", "name": "read_file", "input": { "path": "Cargo.toml" } }
                    ]
                },
                {
                    "role": "user",
                    "content": [
                        { "type": "tool_result", "tool_use_id": "toolu_1", "content": "version = 0.4.0" }
                    ]
                }
            ]
        });

        let (msgs, tools, thinking, max_tok) = parse_anthropic_request(&body, ThinkingLevel::High).unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(thinking, ThinkingLevel::High);
        assert_eq!(max_tok, Some(4096));
        assert!(matches!(&msgs[0], ChatMessage::System(s) if s == "You are concise."));
        assert!(matches!(&msgs[1], ChatMessage::User { parts } if parts.len() == 2));
        assert!(matches!(
            &msgs[2],
            ChatMessage::Assistant { reasoning_content: Some(r), tool_calls, .. }
            if r.contains("Cargo.toml") && tool_calls.len() == 1
        ));
        assert!(matches!(
            &msgs[3],
            ChatMessage::Tool { tool_call_id, name, content }
            if tool_call_id == "toolu_1" && name == "read_file" && content.contains("0.4.0")
        ));
    }

    #[tokio::test]
    async fn reports_actual_alex_model_and_rejects_malformed_tool_json_with_502() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            for idx in 0..3 {
                let (mut s, _) = upstream.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let _ = s.read(&mut buf).await;
                let sse = match idx {
                    0 => "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n",
                    1 => "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"unterminated\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\ndata: [DONE]\n\n",
                    _ => "data: {\"choices\":[{\"delta\":{\"content\":\"streamed\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":3}}\n\ndata: [DONE]\n\n",
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                    sse.len()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let cfg = AnthropicBridgeConfig {
            base_url: format!("http://{up_addr}/v1"),
            default_model: "alex".into(),
            default_thinking: ThinkingLevel::Off,
            api_key_env: None,
            max_tokens: None,
            context_window: Some(32_000),
        };

        // 1. Non-streaming remapped `claude-opus-4-6` reports actual `"model": "alex"` + headers.
        let body1 = serde_json::to_vec(&json!({
            "model": "claude-opus-4-6",
            "max_tokens": 128,
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .unwrap();
        let mut out1 = Vec::new();
        handle_anthropic_messages(&cfg, &body1, &mut out1).await;
        let text1 = String::from_utf8(out1).unwrap();
        assert!(text1.starts_with("HTTP/1.1 200 OK\r\n"), "{text1}");
        assert!(text1.contains("X-Alex-Actual-Model: alex\r\n"), "{text1}");
        assert!(text1.contains("X-Alex-Requested-Model: claude-opus-4-6\r\n"), "{text1}");
        let json1: Value = serde_json::from_str(text1.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(json1["model"], "alex", "must report actual executed model, not claude-*");

        // 2. Non-streaming malformed tool JSON returns HTTP 502 error (never HTTP 200 with {}).
        let body2 = serde_json::to_vec(&json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 128,
            "messages": [{"role": "user", "content": "run tool"}]
        }))
        .unwrap();
        let mut out2 = Vec::new();
        handle_anthropic_messages(&cfg, &body2, &mut out2).await;
        let text2 = String::from_utf8(out2).unwrap();
        assert!(text2.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text2}");
        let json2: Value = serde_json::from_str(text2.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(json2["type"], "error");
        assert!(
            json2["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("invalid JSON arguments")
        );

        // 3. Streaming remapped `claude-sonnet-4-6` emits actual `"model": "alex"` in message_start.
        let body3 = serde_json::to_vec(&json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 128,
            "stream": true,
            "messages": [{"role": "user", "content": "stream"}]
        }))
        .unwrap();
        let mut out3 = Vec::new();
        handle_anthropic_messages(&cfg, &body3, &mut out3).await;
        let text3 = String::from_utf8(out3).unwrap();
        assert!(text3.starts_with("HTTP/1.1 200 OK\r\n"), "{text3}");
        assert!(text3.contains("X-Alex-Actual-Model: alex\r\n"), "{text3}");
        assert!(
            text3.contains("\"model\":\"alex\""),
            "SSE message_start must report actual executed model: {text3}"
        );
        assert!(
            !text3.contains("\"model\":\"claude-sonnet-4-6\""),
            "SSE must never echo remapped claude-* as executed model: {text3}"
        );

        srv.await.unwrap();
    }
}
