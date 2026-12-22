//! Sign-in checks and failed-run messages shared by the headless CLI and the interactive TUI.

use alex_agentd::alex_llm::{AlexLlmConfig, DEFAULT_BASE_URL};
use alex_agentd::reqwest::Url;

fn parse_base_url(raw: &str) -> Option<Url> {
    Url::parse(raw.trim().trim_end_matches('/')).ok()
}

/// `key_source` label for a token that `alex login` saved together with the endpoint in use.
pub const LOGIN_KEY_SOURCE: &str = "alex-login";

/// A base URL as it may be printed: a hand-edited one can carry credentials.
pub fn printable_endpoint(base_url: &str) -> String {
    // Other schemes, such as `data:`, can hold a secret in any part.
    let Some(mut url) = parse_base_url(base_url).filter(|u| matches!(u.scheme(), "http" | "https") && u.has_host()) else {
        return "an endpoint that is not a valid URL".to_string();
    };
    if url.username().is_empty() && url.password().is_none() && url.query().is_none() && url.fragment().is_none() {
        return base_url.trim().to_string();
    }
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

/// True when a key sent to this endpoint crosses a network without TLS.
pub fn is_cleartext(base_url: &str) -> bool {
    parse_base_url(base_url).is_some_and(|u| {
        let host = u.host_str().unwrap_or_default().trim_matches(['[', ']']);
        let loopback = host == "localhost"
            || host.ends_with(".localhost")
            || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
        u.scheme() == "http" && !loopback
    })
}

/// True for one endpoint, whatever the host case, default port, trailing slash or padding.
pub fn same_endpoint(a: &str, b: &str) -> bool {
    match (parse_base_url(a), parse_base_url(b)) {
        (Some(a), Some(b)) => a.origin() == b.origin() && a.path() == b.path(),
        _ => false,
    }
}

pub fn is_hosted_gateway(base_url: &str) -> bool {
    same_endpoint(base_url, DEFAULT_BASE_URL)
}

/// True when both base URLs send credentials to the same scheme, host and port.
pub fn same_origin(a: &str, b: &str) -> bool {
    match (parse_base_url(a), parse_base_url(b)) {
        (Some(a), Some(b)) => a.origin() == b.origin(),
        _ => false,
    }
}

/// The hosted gateway always needs a key; custom endpoints may not, so they are left alone.
pub fn needs_sign_in(llm: &AlexLlmConfig) -> bool {
    llm.api_key.as_deref().is_none_or(|k| k.trim().is_empty()) && is_hosted_gateway(&llm.base_url)
}

/// Explain a failed run: the cause, plus the next step when the endpoint rejected the key.
/// `key_source` says where the key that was sent came from: a label from
/// `resolve_api_key_with_source`, or `LOGIN_KEY_SOURCE`.
pub fn run_failure_message(
    status: &str,
    final_answer: &str,
    llm: &AlexLlmConfig,
    key_source: Option<&str>,
) -> String {
    if status != "llm_error" {
        return format!("alex run ended with non-completed status `{status}`");
    }
    let mut msg = final_answer.trim().to_string();
    if final_answer.contains("LLM fatal HTTP 401:") {
        msg.push_str("\n\n");
        msg.push_str(&rejected_key_hint(
            is_hosted_gateway(&llm.base_url),
            key_source,
        ));
    }
    msg
}

fn rejected_key_hint(hosted: bool, key_source: Option<&str>) -> String {
    let source = key_source.unwrap_or("");
    if let Some(var) = source.strip_prefix("env:") {
        return format!(
            "The key in the environment variable `{var}` was rejected. It wins over a saved sign-in. \
             Unset or update `{var}`, then try again."
        );
    }
    if let Some(path) = source.strip_prefix("arca-secret:") {
        return format!(
            "The key in the mounted secret `{path}` was rejected. Update that secret, then try again."
        );
    }
    if hosted || source == LOGIN_KEY_SOURCE {
        "Your Alex token was rejected. Run `alex login` to sign in again.".to_string()
    } else {
        "This endpoint needs its own key. Put the key in an environment variable and pass the \
         variable's name with `--api-key-env`."
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_agentd::alex_llm::ThinkingLevel;

    const REJECTED: &str =
        "LLM error on turn 1: LLM fatal HTTP 401: https://gateway/v1: bad key secret-k-123";

    fn llm(base_url: &str, key: Option<&str>) -> AlexLlmConfig {
        let mut cfg = AlexLlmConfig::new(base_url, "alex", ThinkingLevel::High);
        cfg.api_key = key.map(String::from);
        cfg
    }

    #[test]
    fn sign_in_is_required_only_for_the_hosted_gateway_without_a_key() {
        for url in [
            DEFAULT_BASE_URL,
            "HTTPS://LLM.AUTOMAGIK.SI/v1",
            "https://llm.automagik.si:443/v1/",
            "  https://llm.automagik.si/v1  ",
        ] {
            assert!(needs_sign_in(&llm(url, None)), "{url}");
            assert!(needs_sign_in(&llm(url, Some(" "))), "{url}");
            assert!(!needs_sign_in(&llm(url, Some("k"))), "{url}");
        }
        for url in [
            "http://127.0.0.1:8001/v1",
            "http://llm.automagik.si/v1",
            "https://llm.automagik.si:8443/v1",
            "https://llm.automagik.si/V1",
            "https://llm.automagik.si.example/v1",
        ] {
            assert!(!needs_sign_in(&llm(url, None)), "{url}");
        }
    }

    #[test]
    fn a_rejected_key_hint_depends_on_the_endpoint_and_the_key_source() {
        let hint = |url: &str, source: &str| {
            run_failure_message(
                "llm_error",
                REJECTED,
                &llm(url, Some("secret-k-123")),
                Some(source),
            )
        };

        let saved = hint(DEFAULT_BASE_URL, "/home/u/.alex/credentials.json");
        assert!(
            saved.contains("HTTP 401") && saved.contains("`alex login`"),
            "{saved}"
        );

        for url in [DEFAULT_BASE_URL, "https://other.example/v1"] {
            let env = hint(url, "env:OPENAI_API_KEY");
            assert!(
                env.contains("Unset or update `OPENAI_API_KEY`") && !env.contains("alex login"),
                "{env}"
            );
            let mounted = hint(url, "arca-secret:/run/secrets/key");
            assert!(
                mounted.contains("`/run/secrets/key`") && !mounted.contains("alex login"),
                "{mounted}"
            );
        }

        let custom = hint("https://other.example/v1", "/home/u/.alex/credentials.json");
        assert!(custom.contains("--api-key-env"), "{custom}");
        assert!(
            !custom.contains("alex login") && !custom.contains("Alex token"),
            "{custom}"
        );

        let tenant = hint("https://other.example/v1", LOGIN_KEY_SOURCE);
        assert!(tenant.contains("`alex login`"), "{tenant}");
    }

    #[test]
    fn other_failures_report_their_cause_without_a_sign_in_hint() {
        let cfg = llm(DEFAULT_BASE_URL, None);
        let down = run_failure_message(
            "llm_error",
            "LLM error on turn 1: LLM transient HTTP 503: x",
            &cfg,
            None,
        );
        assert_eq!(down, "LLM error on turn 1: LLM transient HTTP 503: x");
        assert!(
            run_failure_message("gate_failed", REJECTED, &cfg, None)
                .ends_with("status `gate_failed`")
        );
    }
}
