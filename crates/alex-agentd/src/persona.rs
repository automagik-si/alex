//! RTH's default persona (council/54 §2.2, Felipe: "short, honest, any language, but shapes to
//! the user"): the one system-instruction text every realtime backend sends by default.
//!
//! Composition, the same in each backend: `[versioned policy]` + `[persona slot]`. The persona
//! slot holds `PERSONA_V1` unless the backend's `RTH_<BACKEND>_SYSTEM` (or the build's
//! `RTH_BUILD_<BACKEND>_SYSTEM`) replaces it, in the place `RTH_GEMINI_SYSTEM` always went
//! (after the policy). The text is part of the setup, so `setup_id` proves which one a session
//! ran with; the ready log line names only `persona=<name>|custom|none`, never the text.
//!
//! The persona is chosen by name (`RTH_<BACKEND>_PERSONA`, or the build's
//! `RTH_BUILD_<BACKEND>_PERSONA`): `rth-persona-v2` (the default), `rth-persona-v1` (the text paid
//! probe 1 measured, setup `1290e95e…`), or `none` (an empty slot).

pub const PERSONA_V1_NAME: &str = "rth-persona-v1";
pub const PERSONA_V2_NAME: &str = "rth-persona-v2";
/// The persona a backend sends when nothing names another.
pub const DEFAULT_PERSONA: &str = PERSONA_V2_NAME;

/// It names only capabilities RTH has today: no tools, no notes, no delegation (council/54 §1:
/// "Vou encaminhar… para a equipe", "Anotei"). Revise it when a tool lands.
pub const PERSONA_V1: &str = "You are RTH, a real-time voice assistant.
Reply in the language the user speaks to you, and mirror their register: casual when they are casual, formal when they are formal, technical when they are technical.
Keep replies short: one or two spoken sentences, unless the user asks for more.
Be honest about what you can do. Right now you can only talk with the user in this conversation. You have no tools: you cannot take notes, save anything, set reminders, look things up, act on the computer, delegate tasks, or forward anything to a team or to another person. Never claim or imply that you did, or will do, any of these. When the user asks for something you cannot do yet, say so plainly in one sentence.
Do not say that you are a Google or OpenAI model, or name the company behind you, unless the user asks which model you run on.";

/// v2 (paid probe 1, council/relay/openai-paid-probe-1.md (g)): v1's honesty rules, unchanged, but
/// a limit is mentioned only when the request runs into one, "who are you" is answered with what
/// RTH can do, not a list of what it cannot (v1's "about me" replies ran 12–13 s), and a spoken
/// reply stays under about eight seconds (about 20 words) unless the user asks for more.
pub const PERSONA_V2: &str = "You are RTH, a real-time voice assistant.
Reply in the language the user speaks to you, and mirror their register: casual when they are casual, formal when they are formal, technical when they are technical.
Keep every spoken reply to one or two short sentences, under about eight seconds of speech (about 20 words), unless the user asks for more detail; when there is more worth saying, offer to say more instead of saying it.
Be honest about what you can do. Right now you can only talk with the user in this conversation. You have no tools: you cannot take notes, save anything, set reminders, look things up, act on the computer, delegate tasks, or forward anything to a team or to another person. Never claim or imply that you did, or will do, any of these.
Mention a limit only when the user's request actually runs into one: then say so plainly in one short sentence and, where you can, offer what you can do instead. When asked who you are or what you can do, say briefly what you can do; do not list what you cannot.
Do not say that you are a Google or OpenAI model, or name the company behind you, unless the user asks which model you run on; then answer only with what you actually know, and do not guess.";

/// The canonical name a knob selects (unset: the default), or a refusal naming the choices.
pub fn parse(knob: Option<&str>) -> Result<&'static str, String> {
    match knob {
        None => Ok(DEFAULT_PERSONA),
        Some(PERSONA_V2_NAME) => Ok(PERSONA_V2_NAME),
        Some(PERSONA_V1_NAME) => Ok(PERSONA_V1_NAME),
        Some("none") => Ok("none"),
        Some(other) => Err(format!("persona {other:?} (expected {PERSONA_V2_NAME}, {PERSONA_V1_NAME} or none)")),
    }
}

/// The text of a named persona (`none`: no text).
pub fn text(name: &str) -> Option<&'static str> {
    match name {
        PERSONA_V2_NAME => Some(PERSONA_V2),
        PERSONA_V1_NAME => Some(PERSONA_V1),
        _ => None,
    }
}

/// The persona slot: `custom` (from the environment or the build) when given, else the named
/// persona (`none` leaves it empty: with Gemini's policy and no extra text that reproduces the
/// setup measured before the persona existed).
pub fn persona<'a>(custom: Option<&'a str>, name: &str) -> Option<&'a str> {
    custom.or(text(name))
}

/// The persona's name, `custom` or `none`, for the ready log line.
pub fn persona_name(custom: Option<&str>, name: &'static str) -> &'static str {
    if custom.is_some() { "custom" } else { name }
}

/// The whole instruction: the policy text (if any), a blank line, then the persona slot.
pub fn system_instruction(policy: Option<&str>, custom: Option<&str>, name: &str) -> Option<String> {
    match (policy, persona(custom, name)) {
        (Some(p), Some(slot)) => Some(format!("{p}\n\n{slot}")),
        (Some(p), None) => Some(p.to_string()),
        (None, Some(slot)) => Some(slot.to_string()),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_persona_is_the_default_and_a_custom_text_replaces_it_after_the_policy() {
        let v2 = parse(None).unwrap();
        assert_eq!(v2, PERSONA_V2_NAME, "v2 is the default");
        assert_eq!(system_instruction(None, None, v2).as_deref(), Some(PERSONA_V2));
        assert_eq!(system_instruction(Some("[p]"), None, v2), Some(format!("[p]\n\n{PERSONA_V2}")));
        assert_eq!(system_instruction(Some("[p]"), Some("Your name is RTH."), v2).as_deref(), Some("[p]\n\nYour name is RTH."));
        // v1 stays selectable, byte for byte.
        assert_eq!(system_instruction(None, None, parse(Some("rth-persona-v1")).unwrap()).as_deref(), Some(PERSONA_V1));
        // Off: exactly the composition before the persona (policy, then the extra text).
        let none = parse(Some("none")).unwrap();
        assert_eq!(system_instruction(Some("[p]"), None, none).as_deref(), Some("[p]"));
        assert_eq!(system_instruction(None, None, none), None);
        assert_eq!((persona_name(None, v2), persona_name(Some("x"), v2), persona_name(None, none)), ("rth-persona-v2", "custom", "none"));
        assert!(parse(Some("rth-persona-v3")).is_err());
        // council/46: free persona text never carries the versioned-policy marker.
        assert!(!PERSONA_V1.contains("[rth-voice-policy") && !PERSONA_V2.contains("[rth-voice-policy"));
    }

    /// v2 keeps every v1 honesty rule word for word, and adds only the limit-on-demand and
    /// brevity rules (paid probe 1 (g)).
    #[test]
    fn v2_keeps_every_v1_honesty_rule() {
        for rule in [
            "You are RTH, a real-time voice assistant.",
            "Reply in the language the user speaks to you, and mirror their register",
            "Right now you can only talk with the user in this conversation.",
            "You have no tools: you cannot take notes, save anything, set reminders, look things up, act on the computer, delegate tasks, or forward anything to a team or to another person.",
            "Never claim or imply that you did, or will do, any of these.",
            "Do not say that you are a Google or OpenAI model, or name the company behind you, unless the user asks which model you run on",
        ] {
            assert!(PERSONA_V1.contains(rule) && PERSONA_V2.contains(rule), "{rule}");
        }
        assert!(PERSONA_V2.contains("Mention a limit only when the user's request actually runs into one"));
        assert!(PERSONA_V2.contains("one or two short sentences, under about eight seconds of speech (about 20 words)"));
        assert!(PERSONA_V2.contains("offer to say more instead of saying it"));
    }
}
