//! Herdr (`hc` / herdr-app) agent status reports over OSC 7501.
//!
//! Inside a herdr-core terminal (`HC_TERMINAL_ID` is set) the TUI tells Herdr what it is doing,
//! so the app lists it as an agent with a live state (working / done / idle / error) like any
//! other coding agent, and `hc wait` can tell when a turn ends.
//!
//! Wire format (root record): `ESC ] 7501 ; :state=<word>:app=alex[:msg=<base64 UTF-8>] BEL`.
//! Outside herdr nothing is written.

use std::io::Write;

/// The status word Herdr understands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HerdrState {
    Idle,
    Working,
    Done,
    Error(String),
}

impl HerdrState {
    fn word(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Working => "working",
            Self::Done => "done",
            Self::Error(_) => "error",
        }
    }
}

/// How the last run ended, kept by the UI state so the reporter can say `done` or `error`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    Completed,
    Cancelled,
    Failed(String),
}

/// What to report for the given UI state.
pub fn state_for(busy: bool, last: Option<&RunOutcome>) -> HerdrState {
    if busy {
        return HerdrState::Working;
    }
    match last {
        Some(RunOutcome::Completed) => HerdrState::Done,
        Some(RunOutcome::Failed(msg)) => HerdrState::Error(msg.clone()),
        Some(RunOutcome::Cancelled) | None => HerdrState::Idle,
    }
}

/// Emits a report only when the state changes, and only inside herdr-core.
pub struct HerdrReporter {
    enabled: bool,
    last: Option<HerdrState>,
}

impl HerdrReporter {
    pub fn from_env() -> Self {
        let enabled = std::env::var_os("HC_TERMINAL_ID").is_some_and(|v| !v.is_empty())
            && std::env::var_os("ALEX_NO_HERDR_STATUS").is_none();
        Self {
            enabled,
            last: None,
        }
    }

    /// Write the report to `out` if `state` differs from the last one sent.
    pub fn update<W: Write>(&mut self, out: &mut W, state: HerdrState) -> std::io::Result<()> {
        if !self.enabled || self.last.as_ref() == Some(&state) {
            return Ok(());
        }
        out.write_all(encode(&state).as_bytes())?;
        out.flush()?;
        self.last = Some(state);
        Ok(())
    }
}

/// The OSC 7501 sequence for `state`.
pub fn encode(state: &HerdrState) -> String {
    let mut s = format!("\x1b]7501;:state={}:app=alex", state.word());
    if let HerdrState::Error(msg) = state {
        let msg: String = msg.chars().take(200).collect();
        if !msg.is_empty() {
            s.push_str(":msg=");
            s.push_str(&base64(msg.as_bytes()));
        }
    }
    s.push('\x07');
    s
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_root_records() {
        assert_eq!(
            encode(&HerdrState::Working),
            "\x1b]7501;:state=working:app=alex\x07"
        );
        assert_eq!(
            encode(&HerdrState::Done),
            "\x1b]7501;:state=done:app=alex\x07"
        );
        assert_eq!(
            encode(&HerdrState::Error("thinking hard".into())),
            "\x1b]7501;:state=error:app=alex:msg=dGhpbmtpbmcgaGFyZA==\x07"
        );
    }

    #[test]
    fn base64_padding() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
    }

    #[test]
    fn maps_ui_state() {
        assert_eq!(
            state_for(true, Some(&RunOutcome::Completed)),
            HerdrState::Working
        );
        assert_eq!(state_for(false, None), HerdrState::Idle);
        assert_eq!(
            state_for(false, Some(&RunOutcome::Completed)),
            HerdrState::Done
        );
        assert_eq!(
            state_for(false, Some(&RunOutcome::Cancelled)),
            HerdrState::Idle
        );
        assert_eq!(
            state_for(false, Some(&RunOutcome::Failed("x".into()))),
            HerdrState::Error("x".into())
        );
    }

    #[test]
    fn reports_only_changes() {
        let mut r = HerdrReporter {
            enabled: true,
            last: None,
        };
        let mut out = Vec::new();
        r.update(&mut out, HerdrState::Idle).unwrap();
        r.update(&mut out, HerdrState::Idle).unwrap();
        r.update(&mut out, HerdrState::Working).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\x1b]7501;:state=idle:app=alex\x07\x1b]7501;:state=working:app=alex\x07"
        );
        let mut off = HerdrReporter {
            enabled: false,
            last: None,
        };
        let mut out = Vec::new();
        off.update(&mut out, HerdrState::Working).unwrap();
        assert!(out.is_empty());
    }
}
