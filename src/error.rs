//! Error classes of a gateway operation.

use std::fmt;

/// Where an error came from. A child's own `isError` result is not an error of the
/// gateway and is passed through as a result, not as a [`GwError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrClass {
    /// The gateway refused or failed before anything was sent (policy, validation, queue,
    /// header command, unknown server/tool).
    Gateway,
    /// The transport to the child failed (connect, or after the call was sent).
    Transport,
}

impl ErrClass {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrClass::Gateway => "gateway",
            ErrClass::Transport => "transport",
        }
    }
}

/// A gateway-authored error. Scrubbing of known secrets happens when the message is
/// turned into model-facing text.
#[derive(Debug, Clone)]
pub struct GwError {
    pub class: ErrClass,
    pub message: String,
    /// True once the call was handed to the transport (outcome may be unknown).
    pub sent: bool,
}

impl GwError {
    pub fn gateway(message: impl Into<String>) -> Self {
        Self {
            class: ErrClass::Gateway,
            message: message.into(),
            sent: false,
        }
    }

    /// Transport failure before the call was sent.
    pub fn transport_not_sent(message: impl Into<String>) -> Self {
        Self {
            class: ErrClass::Transport,
            message: message.into(),
            sent: false,
        }
    }

    /// Transport failure after the call was sent.
    pub fn transport_sent(message: impl Into<String>) -> Self {
        Self {
            class: ErrClass::Transport,
            message: message.into(),
            sent: true,
        }
    }
}

impl fmt::Display for GwError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for GwError {}

/// Truncate to at most `max` characters, appending an ellipsis when cut.
pub fn cap_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}
