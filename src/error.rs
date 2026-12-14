//! Error classes of a gateway operation.

use std::fmt;

use crate::oauth::LoginInfo;

/// Where an error came from. A child's own `isError` result is not an error of the
/// gateway and is passed through as a result, not as a [`GwError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrClass {
    /// The gateway refused or failed before anything was sent (policy, validation, queue,
    /// header command, unknown server/tool).
    Gateway,
    /// The transport to the child failed (connect, or after the call was sent).
    Transport,
    /// The server needs (or refused) OAuth authorization: login required, a failed token
    /// refresh or a 401/403. Never counted by the circuit breaker.
    Auth,
}

impl ErrClass {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrClass::Gateway => "gateway",
            ErrClass::Transport => "transport",
            ErrClass::Auth => "auth",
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
    /// Set on an auth error that needs an interactive login: what the operator must do.
    pub auth: Option<Box<AuthHint>>,
}

/// What a "login required" reply tells the operator.
#[derive(Debug, Clone)]
pub struct AuthHint {
    /// `login-required`.
    pub state: &'static str,
    /// The kebab-case reason (`no-tokens`, `refresh-rejected`, ...).
    pub reason: String,
    /// The pending login (with the authorization URL), when one is available.
    pub info: Option<LoginInfo>,
    /// `mcp-lazy-gateway auth login <server>` with the flags of this gateway.
    pub login_command: String,
    /// `mcp-lazy-gateway auth complete -` with the same flags (the address is read from
    /// stdin).
    pub complete_command: String,
}

impl GwError {
    pub fn gateway(message: impl Into<String>) -> Self {
        Self {
            class: ErrClass::Gateway,
            message: message.into(),
            sent: false,
            auth: None,
        }
    }

    /// Transport failure before the call was sent.
    pub fn transport_not_sent(message: impl Into<String>) -> Self {
        Self {
            class: ErrClass::Transport,
            message: message.into(),
            sent: false,
            auth: None,
        }
    }

    /// Transport failure after the call was sent.
    pub fn transport_sent(message: impl Into<String>) -> Self {
        Self {
            class: ErrClass::Transport,
            message: message.into(),
            sent: true,
            auth: None,
        }
    }

    /// An authorization problem; nothing was sent. `hint` is set for a login-required
    /// error.
    pub fn auth(message: impl Into<String>, hint: Option<AuthHint>) -> Self {
        Self {
            class: ErrClass::Auth,
            message: message.into(),
            sent: false,
            auth: hint.map(Box::new),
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
