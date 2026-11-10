//! Process-control actions. Alerting is not an action; it follows severity.

use crate::policy::AllowReason;

/// Recommendation or applied control. Discriminants are the plugin ABI.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ActionKind {
    /// No process-control request.
    None = 0,
    /// Stop the process with `SIGSTOP`.
    Suspend = 1,
    /// Terminate the process with `SIGKILL`.
    Kill = 2,
    /// Pre-commit syscall deny. Legal only in `strict` mode.
    Deny = 3,
}

impl ActionKind {
    /// Wire and config spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Suspend => "suspend",
            Self::Kill => "kill",
            Self::Deny => "deny",
        }
    }

    /// Parse a config or protocol spelling.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "none" => Self::None,
            "suspend" => Self::Suspend,
            "kill" => Self::Kill,
            "deny" => Self::Deny,
            _ => return None,
        })
    }

    /// Plugin ABI discriminant. Unknown values are `None` in the `Option` sense.
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::None,
            1 => Self::Suspend,
            2 => Self::Kill,
            3 => Self::Deny,
            _ => return None,
        })
    }
}

/// What the executor is allowed to do after the policy gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ControlDecision {
    /// Do not signal and do not deny.
    Allow(AllowReason),
    /// `SIGSTOP` a non-protected process this agent is allowed to stop.
    Suspend,
    /// `SIGKILL` a non-protected process this agent is allowed to stop.
    Kill,
    /// Install or consult a pre-commit deny. Phase 3.
    Deny,
}

impl ControlDecision {
    /// Stable log spelling of the decision, without the allow reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow(_) => "allow",
            Self::Suspend => "suspend",
            Self::Kill => "kill",
            Self::Deny => "deny",
        }
    }

    /// Reason code when the decision does not signal. `None` for signal decisions.
    pub fn allow_reason(self) -> Option<AllowReason> {
        match self {
            Self::Allow(reason) => Some(reason),
            Self::Suspend | Self::Kill | Self::Deny => None,
        }
    }

    /// Registry code for an allow decision.
    pub fn reason_code(self) -> Option<u32> {
        self.allow_reason().map(AllowReason::reason_code)
    }
}
