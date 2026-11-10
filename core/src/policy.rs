//! Mode ceiling and the policy gate from SPEC-004.
//!
//! [`decide`] is pure. It does not read the clock and it does not signal.

use crate::action::{ActionKind, ControlDecision};
use crate::finding::FindingSource;
use crate::reason;

/// Operator posture. Omitted config means [`Mode::Audit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Log and metrics only. No client alert push and no process control.
    Audit,
    /// Push alerts. No process control.
    Notify,
    /// Push alerts. May `SIGSTOP`.
    Suspend,
    /// Push alerts. May `SIGSTOP` or `SIGKILL`.
    Enforce,
    /// Push alerts. May `SIGSTOP`, `SIGKILL`, or pre-commit deny.
    Strict,
}

impl Mode {
    /// Config and protocol spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Notify => "notify",
            Self::Suspend => "suspend",
            Self::Enforce => "enforce",
            Self::Strict => "strict",
        }
    }

    /// Parse a config spelling.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "audit" => Self::Audit,
            "notify" => Self::Notify,
            "suspend" => Self::Suspend,
            "enforce" => Self::Enforce,
            "strict" => Self::Strict,
            _ => return None,
        })
    }

    /// Client alert push is on in every mode except audit.
    pub fn pushes_alerts(self) -> bool {
        !matches!(self, Self::Audit)
    }

    /// `SIGSTOP` is inside the mode ceiling.
    pub fn allows_suspend(self) -> bool {
        matches!(self, Self::Suspend | Self::Enforce | Self::Strict)
    }

    /// `SIGKILL` is inside the mode ceiling.
    pub fn allows_kill(self) -> bool {
        matches!(self, Self::Enforce | Self::Strict)
    }

    /// Pre-commit deny is inside the mode ceiling.
    pub fn allows_deny(self) -> bool {
        matches!(self, Self::Strict)
    }
}

/// Why the gate refused to signal or deny.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AllowReason {
    /// Mode ceiling is below the qualified recommendation.
    BelowCeiling,
    /// Target matches the protected set.
    Protected,
    /// Target matches the whitelist.
    Whitelisted,
    /// Suspend/kill budget for this window is already spent.
    RateLimited,
    /// No control recommendation was made.
    NoRecommendation,
    /// Confidence did not clear the floor after the model cap.
    BelowThreshold,
}

impl AllowReason {
    /// Stable log spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BelowCeiling => "below_ceiling",
            Self::Protected => "protected",
            Self::Whitelisted => "whitelisted",
            Self::RateLimited => "rate_limited",
            Self::NoRecommendation => "no_recommendation",
            Self::BelowThreshold => "below_threshold",
        }
    }

    /// SPEC-003 reason code.
    pub fn reason_code(self) -> u32 {
        match self {
            Self::Protected => reason::REASON_PROTECTED,
            Self::Whitelisted => reason::REASON_WHITELIST,
            Self::RateLimited => reason::REASON_RATE_LIMIT,
            Self::BelowThreshold => reason::REASON_BELOW_THRESHOLD,
            Self::BelowCeiling => reason::REASON_BELOW_CEILING,
            Self::NoRecommendation => reason::REASON_NO_RECOMMENDATION,
        }
    }
}

/// Model outputs are clamped to this before threshold checks.
/// A model cannot reach [`DEFAULT_KILL_MIN_CONFIDENCE`].
pub const MODEL_CONFIDENCE_CAP: f32 = 0.99;

/// Default confidence required to kill or to pre-commit deny.
pub const DEFAULT_KILL_MIN_CONFIDENCE: f32 = 1.0;

/// Default confidence required to suspend.
pub const DEFAULT_SUSPEND_MIN_CONFIDENCE: f32 = 0.95;

/// Default global suspend/kill actions in a 60s window.
pub const DEFAULT_ACTIONS_PER_MINUTE: u32 = 30;

/// Default per-pid suspend/kill actions in a 60s window.
pub const DEFAULT_ACTIONS_PER_PID_PER_MINUTE: u32 = 5;

const _: () = {
    assert!(DEFAULT_KILL_MIN_CONFIDENCE > MODEL_CONFIDENCE_CAP);
    assert!(DEFAULT_SUSPEND_MIN_CONFIDENCE <= MODEL_CONFIDENCE_CAP);
    assert!(DEFAULT_SUSPEND_MIN_CONFIDENCE > 0.0);
};

/// Inputs to [`decide`]. The caller owns rate-limit state.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GateInput {
    /// Operator posture.
    pub mode: Mode,
    /// Detector recommendation.
    pub recommend: ActionKind,
    /// Confidence before the model cap.
    pub confidence: f32,
    /// Who produced the recommendation.
    pub source: FindingSource,
    /// Target is pid 1, a kernel thread, the agent, or a protect-list entry.
    pub target_protected: bool,
    /// Target matches the whitelist.
    pub target_whitelisted: bool,
    /// Suspend/kill budget for this window is already spent.
    pub rate_limited: bool,
    /// Floor for kill and for pre-commit deny.
    pub kill_min_confidence: f32,
    /// Floor for suspend.
    pub suspend_min_confidence: f32,
}

/// Apply SPEC-004. The result is not a signal.
#[must_use]
pub fn decide(input: &GateInput) -> ControlDecision {
    let mut confidence = input.confidence;
    if input.source == FindingSource::Model {
        confidence = confidence.min(MODEL_CONFIDENCE_CAP);
    }
    if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
        return ControlDecision::Allow(AllowReason::BelowThreshold);
    }

    let mut qualified = input.recommend;
    let mut threshold_block = false;
    if qualified == ActionKind::Deny && confidence < input.kill_min_confidence {
        qualified = ActionKind::None;
        threshold_block = true;
    } else if qualified == ActionKind::Kill && confidence < input.kill_min_confidence {
        qualified = ActionKind::Suspend;
    }
    if qualified == ActionKind::Suspend && confidence < input.suspend_min_confidence {
        qualified = ActionKind::None;
        threshold_block = true;
    }
    if qualified == ActionKind::None {
        return ControlDecision::Allow(if threshold_block {
            AllowReason::BelowThreshold
        } else {
            AllowReason::NoRecommendation
        });
    }

    if input.target_protected {
        return ControlDecision::Allow(AllowReason::Protected);
    }
    if input.target_whitelisted {
        return ControlDecision::Allow(AllowReason::Whitelisted);
    }

    let candidate = match input.mode {
        Mode::Audit | Mode::Notify => {
            return ControlDecision::Allow(AllowReason::BelowCeiling);
        }
        Mode::Suspend => match qualified {
            ActionKind::Kill | ActionKind::Suspend => ControlDecision::Suspend,
            ActionKind::Deny => return ControlDecision::Allow(AllowReason::BelowCeiling),
            ActionKind::None => unreachable!("none already returned"),
        },
        Mode::Enforce => match qualified {
            ActionKind::Kill => ControlDecision::Kill,
            ActionKind::Suspend => ControlDecision::Suspend,
            ActionKind::Deny => return ControlDecision::Allow(AllowReason::BelowCeiling),
            ActionKind::None => unreachable!("none already returned"),
        },
        Mode::Strict => match qualified {
            ActionKind::Kill => ControlDecision::Kill,
            ActionKind::Suspend => ControlDecision::Suspend,
            ActionKind::Deny => ControlDecision::Deny,
            ActionKind::None => unreachable!("none already returned"),
        },
    };
    if matches!(candidate, ControlDecision::Suspend | ControlDecision::Kill) && input.rate_limited
    {
        return ControlDecision::Allow(AllowReason::RateLimited);
    }
    candidate
}
