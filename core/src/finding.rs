//! Detector output, before the policy gate.

use crate::action::ActionKind;
use crate::id::is_stable_id;
use crate::reason::{DETECTOR_REASON_MIN, PLUGIN_REASON_MIN};

/// How serious a finding is. Numeric order is severity order.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Diagnostic detail.
    Info = 0,
    /// Weak or early signal.
    Low = 1,
    /// Worth a log line at the default syslog floor.
    Medium = 2,
    /// Default client-alert floor.
    High = 3,
    /// Highest detector severity.
    Critical = 4,
}

impl Severity {
    /// Config and protocol spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Corpus discriminant. Unknown values are rejected.
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::Info,
            1 => Self::Low,
            2 => Self::Medium,
            3 => Self::High,
            4 => Self::Critical,
            _ => return None,
        })
    }

    /// Parse a config or protocol spelling.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "info" => Self::Info,
            "low" => Self::Low,
            "medium" => Self::Medium,
            "high" => Self::High,
            "critical" => Self::Critical,
            _ => return None,
        })
    }
}

/// Who produced a finding. This selects the legal reason-code range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FindingSource {
    /// Core gate, health, or configuration.
    Core,
    /// Deterministic pattern or signature rule. May emit confidence `1.0`.
    Rule,
    /// Statistical or neural detector. The gate clamps confidence.
    Model,
    /// A loaded filter plugin.
    Plugin,
}

impl FindingSource {
    /// Log spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Rule => "rule",
            Self::Model => "model",
            Self::Plugin => "plugin",
        }
    }
}

/// Why [`Finding::new`] rejected a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingError {
    /// Detector name is not a stable id.
    Detector,
    /// Reason code is outside the range for the source.
    ReasonCode,
    /// Confidence is non-finite or outside `0.0..=1.0`.
    Confidence,
    /// A finding must cite at least one event id.
    Events,
}

impl std::fmt::Display for FindingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::Detector => "detector name is not a stable id",
            Self::ReasonCode => "reason code is outside the range for this source",
            Self::Confidence => "confidence must be finite and in 0.0..=1.0",
            Self::Events => "finding must cite at least one event",
        };
        formatter.write_str(text)
    }
}

impl std::error::Error for FindingError {}

/// One detector result. It does not by itself signal a process.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    /// Stable detector or pattern id.
    pub detector: String,
    /// Registry code. See SPEC-003.
    pub reason_code: u32,
    /// Severity used for syslog and client push.
    pub severity: Severity,
    /// `1.0` is reserved for deterministic rules at the gate.
    pub confidence: f32,
    /// Provenance, used to clamp model output.
    pub source: FindingSource,
    /// Process-control request. `None` means alert only.
    pub recommend: ActionKind,
    /// Evidence. The first id is the completing event for a sequence rule.
    pub event_ids: Vec<u64>,
}

impl Finding {
    /// Build a finding and check its invariants.
    pub fn new(
        detector: impl Into<String>,
        reason_code: u32,
        severity: Severity,
        confidence: f32,
        source: FindingSource,
        recommend: ActionKind,
        event_ids: Vec<u64>,
    ) -> Result<Self, FindingError> {
        let finding = Self {
            detector: detector.into(),
            reason_code,
            severity,
            confidence,
            source,
            recommend,
            event_ids,
        };
        finding.check()?;
        Ok(finding)
    }

    /// Invariants required before a finding reaches the gate.
    pub fn check(&self) -> Result<(), FindingError> {
        if !is_stable_id(&self.detector) {
            return Err(FindingError::Detector);
        }
        if !legal_reason(self.source, self.reason_code) {
            return Err(FindingError::ReasonCode);
        }
        if !self.confidence.is_finite() || !(0.0..=1.0).contains(&self.confidence) {
            return Err(FindingError::Confidence);
        }
        if self.event_ids.is_empty() || self.event_ids.contains(&0) {
            return Err(FindingError::Events);
        }
        Ok(())
    }
}

fn legal_reason(source: FindingSource, code: u32) -> bool {
    match source {
        FindingSource::Core => (1..DETECTOR_REASON_MIN).contains(&code),
        FindingSource::Rule | FindingSource::Model => {
            (DETECTOR_REASON_MIN..PLUGIN_REASON_MIN).contains(&code)
        }
        FindingSource::Plugin => code >= PLUGIN_REASON_MIN,
    }
}
