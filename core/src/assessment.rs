//! Asynchronous analyst verdicts. An assessment never signals a process by
//! itself. See SPEC-015.

use crate::reason::{
    REASON_ASSESS_DESTABILIZING, REASON_ASSESS_MALWARE, REASON_ASSESS_OTHER,
    REASON_ASSESS_REMOTE_ROOT, REASON_ASSESS_RESOURCE_ABUSE, REASON_ASSESS_SUSPICIOUS,
    REASON_ASSESS_SUSPICIOUS_SHELL,
};

/// What an analyst concluded about a suspicious record.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AssessmentClass {
    /// Worth a case note. The target keeps running.
    Suspicious = 1,
    /// Behavior matches a malware pattern.
    Malware = 2,
    /// Activity that can destabilize the machine.
    Destabilizing = 3,
    /// Remote root or equivalent control without an operator grant.
    RemoteRoot = 4,
    /// A shell that the service identity should not have started.
    SuspiciousShell = 5,
    /// Resource overload consistent with remote compute abuse.
    ResourceAbuse = 6,
    /// A class outside the built-in set. The report carries a stable label.
    Other = 7,
}

impl AssessmentClass {
    /// Config, report, and protocol spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Suspicious => "suspicious",
            Self::Malware => "malware",
            Self::Destabilizing => "destabilizing",
            Self::RemoteRoot => "remote_root",
            Self::SuspiciousShell => "suspicious_shell",
            Self::ResourceAbuse => "resource_abuse",
            Self::Other => "other",
        }
    }

    /// Parse a report or protocol spelling.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "suspicious" => Self::Suspicious,
            "malware" => Self::Malware,
            "destabilizing" => Self::Destabilizing,
            "remote_root" => Self::RemoteRoot,
            "suspicious_shell" => Self::SuspiciousShell,
            "resource_abuse" => Self::ResourceAbuse,
            "other" => Self::Other,
            _ => return None,
        })
    }

    /// SPEC-003 reason code for a model finding created from this class.
    pub fn reason_code(self) -> u32 {
        match self {
            Self::Suspicious => REASON_ASSESS_SUSPICIOUS,
            Self::Malware => REASON_ASSESS_MALWARE,
            Self::Destabilizing => REASON_ASSESS_DESTABILIZING,
            Self::RemoteRoot => REASON_ASSESS_REMOTE_ROOT,
            Self::SuspiciousShell => REASON_ASSESS_SUSPICIOUS_SHELL,
            Self::ResourceAbuse => REASON_ASSESS_RESOURCE_ABUSE,
            Self::Other => REASON_ASSESS_OTHER,
        }
    }

    /// Full advisory reports are required for every class except a plain
    /// `suspicious` or `other` note. Those two still produce a case note.
    pub fn full_report(self) -> bool {
        !matches!(self, Self::Suspicious | Self::Other)
    }
}
