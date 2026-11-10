//! Replay pipeline: corpus match, policy gate, client notices.
//!
//! This module does not signal, attach a probe, or open a socket.

use crate::action::ControlDecision;
use crate::config::Config;
use crate::corpus;
use crate::event::Event;
use crate::finding::{Finding, Severity};
use crate::pattern::{Matcher, Pattern};
use crate::policy::{decide, GateInput};

/// One client-visible record. The tray translates `band_key` and `detail_key`.
#[derive(Clone, Debug, PartialEq)]
pub struct Notice {
    /// `status` or `activity`.
    pub kind: String,
    /// Service state when `kind` is `status`.
    pub state: String,
    /// `severity.alarm` or `severity.warning` when `kind` is `activity`.
    pub band_key: String,
    /// Detector id.
    pub detector: String,
    /// Severity spelling.
    pub severity: String,
    /// Target pid.
    pub pid: i32,
    /// Target comm.
    pub comm: String,
    /// Rule confidence.
    pub confidence: f32,
    /// Registry code.
    pub reason_code: u32,
    /// Catalog key for the description.
    pub detail_key: String,
}

/// Result of one replay.
#[derive(Clone, Debug, PartialEq)]
pub struct Outcome {
    /// Findings in completion order.
    pub findings: Vec<Finding>,
    /// Gate result aligned with [`Outcome::findings`].
    pub decisions: Vec<ControlDecision>,
    /// Notices the tray should show. Audit mode produces none.
    pub notices: Vec<Notice>,
    /// Corpus image that was matched.
    pub corpus: Vec<u8>,
}

/// Match `events` with `patterns`, then run the gate.
pub fn run(config: &Config, patterns: Vec<Pattern>, events: &[Event]) -> Result<Outcome, corpus::CorpusError> {
    let image = corpus::compile(&patterns);
    let loaded = corpus::parse(&image)?;
    let mut matcher = Matcher::new(loaded);
    let mut findings = Vec::new();
    let mut decisions = Vec::new();
    let mut notices = Vec::new();
    let mut by_id: Vec<(&Event, Vec<Finding>)> = Vec::new();
    for event in events {
        let found = matcher.push(event);
        if !found.is_empty() {
            by_id.push((event, found));
        }
    }
    for (event, found) in by_id {
        for finding in found {
            let protected = event.pid == 1
                || config.protect_pids.contains(&event.pid)
                || event.exe.as_ref().is_some_and(|exe| {
                    config
                        .protect_exe_prefixes
                        .iter()
                        .any(|prefix| exe.starts_with(prefix))
                });
            let whitelisted = event.exe.as_ref().is_some_and(|exe| {
                config
                    .whitelist_prefixes
                    .iter()
                    .any(|prefix| exe.starts_with(prefix))
            });
            let decision = decide(&GateInput {
                mode: config.mode,
                recommend: finding.recommend,
                confidence: finding.confidence,
                source: finding.source,
                target_protected: protected,
                target_whitelisted: whitelisted,
                rate_limited: false,
                kill_min_confidence: config.kill_min_confidence,
                suspend_min_confidence: config.suspend_min_confidence,
            });
            if let Some(notice) = notice_for(config, event, &finding) {
                notices.push(notice);
            }
            findings.push(finding);
            decisions.push(decision);
        }
    }
    Ok(Outcome {
        findings,
        decisions,
        notices,
        corpus: image,
    })
}

fn notice_for(config: &Config, event: &Event, finding: &Finding) -> Option<Notice> {
    if !config.mode.pushes_alerts() || finding.severity < config.alert_min_severity {
        return None;
    }
    let band_key = match finding.severity {
        Severity::High | Severity::Critical => "severity.alarm",
        Severity::Medium | Severity::Low => "severity.warning",
        Severity::Info => return None,
    };
    Some(Notice {
        kind: "activity".to_string(),
        state: String::new(),
        band_key: band_key.to_string(),
        detector: finding.detector.clone(),
        severity: finding.severity.as_str().to_string(),
        pid: event.pid,
        comm: event.comm.clone(),
        confidence: finding.confidence,
        reason_code: finding.reason_code,
        detail_key: format!("activity.{}", finding.detector),
    })
}

/// Service-status notice. `state` is `active`, `off`, or `disabled`.
pub fn status_notice(state: &str) -> Notice {
    Notice {
        kind: "status".to_string(),
        state: state.to_string(),
        band_key: String::new(),
        detector: String::new(),
        severity: String::new(),
        pid: 0,
        comm: String::new(),
        confidence: 0.0,
        reason_code: 0,
        detail_key: format!("status.{state}"),
    }
}
