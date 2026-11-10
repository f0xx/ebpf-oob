//! Turn an advisory's observed sequence into a known pattern.
//!
//! Only sequences that already have a registry code become rules. An unknown
//! CVE id does not create a new detector and does not carry exploit text.

use crate::action::ActionKind;
use crate::event::EventKind;
use crate::finding::Severity;
use crate::pattern::{registry_reason, Pattern};

/// Build a pattern when `kinds` is a registered sequence.
pub fn pattern_for_kinds(kinds: &[EventKind]) -> Option<Pattern> {
    let names: Vec<&str> = kinds.iter().map(|kind| kind.as_str()).collect();
    let (id, severity, recommend) = match names.as_slice() {
        ["ptrace", "memfd_create", "execve"] => ("anon_exec_after_ptrace", Severity::High, ActionKind::Suspend),
        ["ptrace", "memfd_create"] => ("trace_then_memfd", Severity::Medium, ActionKind::None),
        _ => return None,
    };
    Some(Pattern {
        id: id.to_string(),
        sequence: kinds.to_vec(),
        within_ms: 2000,
        reason_code: registry_reason(id).expect("registered sequence"),
        severity,
        recommend,
        app: None,
    })
}

/// Read `evidence[].kind` from an advisory object.
pub fn pattern_from_advisory(value: &serde_json::Value) -> Result<Option<Pattern>, String> {
    let rows = value
        .get("evidence")
        .and_then(|item| item.as_array())
        .ok_or_else(|| "advisory evidence must be an array".to_string())?;
    let mut kinds = Vec::with_capacity(rows.len());
    for row in rows {
        let name = row.get("kind").and_then(|item| item.as_str()).ok_or_else(|| "evidence kind is missing".to_string())?;
        kinds.push(EventKind::parse(name).ok_or_else(|| format!("unknown evidence kind {name}"))?);
    }
    Ok(pattern_for_kinds(&kinds))
}
