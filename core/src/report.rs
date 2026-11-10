//! Advisory JSON for a high-severity rule finding. SPEC-015.
//!
//! The file describes the observation. It does not contain a request the
//! reader should send, and it is not uploaded.

use std::fs;
use std::path::Path;

use crate::action::ControlDecision;
use crate::event::Event;
use crate::finding::Finding;

/// Why an advisory was not written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportError {
    /// Operator-facing explanation.
    pub message: String,
}

impl std::fmt::Display for ReportError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ReportError {}

/// Write one advisory. `events` is the matched sequence, completing event last.
pub fn write_advisory(
    directory: &Path,
    finding: &Finding,
    events: &[&Event],
    decision: ControlDecision,
) -> Result<std::path::PathBuf, ReportError> {
    fs::create_dir_all(directory).map_err(|error| err(format!("report dir: {error}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o750))
            .map_err(|error| err(format!("report dir mode: {error}")))?;
    }
    let class = if finding.detector == "anon_exec_after_ptrace" {
        "malware"
    } else {
        "suspicious"
    };
    let summary = match finding.detector.as_str() {
        "anon_exec_after_ptrace" => {
            "Same-pid ptrace, memfd_create, then execve within the pattern window."
        }
        "trace_then_memfd" => "Same-pid ptrace followed by memfd_create within the pattern window.",
        other => other,
    };
    let allow = decision
        .allow_reason()
        .map(|reason| reason.as_str())
        .unwrap_or("");
    let core_action = if allow.is_empty() {
        decision.as_str().to_string()
    } else {
        format!("{} {allow}", decision.as_str())
    };
    let evidence: Vec<serde_json::Value> = events
        .iter()
        .map(|event| {
            let mut row = serde_json::json!({
                "kind": event.kind.as_str(),
                "pid": event.pid,
                "comm": event.comm,
            });
            if let Some(exe) = &event.exe {
                row["exe"] = serde_json::Value::String(exe.clone());
            }
            row
        })
        .collect();
    let observed = events.last().map(|event| event.ts_ns).unwrap_or(0);
    let document = serde_json::json!({
        "schema": 1,
        "id": format!("{}-{}", finding.detector, finding.event_ids.first().unwrap_or(&0)),
        "report_kind": "advisory",
        "source": "rule",
        "class": class,
        "summary": summary,
        "impact": "Describes observed behavior. No CVE id is assigned.",
        "application": events.first().map(|event| event.comm.as_str()).unwrap_or("unknown"),
        "runtime": "unknown",
        "node_id": "local",
        "observed_at": format_ts(observed),
        "evidence": evidence,
        "steps_to_reproduce": [{
            "action": "replay",
            "detail": "Replay the synthetic fixture through the pattern matcher. Do not treat this sentence as a command to run against a host."
        }],
        "core_action": core_action,
        "suggested_containment": "Keep the current mode until an operator reviews the advisory. Do not apply this sentence as a signal.",
        "cve_id": null
    });
    let path = directory.join(format!("{}.json", document["id"].as_str().unwrap_or("advisory")));
    let mut text = serde_json::to_string_pretty(&document).map_err(|error| err(format!("report json: {error}")))?;
    text.push('\n');
    fs::write(&path, text).map_err(|error| err(format!("report write: {error}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640))
            .map_err(|error| err(format!("report mode: {error}")))?;
    }
    Ok(path)
}

fn format_ts(ts_ns: u64) -> String {
    let seconds = ts_ns / 1_000_000_000;
    let nanos = ts_ns % 1_000_000_000;
    if nanos == 0 {
        format!("1970-01-01T00:00:{seconds:02}Z")
    } else {
        format!("1970-01-01T00:00:{seconds:02}.{nanos:09}Z")
    }
}

fn err(message: impl Into<String>) -> ReportError {
    ReportError {
        message: message.into(),
    }
}
