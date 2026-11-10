//! Prometheus text exposition. SPEC-011. No metrics crate.

/// One scrape of the phase-1a counters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// `1` after the control socket is bound, otherwise `0`.
    pub up: u64,
    /// Events accepted into the pipeline.
    pub events_accepted: u64,
    /// Events dropped before the pipeline.
    pub events_dropped: u64,
    /// Findings, labeled.
    pub findings: Vec<Labeled>,
    /// Decisions, labeled.
    pub decisions: Vec<Labeled>,
    /// Age of the oldest queued event. Replay has no queue.
    pub lag_seconds: u64,
    /// Probe is attached. Phase 1a is always `0`.
    pub probe_armed: u64,
    /// Signals are armed. Phase 1a is always `0`.
    pub control_armed: u64,
    /// `1` while the agent is blind. Replay is `0`.
    pub probe_blind: u64,
}

/// A counter sample with two labels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Labeled {
    /// First label value.
    pub a: String,
    /// Second label value.
    pub b: String,
    /// Sample value.
    pub value: u64,
}

impl Snapshot {
    /// Zero sample used before the socket is bound.
    pub fn idle() -> Self {
        Self {
            up: 0,
            events_accepted: 0,
            events_dropped: 0,
            findings: Vec::new(),
            decisions: Vec::new(),
            lag_seconds: 0,
            probe_armed: 0,
            control_armed: 0,
            probe_blind: 0,
        }
    }
}

/// Render the snapshot as Prometheus text.
pub fn render(snapshot: &Snapshot) -> String {
    let mut text = String::new();
    gauge(&mut text, "ebpf_oob_up", "Daemon has bound its control socket", snapshot.up);
    counter(
        &mut text,
        "ebpf_oob_events_accepted_total",
        "Events accepted into the pipeline",
        snapshot.events_accepted,
    );
    counter(
        &mut text,
        "ebpf_oob_events_dropped_total",
        "Events dropped before the pipeline",
        snapshot.events_dropped,
    );
    text.push_str("# HELP ebpf_oob_findings_total Findings by severity and detector\n");
    text.push_str("# TYPE ebpf_oob_findings_total counter\n");
    for sample in &snapshot.findings {
        text.push_str(&format!(
            "ebpf_oob_findings_total{{severity=\"{}\",detector=\"{}\"}} {}\n",
            escape(&sample.a),
            escape(&sample.b),
            sample.value
        ));
    }
    text.push_str("# HELP ebpf_oob_control_decisions_total Gate decisions\n");
    text.push_str("# TYPE ebpf_oob_control_decisions_total counter\n");
    for sample in &snapshot.decisions {
        text.push_str(&format!(
            "ebpf_oob_control_decisions_total{{decision=\"{}\",allow_reason=\"{}\"}} {}\n",
            escape(&sample.a),
            escape(&sample.b),
            sample.value
        ));
    }
    gauge(
        &mut text,
        "ebpf_oob_pipeline_lag_seconds",
        "Age of the oldest queued event",
        snapshot.lag_seconds,
    );
    gauge(&mut text, "ebpf_oob_probe_armed", "Linux probe is attached", snapshot.probe_armed);
    gauge(
        &mut text,
        "ebpf_oob_control_armed",
        "Process control is armed",
        snapshot.control_armed,
    );
    gauge(&mut text, "ebpf_oob_probe_blind", "Probe drop or lag window is open", snapshot.probe_blind);
    text
}

fn counter(out: &mut String, name: &str, help: &str, value: u64) {
    out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}\n"));
}

fn gauge(out: &mut String, name: &str, help: &str, value: u64) {
    out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} gauge\n{name} {value}\n"));
}

fn escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}
