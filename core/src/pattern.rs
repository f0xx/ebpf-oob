//! Sequence patterns and the in-memory matcher. SPEC-009.
//!
//! The daemon feeds patterns that were read back from the corpus, so the
//! per-event path does not parse JSON and does not open the lookup database.

use std::collections::HashMap;

use crate::action::ActionKind;
use crate::event::{Event, EventKind};
use crate::finding::{Finding, FindingSource, Severity};
use crate::reason::{REASON_PATTERN_ANON_EXEC, REASON_PATTERN_TRACE_MEMFD};

/// How many prefix events one pid may retain for one pattern.
const PREFIX_EVENT_CAP: usize = 64;
/// Prefix state older than this is dropped, even when `within_ms` is shorter.
const PREFIX_KEEP_NS: u64 = 60 * 1_000_000_000;

/// One compiled pattern. `app` empty means the pattern is global.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    /// Stable id. Also the detector name on a finding.
    pub id: String,
    /// Ordered event kinds. At least one.
    pub sequence: Vec<EventKind>,
    /// Maximum age of the oldest event in a live prefix.
    pub within_ms: u64,
    /// Registry code for this id.
    pub reason_code: u32,
    /// Finding severity.
    pub severity: Severity,
    /// Process-control request. The gate still has to agree.
    pub recommend: ActionKind,
    /// When set, the event executable must contain this path component.
    pub app: Option<String>,
}

/// Reason code for an in-tree pattern id. Unknown ids are not assigned a code.
pub fn registry_reason(id: &str) -> Option<u32> {
    match id {
        "anon_exec_after_ptrace" => Some(REASON_PATTERN_ANON_EXEC),
        "trace_then_memfd" => Some(REASON_PATTERN_TRACE_MEMFD),
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct Prefix {
    start_ns: u64,
    ids: Vec<u64>,
}

/// Per-pid prefix state for a set of patterns.
#[derive(Debug)]
pub struct Matcher {
    patterns: Vec<Pattern>,
    state: HashMap<(u64, i32, usize), Prefix>,
}

impl Matcher {
    /// Match `patterns` in the order given. Each pattern is tracked on its own.
    pub fn new(patterns: Vec<Pattern>) -> Self {
        Self {
            patterns,
            state: HashMap::new(),
        }
    }

    /// Advance every pattern for this event. Completions are returned in pattern order.
    pub fn push(&mut self, event: &Event) -> Vec<Finding> {
        let mut found = Vec::new();
        for index in 0..self.patterns.len() {
            if let Some(finding) = self.push_one(index, event) {
                found.push(finding);
            }
        }
        found
    }

    fn push_one(&mut self, index: usize, event: &Event) -> Option<Finding> {
        let pattern = &self.patterns[index];
        if let Some(app) = &pattern.app {
            let exe = event.exe.as_deref().unwrap_or("");
            if !exe.split('/').any(|part| part == app) {
                return None;
            }
        }
        let key = (event.namespaces.pid, event.pid, index);
        let within_ns = pattern.within_ms.saturating_mul(1_000_000);
        let mut prefix = self.state.remove(&key);
        if let Some(existing) = prefix.as_ref() {
            let stale = event.ts_ns < existing.start_ns
                || event.ts_ns.saturating_sub(existing.start_ns) > within_ns
                || event.ts_ns.saturating_sub(existing.start_ns) > PREFIX_KEEP_NS
                || existing.ids.len() >= PREFIX_EVENT_CAP;
            if stale {
                prefix = None;
            }
        }
        let step = prefix.as_ref().map(|item| item.ids.len()).unwrap_or(0);
        let expected = pattern.sequence.get(step).copied();
        if expected != Some(event.kind) {
            prefix = None;
            if pattern.sequence.first().copied() != Some(event.kind) {
                return None;
            }
        }
        let mut prefix = prefix.unwrap_or(Prefix {
            start_ns: event.ts_ns,
            ids: Vec::new(),
        });
        if prefix.ids.is_empty() {
            prefix.start_ns = event.ts_ns;
        }
        prefix.ids.push(event.id);
        if prefix.ids.len() == pattern.sequence.len() {
            let ids = prefix.ids;
            let finding = Finding::new(
                pattern.id.clone(),
                pattern.reason_code,
                pattern.severity,
                1.0,
                FindingSource::Rule,
                pattern.recommend,
                ids,
            )
            .expect("compiled pattern produces a legal finding");
            return Some(finding);
        }
        self.state.insert(key, prefix);
        None
    }
}
