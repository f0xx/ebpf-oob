//! Synthetic replay files. SPEC-009.

use crate::event::{Event, EventKind, Namespaces, RuntimeClass};

/// Why a replay file was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayError {
    /// Operator-facing explanation.
    pub message: String,
}

impl std::fmt::Display for ReplayError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ReplayError {}

/// Load a replay document from bytes.
pub fn load(bytes: &[u8]) -> Result<Vec<Event>, ReplayError> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|error| err(format!("replay json: {error}")))?;
    let schema = value.get("schema").and_then(|item| item.as_u64());
    if schema != Some(1) {
        return Err(err("replay schema must be 1"));
    }
    let rows = value
        .get("events")
        .and_then(|item| item.as_array())
        .ok_or_else(|| err("replay events must be an array"))?;
    let mut events = Vec::with_capacity(rows.len());
    let mut next_id = 1u64;
    let mut next_ts = 0u64;
    for row in rows {
        let id = match row.get("id") {
            Some(value) => value
                .as_u64()
                .ok_or_else(|| err("replay id must be an integer"))?,
            None => {
                let id = next_id;
                next_id += 1;
                id
            }
        };
        let ts_ns = match row.get("ts_ns") {
            Some(value) => value
                .as_u64()
                .ok_or_else(|| err("replay ts_ns must be an integer"))?,
            None => {
                let ts = next_ts;
                next_ts = next_ts.saturating_add(1_000_000);
                ts
            }
        };
        if row.get("id").is_none() {
            next_id = next_id.max(id + 1);
        }
        let kind = row
            .get("kind")
            .and_then(|item| item.as_str())
            .and_then(EventKind::parse)
            .ok_or_else(|| err("replay event kind is missing or unknown"))?;
        let event = Event {
            id,
            ts_ns,
            kind,
            pid: int(row, "pid")?,
            tid: int(row, "tid")?,
            ppid: int(row, "ppid")?,
            uid: uint(row, "uid")?,
            gid: uint(row, "gid")?,
            cgroup_id: row.get("cgroup_id").and_then(|item| item.as_u64()).unwrap_or(0),
            comm: row
                .get("comm")
                .and_then(|item| item.as_str())
                .unwrap_or("")
                .to_string(),
            exe: row
                .get("exe")
                .and_then(|item| item.as_str())
                .map(str::to_string),
            runtime: RuntimeClass::Unknown,
            namespaces: Namespaces {
                pid: row
                    .get("pidns")
                    .and_then(|item| item.as_u64())
                    .unwrap_or(0),
                ..Namespaces::default()
            },
            security: Vec::new(),
        };
        events.push(
            event
                .checked()
                .map_err(|error| err(format!("replay event rejected: {error}")))?,
        );
    }
    Ok(events)
}

fn int(row: &serde_json::Value, key: &str) -> Result<i32, ReplayError> {
    row.get(key)
        .and_then(|item| item.as_i64())
        .and_then(|value| i32::try_from(value).ok())
        .ok_or_else(|| err(format!("replay {key} must be an i32")))
}

fn uint(row: &serde_json::Value, key: &str) -> Result<u32, ReplayError> {
    row.get(key)
        .and_then(|item| item.as_u64())
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| err(format!("replay {key} must be a u32")))
}

fn err(message: impl Into<String>) -> ReplayError {
    ReplayError {
        message: message.into(),
    }
}
