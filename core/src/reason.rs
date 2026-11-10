//! Reason-code registry. SPEC-003 is the narrative copy; these constants are
//! what tests lock. Core codes occupy `1..=999`. In-tree detectors occupy
//! `1000..=9999`. Plugin codes start at `10000`.

/// Control suppressed because the target is protected.
pub const REASON_PROTECTED: u32 = 1;
/// Control suppressed because the target is whitelisted.
pub const REASON_WHITELIST: u32 = 2;
/// Suspend or kill converted to no signal because the rate limit is open.
pub const REASON_RATE_LIMIT: u32 = 3;
/// Recommendation dropped because confidence is below the configured floor.
pub const REASON_BELOW_THRESHOLD: u32 = 4;
/// Recommendation dropped because the configured mode does not allow it.
pub const REASON_BELOW_CEILING: u32 = 5;
/// Detector or filter offered no process-control recommendation.
pub const REASON_NO_RECOMMENDATION: u32 = 6;
/// Userspace fell behind and kernel or queue drops mean the agent is blind.
pub const REASON_PROBE_BLIND: u32 = 7;
/// A plugin failed and was removed from the chain.
pub const REASON_PLUGIN_FAULT: u32 = 8;
/// Configuration was rejected. The process must not start.
pub const REASON_CONFIG_REJECTED: u32 = 9;
/// Internal fault. Enforcement must drop to audit behavior.
pub const REASON_INTERNAL_FAULT: u32 = 10;
/// Built-in pattern `anon_exec_after_ptrace`.
pub const REASON_PATTERN_ANON_EXEC: u32 = 1001;
/// Built-in pattern `trace_then_memfd`. Two-step prefix of an anonymous exec.
pub const REASON_PATTERN_TRACE_MEMFD: u32 = 1002;
/// Assessment class `suspicious`.
pub const REASON_ASSESS_SUSPICIOUS: u32 = 1101;
/// Assessment class `malware`.
pub const REASON_ASSESS_MALWARE: u32 = 1102;
/// Assessment class `destabilizing`.
pub const REASON_ASSESS_DESTABILIZING: u32 = 1103;
/// Assessment class `remote_root`.
pub const REASON_ASSESS_REMOTE_ROOT: u32 = 1104;
/// Assessment class `suspicious_shell`.
pub const REASON_ASSESS_SUSPICIOUS_SHELL: u32 = 1105;
/// Assessment class `resource_abuse`.
pub const REASON_ASSESS_RESOURCE_ABUSE: u32 = 1106;
/// Assessment class `other`.
pub const REASON_ASSESS_OTHER: u32 = 1107;

/// Lowest code an in-tree detector may emit.
pub const DETECTOR_REASON_MIN: u32 = 1000;
/// Lowest code a plugin finding may emit.
pub const PLUGIN_REASON_MIN: u32 = 10_000;
