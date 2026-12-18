//! Core library for ebpf-oob.
//!
//! Vocabulary, the policy gate, the pattern matcher, config loading, the
//! corpus, encrypted lookup rows, and replay. Kernel probes and process
//! signals are not in this crate.

#![deny(missing_docs)]

pub mod action;
pub mod analyst;
pub mod assessment;
pub mod config;
pub mod corpus;
pub mod cve;
pub mod event;
pub mod finding;
pub mod i18n;
pub mod id;
pub mod log;
pub mod metrics;
pub mod mail;
pub mod pattern;
pub mod peer;
pub mod pipeline;
pub mod policy;
pub mod reason;
pub mod replay;
pub mod report;
pub mod rules;
pub mod store;
pub mod update;

/// Config document major version this crate understands. See SPEC-008.
pub const CONFIG_SCHEMA: u32 = 1;

/// Plugin ABI version. Must match `OOB_FILTER_ABI_V1` in the C header.
pub const FILTER_ABI_V1: u32 = 1;

/// Exported symbol a filter shared object provides. See SPEC-005.
pub const FILTER_ENTRY_SYMBOL: &str = "oob_filter_v1";

/// Crate version, same as the workspace package version in phase 0.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
