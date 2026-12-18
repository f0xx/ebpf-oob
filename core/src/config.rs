//! Config loader. SPEC-008.
//!
//! Unknown root keys are ignored. Unknown keys inside a known object are rejected.
//! Phase 1a rejects modes and drivers it does not run.

use std::fs;
use std::path::Path;

use crate::action::ActionKind;
use crate::event::EventKind;
use crate::finding::Severity;
use crate::pattern::{registry_reason, Pattern};
use crate::policy::{Mode, DEFAULT_ACTIONS_PER_MINUTE, DEFAULT_ACTIONS_PER_PID_PER_MINUTE};

const ROOT_KEYS: &[&str] = &[
    "schema",
    "mode",
    "probe",
    "protect",
    "lists",
    "sandbox",
    "detectors",
    "filters",
    "thresholds",
    "limits",
    "control",
    "metrics",
    "log",
    "alerts",
    "peers",
    "assessment",
    "learning",
    "rules",
    "corpus",
    "updates",
    "exchange",
    "lookup",
    "series",
    "email",
    "notifiers",
];

/// Why the loader refused a document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    /// Operator-facing explanation. Secrets are not included.
    pub message: String,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ConfigError {}

/// One control-plane token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// Operator label.
    pub name: String,
    /// Granted role spelling.
    pub role: String,
    /// 64 lowercase hex characters.
    pub token_hex: String,
}

/// An executable-prefix whitelist entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExePrefix {
    /// Path prefix.
    pub exe_prefix: String,
}

/// One pinned peer. SPEC-013.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// Stable id.
    pub id: String,
    /// `host:port`.
    pub addr: String,
    /// `tcp`.
    pub transport: String,
    /// Ed25519 public key, 64 lowercase hex characters.
    pub pinned_pub: String,
}

/// Validated configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// Always 1 when this struct exists.
    pub schema: u32,
    /// Posture. `audit` and `notify` do not signal. `suspend`, `enforce`, and `strict` can.
    pub mode: Mode,
    /// Probe requested. Still requires `--arm-probe` and a later phase to attach.
    pub probe_enabled: bool,
    /// `linux-ebpf` or `replay`.
    pub probe_backend: String,
    /// Pids that stay protected in addition to pid 1 and the agent.
    pub protect_pids: Vec<i32>,
    /// Executable prefixes that stay protected.
    pub protect_exe_prefixes: Vec<String>,
    /// Whitelist path prefixes.
    pub whitelist_prefixes: Vec<String>,
    /// Global patterns from the config file.
    pub patterns: Vec<Pattern>,
    /// Kill and deny floor.
    pub kill_min_confidence: f32,
    /// Suspend floor.
    pub suspend_min_confidence: f32,
    /// When true, the kill floor may sit at or below the model cap.
    pub allow_model_kill: bool,
    /// Global suspend/kill budget.
    pub actions_per_minute: u32,
    /// Per-pid suspend/kill budget.
    pub actions_per_pid_per_minute: u32,
    /// Accepted tokens. Empty means every Hello fails.
    pub tokens: Vec<Token>,
    /// Explicit socket path. Empty uses the runtime-dir default.
    pub control_socket: String,
    /// Prometheus listener enabled.
    pub metrics_enabled: bool,
    /// `127.0.0.1:port` or `[::1]:port`.
    pub metrics_listen: String,
    /// Also send lines to syslog.
    pub log_syslog: bool,
    /// `stderr`, `stdout`, or `syslog`.
    pub log_sink: String,
    /// `auto`, `always`, or `never`.
    pub log_color: String,
    /// Prefix each line with a UTC timestamp.
    pub log_timestamps: bool,
    /// Include process and thread ids.
    pub log_show_ids: bool,
    /// Minimum severity for those lines.
    pub log_min_severity: Severity,
    /// Minimum severity for a client push.
    pub alert_min_severity: Severity,
    /// Store feedback rows when a later phase records them.
    pub store_feedback: bool,
    /// Rules directory. Empty means `<state>/rules`.
    pub rules_directory: String,
    /// Corpus path. Empty means `<state>/corpus.bin`.
    pub corpus_path: String,
    /// Lookup driver. Phase 1a is `sqlite`.
    pub lookup_driver: String,
    /// Database path. Empty means `<state>/lookup.db`.
    pub lookup_target: String,
    /// Raw key file. Empty means the state-directory key.
    pub lookup_key_path: String,
    /// Pinned peers. Empty means no exchange.
    pub peers: Vec<Peer>,
    /// TCP listen address for peer exchange. Empty when there are no peers.
    pub exchange_listen: String,
    /// Send mail for findings at or above the alert severity.
    pub email_enabled: bool,
    /// `starttls` or `tls`.
    pub email_transport: String,
    /// SMTP host. Empty when mail is off.
    pub email_host: String,
    /// SMTP port.
    pub email_port: u16,
    /// From mailbox.
    pub email_from: String,
    /// Recipients.
    pub email_to: Vec<String>,
    /// Username and password file, mode `0600`.
    pub email_credential_path: String,
    /// Dial the analyst after a pattern finding.
    pub assessment_enabled: bool,
    /// `none`, `ollama`, `openai`, or `https`.
    pub assessment_adapter: String,
    /// Base URL. Empty when the analyst is off.
    pub assessment_endpoint: String,
    /// Model name on that server.
    pub assessment_model: String,
    /// Dial timeout.
    pub assessment_timeout_ms: u64,
    /// Optional bearer-token file. The token is not stored in the config.
    pub assessment_api_key_path: String,
    /// Fetch a signed corpus before matching.
    pub updates_enabled: bool,
    /// Corpus URL. Empty disables the fetch even when enabled is set later.
    pub updates_url: String,
    /// 32-byte ed25519 public key, hex. Empty when updates are off.
    pub updates_pubkey_hex: String,
    /// Original JSON, so a writer can keep unknown root keys.
    pub document: serde_json::Value,
}

impl Config {
    /// Read a file. Group-writable and world-writable files are refused.
    pub fn load_path(path: &Path) -> Result<Self, ConfigError> {
        let meta = fs::metadata(path).map_err(|error| err(format!("config unreadable: {error}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o022 != 0 {
                return Err(err("config file is group or world writable"));
            }
        }
        let bytes = fs::read(path).map_err(|error| err(format!("config unreadable: {error}")))?;
        Self::load_slice(&bytes)
    }

    /// Parse bytes that already passed the permission check, or a test fixture.
    pub fn load_slice(bytes: &[u8]) -> Result<Self, ConfigError> {
        let document: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|error| err(format!("config json: {error}")))?;
        Self::from_value(document)
    }

    fn from_value(document: serde_json::Value) -> Result<Self, ConfigError> {
        let root = document
            .as_object()
            .ok_or_else(|| err("config root must be an object"))?;
        let schema = match root.get("schema") {
            Some(serde_json::Value::Number(number)) => number
                .as_u64()
                .ok_or_else(|| err("schema must be 1"))?,
            _ => return Err(err("schema must be 1")),
        };
        if schema != 1 {
            return Err(err("schema must be 1"));
        }
        let mode = match root.get("mode") {
            None => Mode::Audit,
            Some(serde_json::Value::String(text)) => {
                Mode::parse(text).ok_or_else(|| err("unknown mode"))?
            }
            Some(_) => return Err(err("mode must be a string")),
        };
        let probe = object(root, "probe")?;
        only(probe, &["enabled", "backend"])?;
        let probe_enabled = bool_or(probe, "enabled", false)?;
        let probe_backend = string_or(probe, "backend", "linux-ebpf")?;
        if probe_backend == "linux-rust-lsm" {
            return Err(err("probe backend linux-rust-lsm is not implemented"));
        }
        if probe_backend != "linux-ebpf" && probe_backend != "replay" {
            return Err(err("unknown probe backend"));
        }

        let protect = object(root, "protect")?;
        only(protect, &["pids", "exe_prefixes"])?;
        let protect_pids = i32_list(protect, "pids")?;
        let protect_exe_prefixes = string_list(protect, "exe_prefixes")?;

        let lists = object(root, "lists")?;
        only(lists, &["whitelist", "blacklist"])?;
        let whitelist_prefixes = identity_prefixes(lists, "whitelist")?;
        let _blacklist = identity_prefixes(lists, "blacklist")?;

        let sandbox = object(root, "sandbox")?;
        only(sandbox, &["default_profile", "profiles"])?;
        let profile = string_or(sandbox, "default_profile", "none")?;
        if profile == "confine" {
            return Err(err("sandbox profile confine is not implemented"));
        }
        if profile != "none" && profile != "observe" {
            return Err(err("unknown sandbox profile"));
        }

        let detectors = object(root, "detectors")?;
        only(detectors, &["patterns"])?;
        let patterns = patterns_of(detectors.and_then(|item| item.get("patterns")), None)?;

        let filters = root.get("filters").cloned().unwrap_or(serde_json::Value::Array(Vec::new()));
        if !filters.is_array() {
            return Err(err("filters must be an array"));
        }

        let thresholds = object(root, "thresholds")?;
        only(
            thresholds,
            &[
                "kill_min_confidence",
                "suspend_min_confidence",
                "allow_model_kill",
            ],
        )?;
        let kill_min = f64_or(thresholds, "kill_min_confidence", 1.0)?;
        let suspend_min = f64_or(thresholds, "suspend_min_confidence", 0.95)?;
        let allow_model_kill = bool_or(thresholds, "allow_model_kill", false)?;
        if !(0.0..=1.0).contains(&kill_min) || !(0.0..=1.0).contains(&suspend_min) {
            return Err(err("confidence floors must be in 0.0..=1.0"));
        }
        if kill_min <= 0.99 && !allow_model_kill {
            return Err(err(
                "kill_min_confidence at or below 0.99 requires allow_model_kill",
            ));
        }

        let limits = object(root, "limits")?;
        only(limits, &["actions_per_minute", "actions_per_pid_per_minute"])?;
        let actions_per_minute = u32_or(limits, "actions_per_minute", DEFAULT_ACTIONS_PER_MINUTE)?;
        let actions_per_pid_per_minute = u32_or(
            limits,
            "actions_per_pid_per_minute",
            DEFAULT_ACTIONS_PER_PID_PER_MINUTE,
        )?;

        let control = object(root, "control")?;
        only(control, &["socket", "allowed_uids", "tokens"])?;
        let control_socket = string_or(control, "socket", "")?;
        let tokens = tokens_of(control.and_then(|item| item.get("tokens")))?;

        let metrics = object(root, "metrics")?;
        only(metrics, &["enabled", "listen"])?;
        let metrics_enabled = bool_or(metrics, "enabled", true)?;
        let metrics_listen = string_or(metrics, "listen", "127.0.0.1:9470")?;
        if !loopback(&metrics_listen) {
            return Err(err("metrics.listen must be 127.0.0.1 or ::1"));
        }

        let log = object(root, "log")?;
        only(
            log,
            &["syslog", "min_severity", "sink", "color", "timestamps", "show_ids"],
        )?;
        let log_syslog = bool_or(log, "syslog", true)?;
        let log_sink = string_or(log, "sink", "stderr")?;
        if !matches!(log_sink.as_str(), "stderr" | "stdout" | "syslog") {
            return Err(err("log.sink must be stderr, stdout, or syslog"));
        }
        let log_color = string_or(log, "color", "auto")?;
        if !matches!(log_color.as_str(), "auto" | "always" | "never") {
            return Err(err("log.color must be auto, always, or never"));
        }
        let log_timestamps = bool_or(log, "timestamps", true)?;
        let log_show_ids = bool_or(log, "show_ids", true)?;
        let log_min_severity = severity_or(log, "min_severity", Severity::Medium)?;

        let alerts = object(root, "alerts")?;
        only(alerts, &["min_severity"])?;
        let alert_min_severity = severity_or(alerts, "min_severity", Severity::High)?;

        let peers = peers_of(root.get("peers").unwrap_or(&serde_json::Value::Array(Vec::new())))?;
        let exchange = object(root, "exchange")?;
        only(exchange, &["listen"])?;
        let exchange_listen = string_or(exchange, "listen", "")?;
        if !peers.is_empty() && exchange_listen.is_empty() {
            return Err(err("exchange.listen is required when peers are set"));
        }

        let assessment = object(root, "assessment")?;
        only(
            assessment,
            &[
                "enabled",
                "adapter",
                "endpoint",
                "model",
                "timeout_ms",
                "api_key_path",
            ],
        )?;
        let assessment_enabled = bool_or(assessment, "enabled", false)?;
        let assessment_adapter = string_or(assessment, "adapter", "none")?;
        if !matches!(
            assessment_adapter.as_str(),
            "none" | "process" | "https" | "ollama" | "openai"
        ) {
            return Err(err("unknown assessment adapter"));
        }
        if assessment_enabled && assessment_adapter == "process" {
            return Err(err("process assessment adapter is not implemented"));
        }
        let assessment_endpoint = string_or(assessment, "endpoint", "")?;
        let assessment_model = string_or(assessment, "model", "ebpf-oob-classifier")?;
        let assessment_timeout_ms = u64_or(assessment, "timeout_ms", 5_000)?;
        let assessment_api_key_path = string_or(assessment, "api_key_path", "")?;
        if assessment_enabled && matches!(assessment_adapter.as_str(), "ollama" | "openai" | "https")
            && assessment_endpoint.is_empty()
        {
            return Err(err("assessment.endpoint is required when the analyst is enabled"));
        }

        let updates = object(root, "updates")?;
        only(updates, &["enabled", "url", "pubkey_hex"])?;
        let updates_enabled = bool_or(updates, "enabled", false)?;
        let updates_url = string_or(updates, "url", "")?;
        let updates_pubkey_hex = string_or(updates, "pubkey_hex", "")?;
        if !updates_pubkey_hex.is_empty() && !hex32(&updates_pubkey_hex) {
            return Err(err("updates.pubkey_hex must be 64 lowercase hex characters"));
        }
        if updates_enabled && (updates_url.is_empty() || updates_pubkey_hex.is_empty()) {
            return Err(err("updates.enabled requires url and pubkey_hex"));
        }

        let learning = object(root, "learning")?;
        only(learning, &["online", "store_feedback"])?;
        if bool_or(learning, "online", false)? {
            return Err(err("learning.online must be false"));
        }
        let store_feedback = bool_or(learning, "store_feedback", true)?;

        let rules = object(root, "rules")?;
        only(rules, &["directory"])?;
        let rules_directory = string_or(rules, "directory", "")?;
        let corpus = object(root, "corpus")?;
        only(corpus, &["path"])?;
        let corpus_path = string_or(corpus, "path", "")?;

        let lookup = object(root, "lookup")?;
        only(lookup, &["driver", "target", "key_path"])?;
        let lookup_driver = string_or(lookup, "driver", "sqlite")?;
        if lookup_driver != "sqlite" {
            return Err(err("lookup driver is not implemented"));
        }
        let lookup_target = string_or(lookup, "target", "")?;
        let lookup_key_path = string_or(lookup, "key_path", "")?;

        let series = object(root, "series")?;
        only(series, &["driver", "target"])?;
        let series_driver = string_or(series, "driver", "prometheus")?;
        if series_driver != "prometheus" {
            return Err(err("series driver is not implemented"));
        }

        let email = object(root, "email")?;
        only(
            email,
            &[
                "enabled",
                "transport",
                "host",
                "port",
                "from",
                "to",
                "credential_path",
            ],
        )?;
        let email_enabled = bool_or(email, "enabled", false)?;
        let email_transport = string_or(email, "transport", "starttls")?;
        if email_transport != "starttls" && email_transport != "tls" {
            return Err(err("email transport must be starttls or tls"));
        }
        let email_host = string_or(email, "host", "")?;
        let email_port = u16::try_from(u64_or(
            email,
            "port",
            if email_transport == "tls" { 465 } else { 587 },
        )?)
        .map_err(|_| err("email port is out of range"))?;
        let email_from = string_or(email, "from", "")?;
        let email_to = string_list(email, "to")?;
        let email_credential_path = string_or(email, "credential_path", "")?;
        if email_enabled
            && (email_host.is_empty()
                || email_from.is_empty()
                || email_to.is_empty()
                || email_credential_path.is_empty())
        {
            return Err(err(
                "email.enabled requires host, from, to, and credential_path",
            ));
        }
        if email_enabled {
            credential_mode(&email_credential_path)?;
        }

        let notifiers = root
            .get("notifiers")
            .cloned()
            .unwrap_or(serde_json::Value::Array(Vec::new()));
        match &notifiers {
            serde_json::Value::Array(items) if items.is_empty() => {}
            serde_json::Value::Array(_) => return Err(err("notifier plugins are not implemented")),
            _ => return Err(err("notifiers must be an array")),
        }

        let _ = ROOT_KEYS;
        Ok(Config {
            schema: 1,
            mode,
            probe_enabled,
            probe_backend,
            protect_pids,
            protect_exe_prefixes,
            whitelist_prefixes,
            patterns,
            kill_min_confidence: kill_min as f32,
            suspend_min_confidence: suspend_min as f32,
            allow_model_kill,
            actions_per_minute,
            actions_per_pid_per_minute,
            tokens,
            control_socket,
            metrics_enabled,
            metrics_listen,
            log_syslog,
            log_sink,
            log_color,
            log_timestamps,
            log_show_ids,
            log_min_severity,
            alert_min_severity,
            store_feedback,
            rules_directory,
            corpus_path,
            lookup_driver,
            lookup_target,
            lookup_key_path,
            peers,
            exchange_listen,
            email_enabled,
            email_transport,
            email_host,
            email_port,
            email_from,
            email_to,
            email_credential_path,
            assessment_enabled,
            assessment_adapter,
            assessment_endpoint,
            assessment_model,
            assessment_timeout_ms,
            assessment_api_key_path,
            updates_enabled,
            updates_url,
            updates_pubkey_hex,
            document,
        })
    }
}

fn patterns_of(value: Option<&serde_json::Value>, app: Option<String>) -> Result<Vec<Pattern>, ConfigError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let rows = value
        .as_array()
        .ok_or_else(|| err("patterns must be an array"))?;
    let mut patterns = Vec::with_capacity(rows.len());
    for row in rows {
        let object = row.as_object().ok_or_else(|| err("pattern must be an object"))?;
        only(
            Some(object),
            &["id", "sequence", "within_ms", "correlate", "severity", "recommend"],
        )?;
        let id = object
            .get("id")
            .and_then(|item| item.as_str())
            .ok_or_else(|| err("pattern id is required"))?;
        if !crate::id::is_stable_id(id) {
            return Err(err("pattern id is not a stable id"));
        }
        let reason_code = registry_reason(id).ok_or_else(|| err(format!("pattern {id} has no reason code")))?;
        let sequence_values = object
            .get("sequence")
            .and_then(|item| item.as_array())
            .ok_or_else(|| err("pattern sequence must be an array"))?;
        if sequence_values.is_empty() {
            return Err(err("pattern sequence is empty"));
        }
        let mut sequence = Vec::with_capacity(sequence_values.len());
        for kind in sequence_values {
            let text = kind.as_str().ok_or_else(|| err("pattern kind must be a string"))?;
            sequence.push(EventKind::parse(text).ok_or_else(|| err(format!("unknown event kind {text}")))?);
        }
        let within_ms = object
            .get("within_ms")
            .and_then(|item| item.as_u64())
            .ok_or_else(|| err("within_ms must be an integer"))?;
        if !(1..=60_000).contains(&within_ms) {
            return Err(err("within_ms must be 1..=60000"));
        }
        let correlate = object
            .get("correlate")
            .and_then(|item| item.as_str())
            .unwrap_or("pid");
        if correlate == "pid_or_child" {
            return Err(err("correlate pid_or_child is not implemented"));
        }
        if correlate != "pid" {
            return Err(err("unknown correlate"));
        }
        let severity = object
            .get("severity")
            .and_then(|item| item.as_str())
            .and_then(Severity::parse)
            .ok_or_else(|| err("pattern severity is missing or unknown"))?;
        let recommend = object
            .get("recommend")
            .and_then(|item| item.as_str())
            .and_then(ActionKind::parse)
            .ok_or_else(|| err("pattern recommend is missing or unknown"))?;
        patterns.push(Pattern {
            id: id.to_string(),
            sequence,
            within_ms,
            reason_code,
            severity,
            recommend,
            app: app.clone(),
        });
    }
    Ok(patterns)
}

/// Load one JSON pattern object from a rules file.
pub fn parse_pattern(value: &serde_json::Value, app: Option<String>) -> Result<Pattern, ConfigError> {
    let array = serde_json::Value::Array(vec![value.clone()]);
    let mut parsed = patterns_of(Some(&array), app)?;
    parsed.pop().ok_or_else(|| err("pattern missing"))
}

fn tokens_of(value: Option<&serde_json::Value>) -> Result<Vec<Token>, ConfigError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let rows = value.as_array().ok_or_else(|| err("tokens must be an array"))?;
    let mut tokens = Vec::with_capacity(rows.len());
    for row in rows {
        let object = row.as_object().ok_or_else(|| err("token must be an object"))?;
        only(Some(object), &["name", "role", "token_hex"])?;
        let name = object
            .get("name")
            .and_then(|item| item.as_str())
            .filter(|text| !text.is_empty())
            .ok_or_else(|| err("token name is required"))?;
        let role = object
            .get("role")
            .and_then(|item| item.as_str())
            .ok_or_else(|| err("token role is required"))?;
        if !matches!(role, "observer" | "operator" | "admin") {
            return Err(err("unknown token role"));
        }
        let token_hex = object
            .get("token_hex")
            .and_then(|item| item.as_str())
            .ok_or_else(|| err("token_hex is required"))?;
        if token_hex.len() != 64 || !token_hex.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) {
            return Err(err("token_hex must be 64 lowercase hex characters"));
        }
        tokens.push(Token {
            name: name.to_string(),
            role: role.to_string(),
            token_hex: token_hex.to_string(),
        });
    }
    Ok(tokens)
}

fn identity_prefixes(
    source: Option<&serde_json::Map<String, serde_json::Value>>,
    key: &str,
) -> Result<Vec<String>, ConfigError> {
    let Some(value) = source.and_then(|item| item.get(key)) else {
        return Ok(Vec::new());
    };
    let rows = value.as_array().ok_or_else(|| err(format!("{key} must be an array")))?;
    let mut prefixes = Vec::new();
    for row in rows {
        let object = row.as_object().ok_or_else(|| err("list entry must be an object"))?;
        only(Some(object), &["exe_prefix", "sha256", "comment"])?;
        if let Some(prefix) = object.get("exe_prefix") {
            let text = prefix.as_str().filter(|item| !item.is_empty()).ok_or_else(|| err("exe_prefix must be a non-empty string"))?;
            prefixes.push(text.to_string());
        }
        if let Some(hash) = object.get("sha256") {
            let text = hash.as_str().unwrap_or("");
            if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(err("sha256 must be 64 hex characters"));
            }
        }
    }
    Ok(prefixes)
}

fn loopback(listen: &str) -> bool {
    let (host, port) = listen.rsplit_once(':').unwrap_or(("", ""));
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host != "127.0.0.1" && host != "::1" {
        return false;
    }
    port.parse::<u16>().is_ok()
}

fn object<'a>(
    root: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<&'a serde_json::Map<String, serde_json::Value>>, ConfigError> {
    match root.get(key) {
        None => Ok(None),
        Some(serde_json::Value::Object(value)) => Ok(Some(value)),
        Some(_) => Err(err(format!("{key} must be an object"))),
    }
}

fn only(
    source: Option<&serde_json::Map<String, serde_json::Value>>,
    allowed: &[&str],
) -> Result<(), ConfigError> {
    let Some(source) = source else {
        return Ok(());
    };
    for key in source.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(err(format!("unknown config key {key}")));
        }
    }
    Ok(())
}

fn bool_or(
    source: Option<&serde_json::Map<String, serde_json::Value>>,
    key: &str,
    default: bool,
) -> Result<bool, ConfigError> {
    match source.and_then(|item| item.get(key)) {
        None => Ok(default),
        Some(serde_json::Value::Bool(value)) => Ok(*value),
        Some(_) => Err(err(format!("{key} must be a boolean"))),
    }
}

fn string_or(
    source: Option<&serde_json::Map<String, serde_json::Value>>,
    key: &str,
    default: &str,
) -> Result<String, ConfigError> {
    match source.and_then(|item| item.get(key)) {
        None => Ok(default.to_string()),
        Some(serde_json::Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(err(format!("{key} must be a string"))),
    }
}

fn f64_or(
    source: Option<&serde_json::Map<String, serde_json::Value>>,
    key: &str,
    default: f64,
) -> Result<f64, ConfigError> {
    match source.and_then(|item| item.get(key)) {
        None => Ok(default),
        Some(serde_json::Value::Number(number)) => number.as_f64().ok_or_else(|| err(format!("{key} must be a number"))),
        Some(_) => Err(err(format!("{key} must be a number"))),
    }
}

fn u64_or(
    source: Option<&serde_json::Map<String, serde_json::Value>>,
    key: &str,
    default: u64,
) -> Result<u64, ConfigError> {
    match source.and_then(|item| item.get(key)) {
        None => Ok(default),
        Some(serde_json::Value::Number(number)) => number
            .as_u64()
            .ok_or_else(|| err(format!("{key} must be a u64"))),
        Some(_) => Err(err(format!("{key} must be a u64"))),
    }
}

fn hex32(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn u32_or(
    source: Option<&serde_json::Map<String, serde_json::Value>>,
    key: &str,
    default: u32,
) -> Result<u32, ConfigError> {
    match source.and_then(|item| item.get(key)) {
        None => Ok(default),
        Some(serde_json::Value::Number(number)) => number
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| err(format!("{key} must be a u32"))),
        Some(_) => Err(err(format!("{key} must be a u32"))),
    }
}

fn severity_or(
    source: Option<&serde_json::Map<String, serde_json::Value>>,
    key: &str,
    default: Severity,
) -> Result<Severity, ConfigError> {
    match source.and_then(|item| item.get(key)) {
        None => Ok(default),
        Some(serde_json::Value::String(text)) => {
            Severity::parse(text).ok_or_else(|| err(format!("unknown severity {text}")))
        }
        Some(_) => Err(err(format!("{key} must be a string"))),
    }
}

fn i32_list(
    source: Option<&serde_json::Map<String, serde_json::Value>>,
    key: &str,
) -> Result<Vec<i32>, ConfigError> {
    let Some(value) = source.and_then(|item| item.get(key)) else {
        return Ok(Vec::new());
    };
    let rows = value.as_array().ok_or_else(|| err(format!("{key} must be an array")))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let number = row.as_i64().and_then(|value| i32::try_from(value).ok()).ok_or_else(|| err(format!("{key} entries must be i32")))?;
        out.push(number);
    }
    Ok(out)
}

fn peers_of(value: &serde_json::Value) -> Result<Vec<Peer>, ConfigError> {
    let items = value.as_array().ok_or_else(|| err("peers must be an array"))?;
    let mut peers = Vec::new();
    for item in items {
        let object = item.as_object().ok_or_else(|| err("peer must be an object"))?;
        only(Some(object), &["id", "addr", "transport", "pinned_pub"])?;
        let id = object
            .get("id")
            .and_then(|item| item.as_str())
            .ok_or_else(|| err("peer id is required"))?;
        if !crate::id::is_stable_id(id) {
            return Err(err("peer id is not a stable id"));
        }
        let addr = object
            .get("addr")
            .and_then(|item| item.as_str())
            .filter(|text| !text.is_empty())
            .ok_or_else(|| err("peer addr is required"))?;
        let transport = object.get("transport").and_then(|item| item.as_str()).unwrap_or("tcp");
        if transport != "tcp" {
            return Err(err("peer transport must be tcp"));
        }
        let pinned = object.get("pinned_pub").and_then(|item| item.as_str()).unwrap_or("");
        if !hex32(pinned) {
            return Err(err("peer pinned_pub must be 64 lowercase hex characters"));
        }
        peers.push(Peer {
            id: id.to_string(),
            addr: addr.to_string(),
            transport: transport.to_string(),
            pinned_pub: pinned.to_string(),
        });
    }
    Ok(peers)
}

fn credential_mode(path: &str) -> Result<(), ConfigError> {
    let meta = fs::metadata(path).map_err(|_| err("email credential file is missing"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 || mode & 0o004 != 0 {
            return Err(err("email credential file must not be group-writable or world-readable"));
        }
    }
    let _ = meta;
    Ok(())
}

fn string_list(
    source: Option<&serde_json::Map<String, serde_json::Value>>,
    key: &str,
) -> Result<Vec<String>, ConfigError> {
    let Some(value) = source.and_then(|item| item.get(key)) else {
        return Ok(Vec::new());
    };
    let rows = value.as_array().ok_or_else(|| err(format!("{key} must be an array")))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let text = row.as_str().ok_or_else(|| err(format!("{key} entries must be strings")))?;
        out.push(text.to_string());
    }
    Ok(out)
}

fn err(message: impl Into<String>) -> ConfigError {
    ConfigError {
        message: message.into(),
    }
}
