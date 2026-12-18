//! One replay pass: corpus, gate, lookup, advisory, notices.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use std::time::Duration;

use ebpf_oob_core::analyst;
use ebpf_oob_core::config::Config;
use ebpf_oob_core::corpus;
use ebpf_oob_core::finding::Severity;
use ebpf_oob_core::i18n;
use ebpf_oob_core::log::{self, Settings};
use ebpf_oob_core::metrics::{self, Labeled, Snapshot};
use ebpf_oob_core::pipeline::{self, Outcome};
use ebpf_oob_core::replay;
use ebpf_oob_core::report;
use ebpf_oob_core::rules;
use ebpf_oob_core::store::{self, Store};

use crate::control;

pub struct Request {
    pub config: PathBuf,
    pub replay: PathBuf,
    pub oneshot: bool,
    pub serve_once: bool,
    pub state_dir: Option<PathBuf>,
    pub notify_out: Option<PathBuf>,
    pub i18n: Option<PathBuf>,
    pub arm_probe: bool,
}

pub fn execute(request: &Request, out: &mut dyn Write, err: &mut dyn Write) -> Result<(), u8> {
    let catalog = request.i18n.as_deref();
    let config = Config::load_path(&request.config).map_err(|error| {
        let _ = writeln!(err, "{} {error}", i18n::translate(catalog, "error.config"));
        3u8
    })?;
    let settings = Settings::from_config(&config);
    log::record(
        &settings,
        Severity::Info,
        &format!("{} {}", i18n::translate(catalog, "log.runtime"), log::runtime_target()),
    );
    if config.probe_enabled || request.arm_probe {
        let _ = writeln!(err, "{}", i18n::translate(catalog, "log.probe_not_armed"));
    }
    if !config.peers.is_empty() {
        let _ = writeln!(err, "{}", i18n::translate(catalog, "log.peers_skipped"));
    }
    if config.allow_model_kill {
        let _ = writeln!(err, "{}", i18n::translate(catalog, "log.model_kill"));
    }
    let state = state_dir(request);
    fs::create_dir_all(&state).map_err(|error| {
        let _ = writeln!(err, "{} {error}", i18n::translate(catalog, "error.internal"));
        6u8
    })?;
    let bytes = fs::read(&request.replay).map_err(|error| {
        let _ = writeln!(err, "{} {error}", i18n::translate(catalog, "error.internal"));
        6u8
    })?;
    let events = replay::load(&bytes).map_err(|error| {
        let _ = writeln!(err, "{} {error}", i18n::translate(catalog, "error.internal"));
        6u8
    })?;
    let rules_dir = if config.rules_directory.is_empty() {
        state.join("rules")
    } else {
        PathBuf::from(&config.rules_directory)
    };
    fs::create_dir_all(&rules_dir).ok();
    let mut patterns = config.patterns.clone();
    if config.updates_enabled {
        match fetch_corpus(&config) {
            Ok(image) => match corpus::parse(&image) {
                Ok(loaded) => patterns = loaded,
                Err(error) => log::record(&settings, Severity::High, &error.message),
            },
            Err(error) => log::record(&settings, Severity::High, &error.message),
        }
    }
    patterns.extend(rules::load_dir(&rules_dir).map_err(|error| {
        let _ = writeln!(err, "{} {error}", i18n::translate(catalog, "error.config"));
        3u8
    })?);
    let mut outcome = pipeline::run(&config, patterns, &events).map_err(|error| {
        let _ = writeln!(err, "{} {error}", i18n::translate(catalog, "error.internal"));
        6u8
    })?;
    if config.assessment_enabled {
        ask_analyst(&config, &settings, &events, &mut outcome);
    }
    let password = env_password();
    let key = store::load_key(
        Some(Path::new(&config.lookup_key_path)),
        password.as_deref(),
        &state,
    )
    .map_err(|error| {
        let _ = writeln!(err, "{} {error}", i18n::translate(catalog, "error.internal"));
        6u8
    })?;
    let db_path = if config.lookup_target.is_empty() {
        state.join("lookup.db")
    } else {
        PathBuf::from(&config.lookup_target)
    };
    let db = Store::open(&db_path, &key).map_err(|error| {
        let _ = writeln!(err, "{} {error}", i18n::translate(catalog, "error.internal"));
        6u8
    })?;
    persist(&db, &outcome, &events).map_err(|error| {
        let _ = writeln!(err, "{} {error}", i18n::translate(catalog, "error.internal"));
        6u8
    })?;
    let reports = state.join("reports");
    for (finding, decision) in outcome.findings.iter().zip(outcome.decisions.iter()) {
        if finding.severity < Severity::High {
            continue;
        }
        let matched: Vec<_> = finding
            .event_ids
            .iter()
            .filter_map(|id| events.iter().find(|event| event.id == *id))
            .collect();
        report::write_advisory(&reports, finding, &matched, *decision).map_err(|error| {
            let _ = writeln!(err, "{} {error}", i18n::translate(catalog, "error.internal"));
            6u8
        })?;
    }
    let corpus_path = if config.corpus_path.is_empty() {
        state.join("corpus.bin")
    } else {
        PathBuf::from(&config.corpus_path)
    };
    if let Some(parent) = corpus_path.parent() {
        fs::create_dir_all(parent).ok();
    }
    fs::write(&corpus_path, &outcome.corpus).map_err(|error| {
        let _ = writeln!(err, "{} {error}", i18n::translate(catalog, "error.internal"));
        6u8
    })?;
    let mut notices = vec![pipeline::status_notice("active")];
    notices.extend(outcome.notices.clone());
    let notify_path = request
        .notify_out
        .clone()
        .unwrap_or_else(|| state.join("notifications.json"));
    write_notices(&notify_path, &notices).map_err(|error| {
        let _ = writeln!(err, "{} {error}", i18n::translate(catalog, "error.internal"));
        6u8
    })?;
    let rendered = metrics::render(&snapshot(&outcome, request.serve_once, events.len()));
    fs::write(state.join("metrics.prom"), &rendered).map_err(|error| {
        let _ = writeln!(err, "{} {error}", i18n::translate(catalog, "error.internal"));
        6u8
    })?;
    let _ = writeln!(
        out,
        "events {} findings {} notices {}",
        events.len(),
        outcome.findings.len(),
        notices.len()
    );
    if request.serve_once {
        control::serve_once(&config, &state, &outcome, &events, &rendered, err)?;
    }
    let _ = request.oneshot;
    Ok(())
}

fn persist(db: &Store, outcome: &Outcome, events: &[ebpf_oob_core::event::Event]) -> Result<(), store::StoreError> {
    for (finding, decision) in outcome.findings.iter().zip(outcome.decisions.iter()) {
        let event = finding
            .event_ids
            .last()
            .and_then(|id| events.iter().find(|event| event.id == *id));
        let pid = event.map(|event| event.pid).unwrap_or(0);
        let pidns = event.map(|event| event.namespaces.pid).unwrap_or(0);
        let ts = event.map(|event| event.ts_ns).unwrap_or(0);
        let payload = serde_json::json!({
            "detector": finding.detector,
            "reason": finding.reason_code,
            "decision": decision.as_str(),
        });
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        db.put_finding(pidns, pid, &finding.detector, ts, &bytes)?;
        db.put_decision(ts, &bytes)?;
        let round = db.lookup_findings(pidns, pid, &finding.detector)?;
        if round.last() != Some(&bytes) {
            return Err(store::StoreError {
                message: "lookup did not return the encrypted finding".into(),
            });
        }
    }
    Ok(())
}

fn snapshot(outcome: &Outcome, serving: bool, events_accepted: usize) -> Snapshot {
    let mut findings = Vec::new();
    for finding in &outcome.findings {
        findings.push(Labeled {
            a: finding.severity.as_str().to_string(),
            b: finding.detector.clone(),
            value: 1,
        });
    }
    let mut decisions = Vec::new();
    for decision in &outcome.decisions {
        decisions.push(Labeled {
            a: decision.as_str().to_string(),
            b: decision
                .allow_reason()
                .map(|reason| reason.as_str())
                .unwrap_or("")
                .to_string(),
            value: 1,
        });
    }
    Snapshot {
        up: u64::from(serving),
        events_accepted: events_accepted as u64,
        events_dropped: 0,
        findings,
        decisions,
        lag_seconds: 0,
        probe_armed: 0,
        control_armed: 0,
        probe_blind: 0,
    }
}

fn write_notices(path: &Path, notices: &[ebpf_oob_core::pipeline::Notice]) -> std::io::Result<()> {
    let rows: Vec<serde_json::Value> = notices
        .iter()
        .map(|notice| {
            serde_json::json!({
                "kind": notice.kind,
                "state": notice.state,
                "band_key": notice.band_key,
                "detector": notice.detector,
                "severity": notice.severity,
                "pid": notice.pid,
                "comm": notice.comm,
                "confidence": notice.confidence,
                "reason_code": notice.reason_code,
                "detail_key": notice.detail_key,
            })
        })
        .collect();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut text = serde_json::to_string_pretty(&serde_json::json!({ "notifications": rows }))
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    text.push('\n');
    fs::write(path, text)
}

fn state_dir(request: &Request) -> PathBuf {
    if let Some(path) = &request.state_dir {
        return path.clone();
    }
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("ebpf-oob");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local/state/ebpf-oob");
    }
    PathBuf::from("/var/lib/ebpf-oob")
}

fn env_password() -> Option<String> {
    std::env::var("EBPF_OOB_DB_PASSWORD").ok()
}

fn fetch_corpus(config: &Config) -> Result<Vec<u8>, ebpf_oob_core::update::UpdateError> {
    let public = ebpf_oob_core::update::public_from_hex(&config.updates_pubkey_hex)?;
    ebpf_oob_core::update::fetch(
        &config.updates_url,
        &public,
        Duration::from_millis(config.assessment_timeout_ms),
    )
}

fn ask_analyst(
    config: &Config,
    settings: &Settings,
    events: &[ebpf_oob_core::event::Event],
    outcome: &mut Outcome,
) {
    let api_key = if config.assessment_api_key_path.is_empty() {
        None
    } else {
        fs::read_to_string(&config.assessment_api_key_path).ok().map(|text| text.trim().to_string())
    };
    for finding in outcome.findings.clone() {
        let evidence = finding
            .event_ids
            .iter()
            .filter_map(|id| events.iter().find(|event| event.id == *id))
            .map(|event| format!("{} pid={} comm={}", event.kind.as_str(), event.pid, event.comm))
            .collect::<Vec<_>>()
            .join("\n");
        let request = analyst::Request {
            adapter: config.assessment_adapter.clone(),
            endpoint: config.assessment_endpoint.clone(),
            model: config.assessment_model.clone(),
            timeout: Duration::from_millis(config.assessment_timeout_ms),
            api_key: api_key.clone(),
            detector: finding.detector.clone(),
            evidence,
            event_ids: finding.event_ids.clone(),
        };
        match analyst::ask(&request) {
            Ok(reply) => {
                log::record(settings, Severity::Medium, &reply.summary);
                if let Ok(model_finding) = analyst::finding_from_reply(&finding.detector, &reply, finding.event_ids.clone()) {
                    outcome.findings.push(model_finding);
                    outcome.decisions.push(ebpf_oob_core::policy::decide(
                        &ebpf_oob_core::policy::GateInput {
                            mode: config.mode,
                            recommend: reply.recommend,
                            confidence: reply.confidence,
                            source: ebpf_oob_core::finding::FindingSource::Model,
                            target_protected: false,
                            target_whitelisted: false,
                            rate_limited: false,
                            kill_min_confidence: config.kill_min_confidence,
                            suspend_min_confidence: config.suspend_min_confidence,
                        },
                    ));
                }
            }
            Err(error) => log::record(settings, Severity::High, &error),
        }
    }
}
