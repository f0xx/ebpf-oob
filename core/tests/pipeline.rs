use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

use ebpf_oob_core::action::{ActionKind, ControlDecision};
use ebpf_oob_core::config::Config;
use ebpf_oob_core::corpus;
use ebpf_oob_core::finding::Severity;
use ebpf_oob_core::pattern::{Matcher, Pattern};
use ebpf_oob_core::pipeline;
use ebpf_oob_core::policy::AllowReason;
use ebpf_oob_core::reason::{REASON_PATTERN_ANON_EXEC, REASON_PATTERN_TRACE_MEMFD};
use ebpf_oob_core::replay;
use ebpf_oob_core::store::{self, Store};

fn root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn example_replay_is_one_high_finding_and_below_ceiling() {
    let config = Config::load_path(&root().join("configs/ebpf-oob.example.json")).unwrap();
    let events = replay::load(&fs::read(root().join("mocks/sequences/ptrace_memfd_exec.json")).unwrap()).unwrap();
    let outcome = pipeline::run(&config, config.patterns.clone(), &events).unwrap();
    assert_eq!(outcome.findings.len(), 1);
    let finding = &outcome.findings[0];
    assert_eq!(finding.detector, "anon_exec_after_ptrace");
    assert_eq!(finding.reason_code, REASON_PATTERN_ANON_EXEC);
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.recommend, ActionKind::Suspend);
    assert_eq!(finding.event_ids, vec![1, 2, 3]);
    assert_eq!(outcome.decisions[0], ControlDecision::Allow(AllowReason::BelowCeiling));
    assert!(outcome.notices.is_empty());
    let parsed = corpus::parse(&outcome.corpus).unwrap();
    assert_eq!(parsed[0].id, "anon_exec_after_ptrace");
}

#[test]
fn notify_fixture_emits_warning_then_alarm() {
    let config = Config::load_slice(&fs::read(root().join("tests/fixtures/notify.json")).unwrap()).unwrap();
    let events = replay::load(&fs::read(root().join("mocks/sequences/ptrace_memfd_exec.json")).unwrap()).unwrap();
    let outcome = pipeline::run(&config, config.patterns.clone(), &events).unwrap();
    assert_eq!(outcome.findings.len(), 2);
    assert_eq!(outcome.findings[0].reason_code, REASON_PATTERN_TRACE_MEMFD);
    assert_eq!(outcome.findings[0].severity, Severity::Medium);
    assert_eq!(outcome.findings[1].reason_code, REASON_PATTERN_ANON_EXEC);
    assert_eq!(outcome.notices[0].band_key, "severity.warning");
    assert_eq!(outcome.notices[1].band_key, "severity.alarm");
    assert_eq!(
        outcome.decisions[0],
        ControlDecision::Allow(AllowReason::NoRecommendation)
    );
    assert_eq!(
        outcome.decisions[1],
        ControlDecision::Allow(AllowReason::BelowCeiling)
    );
}

#[test]
fn a_gap_resets_the_prefix() {
    let pattern = Pattern {
        id: "anon_exec_after_ptrace".into(),
        sequence: vec![
            ebpf_oob_core::event::EventKind::Ptrace,
            ebpf_oob_core::event::EventKind::MemfdCreate,
            ebpf_oob_core::event::EventKind::Execve,
        ],
        within_ms: 2000,
        reason_code: REASON_PATTERN_ANON_EXEC,
        severity: Severity::High,
        recommend: ActionKind::Suspend,
        app: None,
    };
    let mut events = replay::load(&fs::read(root().join("mocks/sequences/ptrace_memfd_exec.json")).unwrap()).unwrap();
    events[2].ts_ns = 5_000_000_000;
    let mut matcher = Matcher::new(vec![pattern]);
    let mut hits = 0;
    for event in &events {
        hits += matcher.push(event).len();
    }
    assert_eq!(hits, 0);
}

#[test]
fn loader_rejects_phase_gates() {
    let example = fs::read(root().join("configs/ebpf-oob.example.json")).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&example).unwrap();
    value["mode"] = serde_json::json!("enforce");
    assert!(Config::load_slice(serde_json::to_vec(&value).unwrap().as_slice()).is_ok());
    value["mode"] = serde_json::json!("strict");
    assert!(Config::load_slice(serde_json::to_vec(&value).unwrap().as_slice()).is_ok());
    value["mode"] = serde_json::json!("audit");
    value["probe"]["backend"] = serde_json::json!("linux-rust-lsm");
    assert!(Config::load_slice(serde_json::to_vec(&value).unwrap().as_slice()).is_err());
    let unknown = Config::load_slice(&fs::read(root().join("configs/fixtures/unknown-root.json")).unwrap());
    assert!(unknown.is_ok());
    let mut online = serde_json::json!({"schema": 1, "learning": {"online": true}});
    assert!(Config::load_slice(serde_json::to_vec(&online).unwrap().as_slice()).is_err());
    online["learning"]["online"] = serde_json::json!(false);
    online["metrics"] = serde_json::json!({"listen": "10.1.1.1:9470"});
    assert!(Config::load_slice(serde_json::to_vec(&online).unwrap().as_slice()).is_err());
    let mut kill = serde_json::json!({"schema": 1, "thresholds": {"kill_min_confidence": 0.5}});
    assert!(Config::load_slice(serde_json::to_vec(&kill).unwrap().as_slice()).is_err());
    kill["thresholds"]["allow_model_kill"] = serde_json::json!(true);
    assert!(Config::load_slice(serde_json::to_vec(&kill).unwrap().as_slice()).is_ok());
    let email = serde_json::json!({"schema": 1, "email": {"enabled": true}});
    assert!(Config::load_slice(serde_json::to_vec(&email).unwrap().as_slice()).is_err());
    let child = serde_json::json!({"schema": 1, "detectors": {"patterns": [{
        "id": "anon_exec_after_ptrace",
        "sequence": ["ptrace"],
        "within_ms": 10,
        "correlate": "pid_or_child",
        "severity": "high",
        "recommend": "none"
    }]}});
    assert!(Config::load_slice(serde_json::to_vec(&child).unwrap().as_slice()).is_err());
}

#[test]
fn group_writable_config_is_refused() {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let path = std::env::temp_dir().join(format!("ebpf-oob-config-{nanos}.json"));
    fs::write(&path, b"{\"schema\":1}\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    let error = Config::load_path(&path).unwrap_err();
    let _ = fs::remove_file(&path);
    assert!(error.message.contains("writable"));
}

#[test]
fn encrypted_lookup_roundtrip() {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("ebpf-oob-store-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    let key = [7u8; 32];
    let store = Store::open(&dir.join("lookup.db"), &key).unwrap();
    store.put_finding(0, 4242, "anon_exec_after_ptrace", 2, b"case").unwrap();
    let rows = store.lookup_findings(0, 4242, "anon_exec_after_ptrace").unwrap();
    assert_eq!(rows, vec![b"case".to_vec()]);
    let raw = fs::read(dir.join("lookup.db")).unwrap();
    assert!(!raw.windows(4).any(|window| window == b"case"));
    let derived = store::load_key(None, Some("test-password"), &dir).unwrap();
    assert_eq!(derived.len(), 32);
    let _ = fs::remove_dir_all(&dir);
}
