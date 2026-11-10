use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use ebpf_oob_core::analyst::{self, Request};
use ebpf_oob_core::config::Config;
use ebpf_oob_core::cve;
use ebpf_oob_core::event::EventKind;
use ebpf_oob_core::finding::Severity;
use ebpf_oob_core::log::{self, Settings};
use ebpf_oob_core::update;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

#[test]
fn log_line_carries_time_severity_and_ids() {
    let config = Config::load_slice(br#"{"schema":1,"log":{"timestamps":true,"show_ids":true,"color":"never"}}"#).unwrap();
    let settings = Settings::from_config(&config);
    let line = log::format_line(&settings, Severity::High, "pattern matched");
    assert!(line.contains("HIGH"));
    assert!(line.contains("pid="));
    assert!(line.contains("tid="));
    assert!(line.contains("pattern matched"));
    assert!(line.contains('Z'));
    assert!(log::runtime_target().starts_with("arch="));
}

#[test]
fn analyst_parses_ollama_and_openai_bodies() {
    let ollama = r#"{"message":{"content":"{\"class\":\"suspicious\",\"summary\":\"sequence reviewed\",\"recommend\":\"none\",\"confidence\":0.4}"}}"#;
    let reply = analyst::parse_http_body(ollama).unwrap();
    assert_eq!(reply.class.as_str(), "suspicious");
    assert!((reply.confidence - 0.4).abs() < 0.001);
    let openai = r#"{"choices":[{"message":{"content":"{\"class\":\"malware\",\"summary\":\"anonymous exec\",\"recommend\":\"suspend\",\"confidence\":0.8}"}}]}"#;
    let reply = analyst::parse_http_body(openai).unwrap();
    assert_eq!(reply.class.as_str(), "malware");
    assert_eq!(reply.recommend.as_str(), "suspend");
}

#[test]
fn analyst_talks_to_a_local_server() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut buf = [0u8; 8192];
        let _ = socket.read(&mut buf);
        let body = r#"{"message":{"content":"{\"class\":\"suspicious\",\"summary\":\"local review\",\"recommend\":\"none\",\"confidence\":0.2}"}}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes());
    });
    let reply = analyst::ask(&Request {
        adapter: "ollama".into(),
        endpoint: format!("http://{address}"),
        model: "ebpf-oob-classifier".into(),
        timeout: Duration::from_secs(2),
        api_key: None,
        detector: "anon_exec_after_ptrace".into(),
        evidence: "ptrace pid=4242 comm=sample".into(),
        event_ids: vec![1],
    })
    .unwrap();
    assert_eq!(reply.summary, "local review");
}

#[test]
fn signed_update_rejects_a_tampered_payload() {
    let secret = SigningKey::generate(&mut OsRng);
    let public = secret.verifying_key().to_bytes();
    let blob = update::seal(&secret.to_bytes(), b"OOBPAT01-payload");
    assert_eq!(update::open(&public, &blob).unwrap(), b"OOBPAT01-payload");
    let mut tampered = blob.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert!(update::open(&public, &tampered).is_err());
}

#[test]
fn advisory_evidence_becomes_the_registered_pattern_only() {
    let value = serde_json::json!({
        "cve_id": "CVE-0000-0000",
        "evidence": [
            {"kind": "ptrace"},
            {"kind": "memfd_create"},
            {"kind": "execve"}
        ]
    });
    let pattern = cve::pattern_from_advisory(&value).unwrap().unwrap();
    assert_eq!(pattern.id, "anon_exec_after_ptrace");
    assert_eq!(pattern.reason_code, 1001);
    assert!(cve::pattern_for_kinds(&[EventKind::Open, EventKind::Connect]).is_none());
}

#[test]
fn enabled_analyst_requires_an_endpoint() {
    let rejected = Config::load_slice(br#"{"schema":1,"assessment":{"enabled":true,"adapter":"ollama"}}"#);
    assert!(rejected.is_err());
    let accepted = Config::load_slice(
        br#"{"schema":1,"assessment":{"enabled":true,"adapter":"ollama","endpoint":"http://127.0.0.1:9"}}"#,
    );
    assert!(accepted.is_ok());
}
