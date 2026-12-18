//! One control-plane session on a Unix seqpacket socket. SPEC-006.
//! Phase 1a does not stay resident past this session and does not signal.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use ebpf_oob_core::config::Config;
use ebpf_oob_core::event::Event;
use ebpf_oob_core::i18n;
use ebpf_oob_core::pipeline::Outcome;
use ebpf_oob_proto::oob::v1::{
    envelope, Alert, Envelope, Hello, HelloAck, ProtocolError, ResumeAck, Status,
};
use ebpf_oob_proto::{constant_time_eq, decode_frame, encode_frame};
use socket2::{Domain, Socket, Type};

pub fn serve_once(
    config: &Config,
    state: &Path,
    outcome: &Outcome,
    events: &[Event],
    metrics_body: &str,
    err: &mut dyn Write,
) -> Result<(), u8> {
    let socket_path = socket_path(config, state)?;
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent).map_err(|_| 5u8)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|_| 5u8)?;
        }
    }
    if socket_path.exists() {
        fs::remove_file(&socket_path).map_err(|_| 5u8)?;
    }
    let listener = Socket::new(Domain::UNIX, Type::SEQPACKET, None).map_err(|_| 5u8)?;
    listener
        .bind(&socket2::SockAddr::unix(&socket_path).map_err(|_| 5u8)?)
        .map_err(|_| 5u8)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).map_err(|_| 5u8)?;
    }
    listener.listen(4).map_err(|_| 5u8)?;
    let body = metrics_body.to_string();
    let listen = config.metrics_listen.clone();
    let addr_file = state.join("metrics.addr");
    if config.metrics_enabled {
        thread::spawn(move || {
            if let Ok(bound) = bind_metrics(&listen, &addr_file) {
                serve_http(bound, &body);
            }
        });
    }
    let (mut client, _) = listener.accept().map_err(|error| {
        let _ = writeln!(err, "{} {error}", i18n::translate(None, "error.socket"));
        5u8
    })?;
    client.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let alerts = build_alerts(outcome, events);
    if let Err(error) = session(&mut client, config, &alerts, events.len(), false, false, &mut |_| false)
    {
        let _ = writeln!(err, "{} {error}", i18n::translate(None, "error.socket"));
        let _ = fs::remove_file(&socket_path);
        return Err(5);
    }
    let _ = fs::remove_file(&socket_path);
    Ok(())
}

pub(crate) fn session(
    client: &mut Socket,
    config: &Config,
    alerts: &[Alert],
    events_accepted: usize,
    probe_armed: bool,
    control_armed: bool,
    resume_pid: &mut dyn FnMut(i32) -> bool,
) -> std::io::Result<()> {
    let mut authed = false;
    let mut role = String::new();
    let mut topics: Vec<String>;
    loop {
        let envelope = match recv(client) {
            Ok(envelope) => envelope,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => break,
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error),
        };
        let request_id = envelope.request_id;
        match envelope.body {
            Some(envelope::Body::Hello(hello)) if !authed => {
                match grant(config, &hello) {
                    Some((granted_role, granted_topics)) => {
                        role = granted_role;
                        topics = granted_topics;
                        authed = true;
                        send(
                            client,
                            request_id,
                            envelope::Body::HelloAck(HelloAck {
                                granted_role: role.clone(),
                                granted_topics: topics.clone(),
                                schema: ebpf_oob_core::CONFIG_SCHEMA,
                            }),
                        )?;
                        if topics.iter().any(|topic| topic == "alerts") {
                            for alert in alerts {
                                send(client, 0, envelope::Body::Alert(alert.clone()))?;
                            }
                        }
                        client
                            .set_read_timeout(Some(Duration::from_millis(300)))
                            .ok();
                    }
                    None => {
                        send_error(client, request_id, "token rejected")?;
                        break;
                    }
                }
            }
            Some(envelope::Body::GetStatus(_)) if authed => {
                send(
                    client,
                    request_id,
                    envelope::Body::Status(Status {
                        mode: config.mode.as_str().to_string(),
                        schema: ebpf_oob_core::CONFIG_SCHEMA,
                        probe_armed,
                        control_armed,
                        events_accepted: events_accepted as u64,
                        events_dropped: 0,
                        version: env!("CARGO_PKG_VERSION").to_string(),
                    }),
                )?;
            }
            Some(envelope::Body::Resume(resume)) if authed => {
                if role == "observer" {
                    send_error(client, request_id, "role cannot resume")?;
                    break;
                }
                let continued = resume_pid(resume.pid);
                send(
                    client,
                    request_id,
                    envelope::Body::ResumeAck(ResumeAck {
                        pid: resume.pid,
                        continued,
                        detail: if continued {
                            "continued".to_string()
                        } else {
                            "pid was not stopped by this daemon".to_string()
                        },
                    }),
                )?;
            }
            _ => {
                send_error(client, request_id, "expected hello")?;
                break;
            }
        }
    }
    Ok(())
}

fn grant(config: &Config, hello: &Hello) -> Option<(String, Vec<String>)> {
    if config.tokens.is_empty() {
        return None;
    }
    let mut matched: Option<&str> = None;
    for token in &config.tokens {
        if constant_time_eq(token.token_hex.as_bytes(), hello.token_hex.as_bytes()) {
            matched = Some(token.role.as_str());
        }
    }
    let token_role = matched?;
    let asked = if hello.role.is_empty() { token_role } else { hello.role.as_str() };
    let granted = if rank(asked) <= rank(token_role) { asked } else { token_role };
    let known = ["alerts", "actions", "health", "assessments"];
    let topics = hello
        .topics
        .iter()
        .filter(|topic| known.contains(&topic.as_str()))
        .cloned()
        .collect();
    Some((granted.to_string(), topics))
}

fn rank(role: &str) -> u8 {
    match role {
        "admin" => 2,
        "operator" => 1,
        _ => 0,
    }
}

fn build_alerts(outcome: &Outcome, events: &[Event]) -> Vec<Alert> {
    outcome
        .findings
        .iter()
        .zip(outcome.decisions.iter())
        .filter_map(|(finding, decision)| {
            let event = finding
                .event_ids
                .last()
                .and_then(|id| events.iter().find(|event| event.id == *id))?;
            Some(Alert {
                detector: finding.detector.clone(),
                reason_code: finding.reason_code,
                severity: finding.severity.as_str().to_string(),
                confidence: finding.confidence,
                recommend: finding.recommend.as_str().to_string(),
                control: decision.as_str().to_string(),
                allow_reason: decision
                    .allow_reason()
                    .map(ebpf_oob_core::policy::AllowReason::as_str)
                    .unwrap_or("")
                    .to_string(),
                event_ids: finding.event_ids.clone(),
                pid: event.pid,
                comm: event.comm.clone(),
                exe: event.exe.clone().unwrap_or_default(),
                ts_ns: event.ts_ns,
            })
        })
        .collect()
}

fn send(client: &mut Socket, request_id: u64, body: envelope::Body) -> std::io::Result<()> {
    let frame = encode_frame(&Envelope {
        request_id,
        body: Some(body),
    })?;
    let wrote = client.send(&frame)?;
    if wrote != frame.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "short seqpacket write",
        ));
    }
    Ok(())
}

fn send_error(client: &mut Socket, request_id: u64, detail: &str) -> std::io::Result<()> {
    send(
        client,
        request_id,
        envelope::Body::Error(ProtocolError {
            code: 1,
            detail: detail.to_string(),
        }),
    )
}

fn recv(client: &mut Socket) -> std::io::Result<Envelope> {
    let mut buf = vec![0u8; ebpf_oob_proto::MAX_FRAME + 4];
    let size = std::io::Read::read(client, &mut buf)?;
    if size == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "peer closed",
        ));
    }
    decode_frame(&buf[..size])
}

pub(crate) fn socket_path(config: &Config, state: &Path) -> Result<PathBuf, u8> {
    if !config.control_socket.is_empty() {
        return Ok(PathBuf::from(&config.control_socket));
    }
    if effective_uid() == 0 {
        return Ok(PathBuf::from("/run/ebpf-oob/control.sock"));
    }
    match std::env::var("XDG_RUNTIME_DIR") {
        Ok(dir) if !dir.is_empty() => Ok(PathBuf::from(dir).join("ebpf-oob/control.sock")),
        _ => {
            let _ = state;
            Err(5)
        }
    }
}

fn effective_uid() -> u32 {
    let text = fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("Uid:") else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let _real = fields.next();
        if let Some(effective) = fields.next() {
            return effective.parse().unwrap_or(u32::MAX);
        }
    }
    u32::MAX
}

fn bind_metrics(listen: &str, addr_file: &Path) -> std::io::Result<TcpListener> {
    let target = if listen.ends_with(":0") {
        "127.0.0.1:0"
    } else {
        listen
    };
    let listener = TcpListener::bind(target)?;
    if let Ok(addr) = listener.local_addr() {
        if let Some(parent) = addr_file.parent() {
            fs::create_dir_all(parent).ok();
        }
        fs::write(addr_file, addr.to_string()).ok();
    }
    Ok(listener)
}

fn serve_http(listener: TcpListener, body: &str) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { break };
        let _ = write_metrics(&mut stream, body);
    }
}

fn write_metrics(stream: &mut TcpStream, body: &str) -> std::io::Result<()> {
    let mut buf = [0u8; 1024];
    let _ = stream.read(&mut buf)?;
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    Ok(())
}
