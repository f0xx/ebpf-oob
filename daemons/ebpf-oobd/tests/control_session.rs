//! Hello success, Hello failure, and a non-hello first frame. SPEC-006, SPEC-014.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ebpf_oob_proto::oob::v1::{envelope, Envelope, GetStatus, Hello};
use ebpf_oob_proto::{decode_frame, encode_frame};
use socket2::{Domain, Socket, Type};

const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn workspace() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn start(config: &std::path::Path, state: &std::path::Path) -> ChildGuard {
    let child = Command::new(env!("CARGO_BIN_EXE_ebpf-oobd"))
        .arg("--config")
        .arg(config)
        .arg("--replay")
        .arg(workspace().join("mocks/sequences/ptrace_memfd_exec.json"))
        .arg("--serve-once")
        .arg("--state-dir")
        .arg(state)
        .arg("--notify-out")
        .arg(state.join("notifications.json"))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("daemon");
    ChildGuard(child)
}

fn wait_path(path: &std::path::Path) {
    let start = Instant::now();
    while !path.exists() {
        assert!(start.elapsed() < Duration::from_secs(5), "timed out waiting for {path:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn config(dir: &std::path::Path, socket: &std::path::Path) -> PathBuf {
    let mut value: serde_json::Value = serde_json::from_slice(
        &std::fs::read(workspace().join("tests/fixtures/notify.json")).unwrap(),
    )
    .unwrap();
    value["control"]["socket"] = serde_json::json!(socket);
    value["metrics"]["listen"] = serde_json::json!("127.0.0.1:0");
    let path = dir.join("ebpf-oob.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    }
    path
}

fn connect(path: &std::path::Path) -> Socket {
    let socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
    socket.connect(&socket2::SockAddr::unix(path).unwrap()).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(3))).ok();
    socket
}

fn send(socket: &Socket, envelope: &Envelope) {
    let frame = encode_frame(envelope).unwrap();
    assert_eq!(socket.send(&frame).unwrap(), frame.len());
}

fn recv(socket: &mut Socket) -> Envelope {
    let mut buf = vec![0u8; 65_536];
    let size = socket.read(&mut buf).unwrap();
    decode_frame(&buf[..size]).unwrap()
}

#[test]
fn hello_watch_and_metrics() {
    let dir = std::env::temp_dir().join(format!("ebpf-oob-hello-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("control.sock");
    let cfg = config(&dir, &socket_path);
    let mut child = start(&cfg, &dir);
    wait_path(&socket_path);
    wait_path(&dir.join("metrics.addr"));
    let addr = std::fs::read_to_string(dir.join("metrics.addr")).unwrap();
    let mut stream = std::net::TcpStream::connect(addr.trim()).unwrap();
    stream.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").unwrap();
    let mut body = String::new();
    stream.read_to_string(&mut body).unwrap();
    assert!(body.contains("ebpf_oob_events_accepted_total 3"));
    assert!(body.contains("ebpf_oob_up 1"));
    let mut socket = connect(&socket_path);
    send(
        &socket,
        &Envelope {
            request_id: 1,
            body: Some(envelope::Body::Hello(Hello {
                client_name: "test".into(),
                token_hex: TOKEN.into(),
                role: "observer".into(),
                topics: vec!["alerts".into()],
            })),
        },
    );
    let ack = recv(&mut socket);
    match ack.body {
        Some(envelope::Body::HelloAck(ack)) => assert_eq!(ack.granted_role, "observer"),
        other => panic!("expected ack, got {other:?}"),
    }
    let mut detectors = Vec::new();
    while let Ok(envelope) = read_opt(&mut socket) {
        if let Some(envelope::Body::Alert(alert)) = envelope.body {
            detectors.push(alert.detector);
        }
    }
    assert_eq!(
        detectors,
        vec!["trace_then_memfd".to_string(), "anon_exec_after_ptrace".to_string()]
    );
    let status = child.0.wait().unwrap();
    assert!(status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bad_token_and_non_hello_are_refused() {
    let dir = std::env::temp_dir().join(format!("ebpf-oob-deny-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("control.sock");
    let cfg = config(&dir, &socket_path);
    let mut child = start(&cfg, &dir);
    wait_path(&socket_path);
    let mut socket = connect(&socket_path);
    send(
        &socket,
        &Envelope {
            request_id: 7,
            body: Some(envelope::Body::Hello(Hello {
                client_name: "test".into(),
                token_hex: "b".repeat(64),
                role: "admin".into(),
                topics: vec!["alerts".into()],
            })),
        },
    );
    match recv(&mut socket).body {
        Some(envelope::Body::Error(error)) => assert!(error.detail.contains("token")),
        other => panic!("expected error, got {other:?}"),
    }
    assert!(child.0.wait().unwrap().success());

    let mut child = start(&cfg, &dir);
    wait_path(&socket_path);
    let mut socket = connect(&socket_path);
    send(
        &socket,
        &Envelope {
            request_id: 8,
            body: Some(envelope::Body::GetStatus(GetStatus {})),
        },
    );
    match recv(&mut socket).body {
        Some(envelope::Body::Error(_)) => {}
        other => panic!("expected error, got {other:?}"),
    }
    assert!(child.0.wait().unwrap().success());
    let _ = std::fs::remove_dir_all(&dir);
}

fn read_opt(socket: &mut Socket) -> std::io::Result<Envelope> {
    let mut buf = vec![0u8; 65_536];
    let size = socket.read(&mut buf)?;
    if size == 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "closed"));
    }
    decode_frame(&buf[..size])
}
