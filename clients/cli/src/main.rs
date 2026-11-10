//! Control client. It speaks the local socket and does not read the daemon config.

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;

use ebpf_oob_core::i18n;
use ebpf_oob_proto::oob::v1::{envelope, Envelope, GetStatus, Hello, Resume};
use ebpf_oob_proto::{decode_frame, encode_frame};
use socket2::{Domain, Socket, Type};

fn main() -> ExitCode {
    ExitCode::from(run(env::args().skip(1), &mut io::stdout(), &mut io::stderr()))
}

fn run(args: impl IntoIterator<Item = String>, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let args: Vec<String> = args.into_iter().collect();
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        let _ = writeln!(
            out,
            "ebpf-oobctl {} schema {}",
            env!("CARGO_PKG_VERSION"),
            ebpf_oob_core::CONFIG_SCHEMA
        );
        return 0;
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        let _ = writeln!(out, "{}", i18n::translate(None, "help.client"));
        return 0;
    }
    if args.is_empty() {
        let _ = writeln!(err, "{}", i18n::translate(None, "error.usage"));
        return 2;
    }
    let socket = flag(&args, "--socket");
    let token = flag(&args, "--token-hex");
    let command = command_name(&args);
    match (socket, token, command) {
        (Some(socket), Some(token), Some("status")) => session(socket, token, "observer", &["health"], None, out, err),
        (Some(socket), Some(token), Some("watch")) => session(socket, token, "observer", &["alerts"], None, out, err),
        (Some(socket), Some(token), Some("resume")) => {
            let pid = args.last().and_then(|value| value.parse::<i32>().ok()).unwrap_or(0);
            if pid <= 0 {
                let _ = writeln!(err, "{}", i18n::translate(None, "error.usage"));
                return 2;
            }
            session(socket, token, "operator", &["actions"], Some(pid), out, err)
        }
        _ => {
            let _ = writeln!(err, "{}", i18n::translate(None, "error.unknown_argument"));
            2
        }
    }
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|arg| arg == name).and_then(|index| args.get(index + 1)).map(String::as_str)
}

fn command_name(args: &[String]) -> Option<&str> {
    let mut skip = false;
    for arg in args {
        if skip {
            skip = false;
            continue;
        }
        if matches!(arg.as_str(), "--socket" | "--token-hex" | "--i18n") {
            skip = true;
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        return Some(arg);
    }
    None
}

fn session(
    path: &str,
    token: &str,
    role: &str,
    topics: &[&str],
    resume_pid: Option<i32>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let mut socket = match Socket::new(Domain::UNIX, Type::SEQPACKET, None) {
        Ok(socket) => socket,
        Err(error) => {
            let _ = writeln!(err, "{} {error}", i18n::translate(None, "error.socket"));
            return 5;
        }
    };
    let address = match socket2::SockAddr::unix(path) {
        Ok(address) => address,
        Err(error) => {
            let _ = writeln!(err, "{} {error}", i18n::translate(None, "error.socket"));
            return 5;
        }
    };
    if socket.connect(&address).is_err() {
        let _ = writeln!(err, "{}", i18n::translate(None, "error.socket"));
        return 5;
    }
    socket.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let hello = Envelope {
        request_id: 1,
        body: Some(envelope::Body::Hello(Hello {
            client_name: "ebpf-oobctl".to_string(),
            token_hex: token.to_string(),
            role: role.to_string(),
            topics: topics.iter().map(|topic| (*topic).to_string()).collect(),
        })),
    };
    if send(&socket, &hello).is_err() {
        let _ = writeln!(err, "{}", i18n::translate(None, "error.socket"));
        return 5;
    }
    if let Some(pid) = resume_pid {
        let resume = Envelope {
            request_id: 2,
            body: Some(envelope::Body::Resume(Resume { pid })),
        };
        if send(&socket, &resume).is_err() {
            let _ = writeln!(err, "{}", i18n::translate(None, "error.socket"));
            return 5;
        }
    } else if topics.contains(&"health") {
        let status = Envelope {
            request_id: 2,
            body: Some(envelope::Body::GetStatus(GetStatus {})),
        };
        if send(&socket, &status).is_err() {
            let _ = writeln!(err, "{}", i18n::translate(None, "error.socket"));
            return 5;
        }
    }
    while let Ok(envelope) = recv(&mut socket) {
        match envelope.body {
            Some(envelope::Body::HelloAck(ack)) => {
                let _ = writeln!(out, "hello role {} schema {}", ack.granted_role, ack.schema);
            }
            Some(envelope::Body::Alert(alert)) => {
                let _ = writeln!(
                    out,
                    "alert {} {} pid {} {}",
                    alert.detector, alert.severity, alert.pid, alert.comm
                );
            }
            Some(envelope::Body::Status(status)) => {
                let _ = writeln!(out, "status mode {} events {}", status.mode, status.events_accepted);
            }
            Some(envelope::Body::ResumeAck(ack)) => {
                let _ = writeln!(out, "resume pid {} continued {}", ack.pid, ack.continued);
            }
            Some(envelope::Body::Error(error)) => {
                let _ = writeln!(err, "protocol {} {}", error.code, error.detail);
                return 5;
            }
            _ => {}
        }
    }
    0
}

fn send(socket: &Socket, envelope: &Envelope) -> std::io::Result<()> {
    let frame = encode_frame(envelope)?;
    let wrote = socket.send(&frame)?;
    if wrote != frame.len() {
        return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "short write"));
    }
    Ok(())
}

fn recv(socket: &mut Socket) -> std::io::Result<Envelope> {
    let mut buf = vec![0u8; ebpf_oob_proto::MAX_FRAME + 4];
    let size = std::io::Read::read(socket, &mut buf)?;
    if size == 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "closed"));
    }
    decode_frame(&buf[..size])
}

#[cfg(test)]
mod tests {
    use super::run;

    #[test]
    fn version_succeeds_and_bare_invocation_does_not() {
        let mut out = Vec::new();
        assert_eq!(run(["-V".into()], &mut out, &mut Vec::new()), 0);
        assert!(String::from_utf8(out).unwrap().contains("schema 1"));
        assert_eq!(run(std::iter::empty(), &mut Vec::new(), &mut Vec::new()), 2);
    }
}
