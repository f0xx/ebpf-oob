//! Audit-netlink observe path for kernels built without kprobes.
//!
//! The session enables audit, adds one exit rule for execve, ptrace, and
//! memfd_create, and reads the syscall record. It keeps pid, the syscall
//! number, and comm. It does not keep argv or paths. Drop removes the rule
//! and turns audit back off.

use std::os::fd::{AsRawFd, OwnedFd};
use std::thread;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::socket::{
    bind, getsockname, recv, send, socket, AddressFamily, MsgFlags, NetlinkAddr, SockFlag,
    SockProtocol, SockType,
};

use crate::Sample;

const AUDIT_SET: u16 = 1001;
const AUDIT_ADD_RULE: u16 = 1011;
const AUDIT_DEL_RULE: u16 = 1012;
const AUDIT_SYSCALL: u16 = 1300;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST_ACK: u16 = 0x05;

pub struct Session {
    fd: OwnedFd,
    port: u32,
    rule: Vec<u8>,
    enabled_here: bool,
}

impl Session {
    pub fn attach() -> Result<Self, String> {
        let fd = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_NONBLOCK,
            SockProtocol::NetlinkAudit,
        )
        .map_err(|error| error.to_string())?;
        bind(fd.as_raw_fd(), &NetlinkAddr::new(0, 0)).map_err(|error| error.to_string())?;
        let bound: NetlinkAddr = getsockname(fd.as_raw_fd()).map_err(|error| error.to_string())?;
        let port = bound.pid();
        let mut session = Self {
            fd,
            port,
            rule: rule_bytes(),
            enabled_here: false,
        };
        session.roundtrip(&message(AUDIT_SET, 1, port, &status_bytes(0x0005, 1, port)))?;
        session.enabled_here = true;
        session.roundtrip(&message(AUDIT_ADD_RULE, 2, port, &session.rule))?;
        Ok(session)
    }

    pub fn poll(&self) -> Result<Vec<Sample>, String> {
        let mut out = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            match recv(self.fd.as_raw_fd(), &mut buf, MsgFlags::empty()) {
                Ok(0) => break,
                Ok(size) => out.extend(samples_in(&buf[..size])),
                Err(Errno::EAGAIN) | Err(Errno::EINTR) => break,
                Err(error) => return Err(error.to_string()),
            }
        }
        Ok(out)
    }

    fn roundtrip(&self, packet: &[u8]) -> Result<(), String> {
        send(self.fd.as_raw_fd(), packet, MsgFlags::empty()).map_err(|error| error.to_string())?;
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buf = [0u8; 65536];
        while Instant::now() < deadline {
            match recv(self.fd.as_raw_fd(), &mut buf, MsgFlags::empty()) {
                Ok(size) => {
                    if let Some(code) = ack_code(&buf[..size]) {
                        if code == 0 {
                            return Ok(());
                        }
                        return Err(format!("audit netlink error {code}"));
                    }
                }
                Err(Errno::EAGAIN) | Err(Errno::EINTR) => thread::sleep(Duration::from_millis(20)),
                Err(error) => return Err(error.to_string()),
            }
        }
        Err("audit netlink timed out".into())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let del = message(AUDIT_DEL_RULE, 3, self.port, &self.rule);
        let _ = send(self.fd.as_raw_fd(), &del, MsgFlags::empty());
        if self.enabled_here {
            let off = message(AUDIT_SET, 4, self.port, &status_bytes(0x0005, 0, 0));
            let _ = send(self.fd.as_raw_fd(), &off, MsgFlags::empty());
        }
    }
}

fn status_bytes(mask: u32, enabled: u32, pid: u32) -> Vec<u8> {
    [mask, enabled, 0, pid, 0, 0, 0, 0, 0, 0, 0]
        .into_iter()
        .flat_map(u32::to_ne_bytes)
        .collect()
}

fn rule_bytes() -> Vec<u8> {
    let mut words = [0u32; 260];
    words[0] = 4;
    words[1] = 2;
    words[2] = 1;
    for number in [59u32, 101, 319] {
        let index = 3 + (number / 32) as usize;
        words[index] |= 1 << (number % 32);
    }
    words[67] = 11;
    words[131] = 0xC000_003E;
    words[195] = 0x4000_0000;
    words.into_iter().flat_map(u32::to_ne_bytes).collect()
}

fn message(kind: u16, seq: u32, port: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(&(16 + payload.len() as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&NLM_F_REQUEST_ACK.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&port.to_ne_bytes());
    out.extend_from_slice(payload);
    out
}

fn ack_code(bytes: &[u8]) -> Option<i32> {
    let mut offset = 0;
    while offset + 16 <= bytes.len() {
        let length = u32::from_ne_bytes(bytes[offset..offset + 4].try_into().ok()?) as usize;
        if length < 16 || offset + length > bytes.len() {
            break;
        }
        let kind = u16::from_ne_bytes(bytes[offset + 4..offset + 6].try_into().ok()?);
        if kind == NLMSG_ERROR && offset + 20 <= bytes.len() {
            return Some(i32::from_ne_bytes(bytes[offset + 16..offset + 20].try_into().ok()?));
        }
        offset += length.next_multiple_of(4);
    }
    None
}

fn samples_in(bytes: &[u8]) -> Vec<Sample> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset + 16 <= bytes.len() {
        let length = u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap_or([0; 4])) as usize;
        if length < 16 || offset + length > bytes.len() {
            break;
        }
        let kind = u16::from_ne_bytes(bytes[offset + 4..offset + 6].try_into().unwrap_or([0; 2]));
        if kind == AUDIT_SYSCALL {
            let text = String::from_utf8_lossy(&bytes[offset + 16..offset + length]);
            if let Some(sample) = sample_from_record(&text) {
                out.push(sample);
            }
        }
        offset += length.next_multiple_of(4);
    }
    out
}

pub(crate) fn sample_from_record(text: &str) -> Option<Sample> {
    let syscall: u32 = field(text, "syscall")?.parse().ok()?;
    let kind = match syscall {
        59 => 1,
        101 => 4,
        319 => 5,
        _ => return None,
    };
    let pid: u32 = field(text, "pid")?.parse().ok()?;
    let comm = field(text, "comm")?.trim_matches('"').to_string();
    if pid == 0 || comm.is_empty() {
        return None;
    }
    Some(Sample { pid, kind, comm })
}

fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    text.split_whitespace()
        .find_map(|part| part.strip_prefix(&prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_execve_record_becomes_a_sample() {
        let text = "audit(1.2:4): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=44 comm=\"true\"";
        let sample = sample_from_record(text).expect("sample");
        assert_eq!(sample.pid, 44);
        assert_eq!(sample.kind, 1);
        assert_eq!(sample.comm, "true");
    }

    #[test]
    fn a_ptrace_record_uses_the_spec_kind() {
        let text = "syscall=101 pid=9 comm=\"tracer\"";
        let sample = sample_from_record(text).expect("sample");
        assert_eq!(sample.kind, 4);
    }
}
