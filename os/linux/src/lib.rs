//! Linux observe probe and the signal executor.
//!
//! The probe prefers kprobes. A kernel without `CONFIG_KPROBES` uses the audit
//! syscall channel for the same three calls. Either path copies a pid, a kind,
//! and `comm` only. Signals go out only through [`stop`], [`kill`], and
//! [`resume`]. Pid 1 is refused here as well as in the daemon.

mod audit;

use std::ffi::OsStr;
use std::fs;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use libbpf_rs::{MapCore, Object, ObjectBuilder, RingBuffer, RingBufferBuilder};
use nix::sys::signal::{kill as nix_kill, Signal};
use nix::unistd::Pid;

const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/probe.bpf.o"));

/// One sample copied out of the ring buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sample {
    /// Target pid. Zero samples are dropped by the caller.
    pub pid: u32,
    /// SPEC-003 discriminant.
    pub kind: u32,
    /// Kernel `comm`, without a trailing NUL.
    pub comm: String,
}

enum Channel {
    Kprobe {
        links: Vec<libbpf_rs::Link>,
        ring: RingBuffer<'static>,
        object: Object,
        rx: Receiver<Sample>,
    },
    Audit(audit::Session),
}

/// Attached observe programs. Drop detaches them.
pub struct Probe {
    channel: Channel,
}

impl Probe {
    /// Attach kprobes, or the audit channel when the kernel has no kprobes.
    pub fn attach() -> Result<Self, String> {
        if !kernel_at_least_6_1() {
            return Err("kernel is older than 6.1".into());
        }
        match attach_kprobe() {
            Ok(channel) => Ok(Self { channel }),
            Err(kprobe) => match audit::Session::attach() {
                Ok(session) => Ok(Self {
                    channel: Channel::Audit(session),
                }),
                Err(audit) => Err(format!("kprobe: {kprobe}; audit: {audit}")),
            },
        }
    }

    /// `kprobe` or `audit`.
    pub fn channel_name(&self) -> &'static str {
        match self.channel {
            Channel::Kprobe { .. } => "kprobe",
            Channel::Audit(_) => "audit",
        }
    }

    /// Drain samples that arrived since the previous call.
    pub fn poll(&mut self) -> Result<Vec<Sample>, String> {
        match &mut self.channel {
            Channel::Kprobe { links, ring, object, rx } => {
                let _ = (object.name(), links.len());
                match ring.poll(Duration::from_millis(50)) {
                    Ok(_) => {}
                    Err(error) if error.kind() == libbpf_rs::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error.to_string()),
                }
                let mut out = Vec::new();
                while let Ok(sample) = rx.try_recv() {
                    out.push(sample);
                }
                Ok(out)
            }
            Channel::Audit(session) => session.poll(),
        }
    }
}

fn attach_kprobe() -> Result<Channel, String> {
    let mut builder = ObjectBuilder::default();
    let open = builder.open_memory(OBJECT).map_err(|error| error.to_string())?;
    let object = open.load().map_err(|error| error.to_string())?;
    let mut links = Vec::new();
    for (name, symbol) in [
        ("kp_execve", "__x64_sys_execve"),
        ("kp_ptrace", "__x64_sys_ptrace"),
        ("kp_memfd", "__x64_sys_memfd_create"),
    ] {
        let program = object
            .progs_mut()
            .find(|program| program.name() == OsStr::new(name))
            .ok_or_else(|| format!("missing program {name}"))?;
        let link = program
            .attach_kprobe(false, symbol)
            .map_err(|error| error.to_string())?;
        links.push(link);
    }
    let (tx, rx) = mpsc::channel();
    let ring = {
        let map = object
            .maps()
            .find(|map| map.name() == OsStr::new("events"))
            .ok_or_else(|| "missing events map".to_string())?;
        let hook = tx.clone();
        let mut buffers = RingBufferBuilder::new();
        buffers
            .add(&map, move |bytes| {
                if let Some(sample) = decode(bytes) {
                    let _ = hook.send(sample);
                }
                0
            })
            .map_err(|error| error.to_string())?;
        buffers.build().map_err(|error| error.to_string())?
    };
    Ok(Channel::Kprobe {
        links,
        ring,
        object,
        rx,
    })
}

fn decode(bytes: &[u8]) -> Option<Sample> {
    if bytes.len() < 24 {
        return None;
    }
    let pid = u32::from_ne_bytes(bytes[0..4].try_into().ok()?);
    let kind = u32::from_ne_bytes(bytes[4..8].try_into().ok()?);
    let comm_bytes = &bytes[8..24];
    let end = comm_bytes.iter().position(|byte| *byte == 0).unwrap_or(comm_bytes.len());
    let comm = String::from_utf8_lossy(&comm_bytes[..end]).trim().to_string();
    if pid == 0 || comm.is_empty() {
        return None;
    }
    Some(Sample { pid, kind, comm })
}

/// Linux 6.1 or newer, from `osrelease`. Older kernels are not a probe target.
pub fn kernel_at_least_6_1() -> bool {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut parts = release.split(['.', '-']);
    let major: u32 = parts.next().unwrap_or("0").parse().unwrap_or(0);
    let minor: u32 = parts.next().unwrap_or("0").parse().unwrap_or(0);
    major > 6 || (major == 6 && minor >= 1)
}

/// `SIGSTOP`. Pid 1 and non-positive pids are refused.
pub fn stop(pid: i32) -> Result<(), String> {
    signal(pid, Signal::SIGSTOP)
}

/// `SIGKILL`. Pid 1 and non-positive pids are refused.
pub fn kill(pid: i32) -> Result<(), String> {
    signal(pid, Signal::SIGKILL)
}

/// `SIGCONT`. Pid 1 and non-positive pids are refused.
pub fn resume(pid: i32) -> Result<(), String> {
    signal(pid, Signal::SIGCONT)
}

fn signal(pid: i32, signal: Signal) -> Result<(), String> {
    if pid <= 1 {
        return Err("refusing to signal pid 1 or a non-positive pid".into());
    }
    nix_kill(Pid::from_raw(pid), signal).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn this_kernel_is_a_probe_target() {
        assert!(kernel_at_least_6_1());
    }

    #[test]
    fn pid_one_is_never_signaled() {
        assert!(stop(1).is_err());
        assert!(kill(1).is_err());
        assert!(resume(1).is_err());
        assert!(stop(0).is_err());
    }

    #[test]
    fn stop_and_resume_a_child_we_spawned() {
        let mut child = Command::new("sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("sleep");
        let pid = child.id() as i32;
        stop(pid).expect("stop");
        thread::sleep(Duration::from_millis(50));
        let state = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        assert!(state.contains(" T ") || state.contains(" t "), "{state}");
        resume(pid).expect("resume");
        thread::sleep(Duration::from_millis(50));
        let _ = child.kill();
        let _ = child.wait();
    }
}
