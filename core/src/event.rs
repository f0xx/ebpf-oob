//! Normalized activity events. Producers may use different kernel mechanisms;
//! the pipeline sees this struct only.

/// Maximum `comm` length copied from the kernel task name.
pub const COMM_MAX: usize = 16;

/// Maximum executable path length accepted into the pipeline.
pub const EXE_MAX: usize = 4096;

/// What the event is. Discriminants are the plugin ABI and SPEC-003.
#[repr(u32)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventKind {
    /// `execve` / `execveat`.
    Execve = 1,
    /// `open`, `openat`, or equivalent.
    Open = 2,
    /// Outbound `connect`.
    Connect = 3,
    /// `ptrace`.
    Ptrace = 4,
    /// `memfd_create`.
    MemfdCreate = 5,
    /// `mmap`.
    Mmap = 6,
    /// `mprotect`.
    Mprotect = 7,
    /// `setuid` / `setreuid` / `setresuid`.
    Setuid = 8,
    /// Task exit.
    Exit = 9,
    /// A BPF system call performed by the target, not by this agent.
    Bpf = 10,
    /// Kernel module load attempt.
    ModuleLoad = 11,
    /// Derived: `execve` environment contained `LD_PRELOAD` or `LD_AUDIT`.
    LdPreload = 12,
    /// OOM kill noticed from a tracepoint or an external feed.
    Oom = 13,
    /// Crash or sanitizer report from an external feed.
    Crash = 14,
    /// Plugin-supplied signal that is not a syscall.
    External = 15,
    /// An IPsec or XFRM state or policy change.
    Xfrm = 16,
    /// A denial reported by an existing LSM, such as an SELinux AVC or an AppArmor denial.
    LsmDenial = 17,
}

impl EventKind {
    /// Config, fixture, and log spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Execve => "execve",
            Self::Open => "open",
            Self::Connect => "connect",
            Self::Ptrace => "ptrace",
            Self::MemfdCreate => "memfd_create",
            Self::Mmap => "mmap",
            Self::Mprotect => "mprotect",
            Self::Setuid => "setuid",
            Self::Exit => "exit",
            Self::Bpf => "bpf",
            Self::ModuleLoad => "module_load",
            Self::LdPreload => "ld_preload",
            Self::Oom => "oom",
            Self::Crash => "crash",
            Self::External => "external",
            Self::Xfrm => "xfrm",
            Self::LsmDenial => "lsm_denial",
        }
    }

    /// Parse a fixture or config spelling.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "execve" => Self::Execve,
            "open" => Self::Open,
            "connect" => Self::Connect,
            "ptrace" => Self::Ptrace,
            "memfd_create" => Self::MemfdCreate,
            "mmap" => Self::Mmap,
            "mprotect" => Self::Mprotect,
            "setuid" => Self::Setuid,
            "exit" => Self::Exit,
            "bpf" => Self::Bpf,
            "module_load" => Self::ModuleLoad,
            "ld_preload" => Self::LdPreload,
            "oom" => Self::Oom,
            "crash" => Self::Crash,
            "external" => Self::External,
            "xfrm" => Self::Xfrm,
            "lsm_denial" => Self::LsmDenial,
            _ => return None,
        })
    }

    /// Plugin ABI discriminant.
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            1 => Self::Execve,
            2 => Self::Open,
            3 => Self::Connect,
            4 => Self::Ptrace,
            5 => Self::MemfdCreate,
            6 => Self::Mmap,
            7 => Self::Mprotect,
            8 => Self::Setuid,
            9 => Self::Exit,
            10 => Self::Bpf,
            11 => Self::ModuleLoad,
            12 => Self::LdPreload,
            13 => Self::Oom,
            14 => Self::Crash,
            15 => Self::External,
            16 => Self::Xfrm,
            17 => Self::LsmDenial,
            _ => return None,
        })
    }
}

/// Where the target appears to be running. Phase 1 may leave this unknown.
#[repr(u32)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuntimeClass {
    /// Not classified.
    Unknown = 0,
    /// No container or hypervisor marker found.
    Bare = 1,
    /// A container runtime marker was found.
    Container = 2,
    /// Xen dom0.
    XenDom0 = 3,
    /// Xen domU.
    XenDomU = 4,
    /// A hypervisor that is not Xen.
    OtherHypervisor = 5,
    /// A virtual machine whose hypervisor is not further classified.
    VirtualMachine = 6,
    /// A cloud instance, when a cloud marker was visible.
    Cloud = 7,
}

impl RuntimeClass {
    /// Log spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Bare => "bare",
            Self::Container => "container",
            Self::XenDom0 => "xen_dom0",
            Self::XenDomU => "xen_domu",
            Self::OtherHypervisor => "other_hypervisor",
            Self::VirtualMachine => "virtual_machine",
            Self::Cloud => "cloud",
        }
    }

    /// Parse a log spelling.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "unknown" => Self::Unknown,
            "bare" => Self::Bare,
            "container" => Self::Container,
            "xen_dom0" => Self::XenDom0,
            "xen_domu" => Self::XenDomU,
            "other_hypervisor" => Self::OtherHypervisor,
            "virtual_machine" => Self::VirtualMachine,
            "cloud" => Self::Cloud,
            _ => return None,
        })
    }
}

/// Namespace inodes for one task. Zero means the probe did not read that namespace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Namespaces {
    /// PID namespace inode.
    pub pid: u64,
    /// Network namespace inode.
    pub net: u64,
    /// Mount namespace inode.
    pub mnt: u64,
    /// User namespace inode.
    pub user: u64,
    /// Cgroup namespace inode.
    pub cgroup: u64,
    /// IPC namespace inode.
    pub ipc: u64,
    /// UTS namespace inode.
    pub uts: u64,
    /// Time namespace inode.
    pub time: u64,
}

/// A Linux security model the host or a task can be labeled with.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SecurityModel {
    /// SELinux context.
    Selinux = 1,
    /// AppArmor profile.
    Apparmor = 2,
    /// SMACK label.
    Smack = 3,
    /// TOMOYO profile.
    Tomoyo = 4,
    /// BPF LSM is active on the host. Not a per-task label by itself.
    Bpf = 5,
    /// Yama is active on the host.
    Yama = 6,
    /// Landlock is available. A task domain, when present, is the value.
    Landlock = 7,
    /// Kernel lockdown mode.
    Lockdown = 8,
    /// IMA or EVM appraisal state.
    Ima = 9,
    /// A model outside this set. The value carries the kernel's name.
    Other = 10,
}

impl SecurityModel {
    /// Log and report spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Selinux => "selinux",
            Self::Apparmor => "apparmor",
            Self::Smack => "smack",
            Self::Tomoyo => "tomoyo",
            Self::Bpf => "bpf",
            Self::Yama => "yama",
            Self::Landlock => "landlock",
            Self::Lockdown => "lockdown",
            Self::Ima => "ima",
            Self::Other => "other",
        }
    }

    /// Parse a log spelling.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "selinux" => Self::Selinux,
            "apparmor" => Self::Apparmor,
            "smack" => Self::Smack,
            "tomoyo" => Self::Tomoyo,
            "bpf" => Self::Bpf,
            "yama" => Self::Yama,
            "landlock" => Self::Landlock,
            "lockdown" => Self::Lockdown,
            "ima" => Self::Ima,
            "other" => Self::Other,
            _ => return None,
        })
    }
}

/// Maximum stored length of one LSM label or profile name.
pub const SECURITY_LABEL_MAX: usize = 512;

/// Maximum number of security contexts attached to one event.
pub const SECURITY_CONTEXT_MAX: usize = 4;

/// One label from an active security model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityContext {
    /// Which model produced `value`.
    pub model: SecurityModel,
    /// Context, profile, or mode string. No NUL, length 1..=[`SECURITY_LABEL_MAX`].
    pub value: String,
}

/// Why [`Event::checked`] rejected a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventError {
    /// Id `0` is reserved.
    IdZero,
    /// `pid` must be greater than zero.
    Pid,
    /// `tid` must be greater than zero.
    Tid,
    /// `ppid` must be zero or greater. Init may report `0`.
    Ppid,
    /// `comm` must be 1..=[`COMM_MAX`] bytes and must not contain NUL.
    Comm,
    /// `exe`, when present, must be 1..=[`EXE_MAX`] bytes and must not contain NUL.
    Exe,
    /// A security context is empty, too long, contains NUL, or there are more than [`SECURITY_CONTEXT_MAX`].
    Security,
}

impl std::fmt::Display for EventError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::IdZero => "event id must be non-zero",
            Self::Pid => "pid must be greater than zero",
            Self::Tid => "tid must be greater than zero",
            Self::Ppid => "ppid must be zero or greater",
            Self::Comm => "comm must be 1..=16 bytes without NUL",
            Self::Exe => "exe must be 1..=4096 bytes without NUL",
            Self::Security => "security context is missing, too long, or too numerous",
        };
        formatter.write_str(text)
    }
}

impl std::error::Error for EventError {}

/// One normalized observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// Pipeline id. Never zero.
    pub id: u64,
    /// Monotonic timestamp in nanoseconds. Zero is allowed for fixtures.
    pub ts_ns: u64,
    /// Event kind.
    pub kind: EventKind,
    /// Target pid.
    pub pid: i32,
    /// Target tid.
    pub tid: i32,
    /// Parent pid. Zero is allowed.
    pub ppid: i32,
    /// Real uid at observation time.
    pub uid: u32,
    /// Real gid at observation time.
    pub gid: u32,
    /// Cgroup id, or zero when unknown.
    pub cgroup_id: u64,
    /// Kernel `comm`, lossy and at most [`COMM_MAX`] bytes.
    pub comm: String,
    /// Executable path when the probe had one.
    pub exe: Option<String>,
    /// Runtime classification.
    pub runtime: RuntimeClass,
    /// Namespace inodes. All zeros when the probe did not read them.
    pub namespaces: Namespaces,
    /// LSM labels for this task. Empty when none were readable.
    pub security: Vec<SecurityContext>,
}

impl Event {
    /// Reject an event that must not enter the pipeline.
    pub fn checked(self) -> Result<Self, EventError> {
        self.check()?;
        Ok(self)
    }

    /// Invariants required before an event enters the pipeline.
    pub fn check(&self) -> Result<(), EventError> {
        if self.id == 0 {
            return Err(EventError::IdZero);
        }
        if self.pid <= 0 {
            return Err(EventError::Pid);
        }
        if self.tid <= 0 {
            return Err(EventError::Tid);
        }
        if self.ppid < 0 {
            return Err(EventError::Ppid);
        }
        if !valid_comm(&self.comm) {
            return Err(EventError::Comm);
        }
        if let Some(exe) = &self.exe {
            if exe.is_empty() || exe.len() > EXE_MAX || exe.as_bytes().contains(&0) {
                return Err(EventError::Exe);
            }
        }
        if self.security.len() > SECURITY_CONTEXT_MAX {
            return Err(EventError::Security);
        }
        for context in &self.security {
            if context.value.is_empty()
                || context.value.len() > SECURITY_LABEL_MAX
                || context.value.as_bytes().contains(&0)
            {
                return Err(EventError::Security);
            }
        }
        Ok(())
    }
}

fn valid_comm(comm: &str) -> bool {
    (1..=COMM_MAX).contains(&comm.len()) && !comm.as_bytes().contains(&0)
}
