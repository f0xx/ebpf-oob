# SPEC-010 — Linux probes

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-003, DR-007 |

Phase 0 and phase 1a contain no BPF bytecode and do not call `bpf`.

## Phase 1b observe path

- Backend name: `linux-ebpf`.
- Attach only when `probe.enabled` is true and the argv contains `--arm-probe`.
- Kernel floor: 6.1. Below that, with `--arm-probe`, exit 4. Without the flag, do not probe and do not exit 4. Linux 5.15 is not a supported target.
- Use a ring buffer. The buffer MUST be allowed to drop or overwrite. The probe MUST NOT use a perf buffer mode that blocks the producer on a full buffer.
- The observe programs are kprobes on `__x64_sys_execve`, `__x64_sys_ptrace`, and `__x64_sys_memfd_create`. Syscall tracepoints are absent when the kernel is built without `CONFIG_FTRACE_SYSCALLS`. A kernel built without `CONFIG_KPROBES` uses the audit syscall record for those same three calls and keeps pid, the syscall number, and `comm`. Argv and paths in the audit record are discarded. The programs copy a pid, a kind, and `comm` only.
- Programs trace the phase 1b kinds in SPEC-003. They copy identifiers and a small argument summary into the event. They do not store environment blocks, file contents, or socket payloads.
- An optional Rust kernel module is a different backend, specified in SPEC-017. Phase 1b does not build it and does not load it.
- The userspace drain is the probe thread from SPEC-002.
- Unload programs on shutdown and on `SIGINT` / `SIGTERM`.
- Failure to load after `--arm-probe`: exit 4. Do not fall through into a mode that signals.

`ld_preload`, LSM, and seccomp are not attached in phase 1b.

## Boards older than the probe floor

A kernel older than 6.1, or a glibc older than the Rust runtime the workspace links, does not run `ebpf-oobd`. Rust after 1.54 pulls a libc ABI those boards reject. The read-only watcher is `os/legacy/oob-watch.c`. It prints snap squashfs mounts and processes whose executable is under `/snap`. It does not call the snap client, because that client blocks when snapd is down. It does not load BPF and it does not signal.

The cross image that matches that old libc is `testing/docker/Dockerfile.cross`, based on `rust:1.54`. It builds the watcher. It does not build the 1.85 workspace. A newer Alpine musl host is a different target: build `x86_64-unknown-linux-musl` with the workspace toolchain, and do not use the 1.54 image for that binary.

Direct TCP between a lab peer port and a host that is reachable only through an SSH jump is not assumed. The watcher does not open sockets and does not change routes or sshd. A peer session still requires a path both sides can already open.

## Kernel options

Rebuild with these set to `y`. They are the observe path the daemon actually loads. A kernel that has BPF but not kprobes rejects the kprobe object with `EINVAL` and the daemon falls back to the audit channel, which records every matching syscall in the audit subsystem.

| Option | Why |
| --- | --- |
| `CONFIG_BPF` | BPF subsystem |
| `CONFIG_HAVE_EBPF_JIT` | JIT is available on this architecture |
| `CONFIG_BPF_SYSCALL` | `bpf(2)`, maps, and the ring buffer |
| `CONFIG_BPF_JIT` | Compile programs instead of interpreting them |
| `CONFIG_BPF_JIT_ALWAYS_ON` | Do not fall back to the interpreter |
| `CONFIG_BPF_EVENTS` | Load a `BPF_PROG_TYPE_KPROBE` program |
| `CONFIG_KPROBES` | The three observe programs attach here |
| `CONFIG_KPROBES_ON_FTRACE` | Cheaper kprobe when the symbol is an ftrace site |
| `CONFIG_KPROBE_EVENTS` | kprobe event infrastructure |
| `CONFIG_FTRACE` | Required by kprobe-on-ftrace |
| `CONFIG_DYNAMIC_FTRACE` | Selected with kprobe-on-ftrace |
| `CONFIG_FTRACE_SYSCALLS` | Syscall tracepoints. The current object uses kprobes either way |
| `CONFIG_TRACEPOINTS` | Tracepoint infrastructure for that option |
| `CONFIG_DEBUG_INFO` | Input to BTF |
| `CONFIG_DEBUG_INFO_BTF` | `/sys/kernel/btf/vmlinux` for libbpf CO-RE. The current object does not require it to load |

`CONFIG_AUDIT` and `CONFIG_AUDITSYSCALL` keep the fallback that runs when kprobes are missing. Leave them on. They are not the performance path: an exit rule on `execve` writes an audit record for every exec.

Build `libbpf` for the oldest CPU that will load the `.so`. A library built `-march=native` on a machine with AVX-512 faults with `SIGILL` on a CPU that only has baseline or AVX. `x86-64` baseline is the fleet default. Point the daemon at that `.so` with an rpath. Do not copy one host's `libbpf.so` onto another architecture or a narrower CPU.

These options are the phase 3 fast path. The current daemon does not attach them. Enabling them in the kernel does not install a deny:

| Option | Why |
| --- | --- |
| `CONFIG_SECURITY` | LSM framework |
| `CONFIG_BPF_LSM` | BPF LSM programs, once a later phase loads them |
| `CONFIG_SECCOMP` | seccomp |
| `CONFIG_SECCOMP_FILTER` | seccomp user notifications, once a later phase loads them |

BPF LSM also needs `bpf` in the `lsm=` kernel command line. Confirm with `cat /sys/kernel/security/lsm` after boot. A kernel that lacks `CONFIG_KPROBES` cannot be fixed by installing `libbpf` alone.

## Phase 3 fast path

- BPF LSM and `seccomp` user notifications MAY be added for blacklist identities, opt-in sandbox profiles, and pids the slow path has armed.
- The userspace notifier, if used, answers from a precomputed policy. It MUST NOT call a model. Target budget is under 1 ms. If the helper misses a 20 ms deadline, the syscall is allowed, except a syscall class the active `strict` profile marked fail-closed.
- Map updates are how a slow-path finding arms a pid. Arming is itself subject to the gate: only a `Suspend`, `Kill`, or `Deny` decision can arm, and only when `--arm-control` is set.
- `LD_PRELOAD` and `LD_AUDIT` on `execve` emit kind `ld_preload` in addition to `execve`. The event does not include the variable's value.
- Runtime class is set from data already readable in procfs and sysfs. Failure to classify leaves `unknown`.

## Sandbox

`default_profile: none` installs nothing. `observe` is the phase 1b ring buffer without extra restrictions. `confine` is specified when phase 3 starts, in an edit to this SPEC, before code. Confinement MUST be limited to targets that match a profile the operator named. The whitelist bypasses confinement.

## Degradation

If BPF LSM is not in `/sys/kernel/security/lsm`, phase 3 logs that the LSM fast path is absent and continues with the ring buffer and, when armed, post-hoc signals. It does not pretend denies are installed.
