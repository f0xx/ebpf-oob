# DR-007 — Platforms and plugins

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Date | 2026-11-10 |

## OS

Linux is the enforcement platform. The probe requires Linux 6.1 or newer. Kernels before 6.1, including 5.15, are unsupported. With `--arm-probe` on an older kernel the daemon exits 4. Without that flag it does not probe and does not exit 4. The options a rebuilt kernel needs for the kprobe path, and the ones that only matter for a later fast path, are listed in SPEC-010.

The core talks to a probe trait. A non-Linux build MUST compile the library and MUST refuse `--arm-probe` rather than pretending a probe exists. macOS, Windows, and BSD adapters are extension points with no schedule.

Hardware facts recorded at startup (phase 1b and later): architecture, kernel release, whether BPF LSM is listed, whether the ring buffer syscall is available, cgroup v2 mounted, and a runtime class. Missing features degrade observation. They do not enable kill.

## Runtime class

Classification is a label on events: `unknown`, `bare` (physical machine), `container`, `xen_dom0`, `xen_domu`, `other_hypervisor`, `virtual_machine`, `cloud`. Phase 1 may leave `unknown`. Later phases SHOULD set it from `/proc`, sysfs, and cgroup data the process can already read. A cloud marker, when visible, is `cloud`; a generic virtual machine is `virtual_machine`. The label does not by itself change the mode. Container, Xen, and cloud support means the architecture can carry the label and, later, a probe adapter. It does not mean phase 1 programs a hypervisor or a cloud API.

## Namespaces, cgroups, IPsec, and LSMs

SPEC-018 is the contract. The agent is namespace-aware and cgroup-aware, records IPsec and XFRM changes, and reads the label of whichever LSM is already enforcing: SELinux, AppArmor, SMACK, TOMOYO, Yama, Landlock, lockdown, IMA, and BPF LSM. Those models stay in the state the administrator set. Our sandbox, when a profile asks for it, adds Landlock and a delegated cgroup v2 leaf on top of them. Public-key SSH and an operator-listed IPsec policy are safe patterns. A denial from SELinux or AppArmor is evidence for the assessment path.

## Plugins

Filters are shared objects loaded in configured order. The ABI is `core/plugins/abi/oob_filter.h`, version 1. Behavior is SPEC-005.

A filter that panics or returns repeated errors is unloaded. The pipeline continues. The failure is a finding-level fault (`plugin_fault`), not a license to kill the target that happened to be in hand.

## Threads

The probe thread, the pipeline, and the control acceptor are separate. Shared policy (mode, lists, armed pids) is swapped or locked. Detectors MUST be safe to call on the single pipeline thread. Phase 1 does not call a filter concurrently.

## Where it runs

The same agent watches a standalone machine, a physical server, a virtual machine, and a cloud instance. The runtime class on each event says which of those the probe could see. Musl is a required userspace target so the daemon and `ebpf-oobctl` can run in Alpine images. The eBPF programs stay kernel-side. Release targets are `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, and `armv7-unknown-linux-gnueabihf`. The developer `cargo test` on a glibc host does not have to install the other targets. `testing/` proves a musl or foreign-arch build when that harness runs.

Userspace mode, for a machine whose kernel cannot load this project's eBPF programs, is `mode` `audit` or `notify`, `probe.enabled` false, and no `--arm-probe`. The replay pipeline, the gate, the logger, and the optional analyst still run. The daemon logs `arch` and `os` from the binary it is actually executing. That is the runtime check. It does not read a kernel version to decide whether to attach.

## Optional kernel Rust backend

Linux can compile some kernel code as Rust when that kernel was built with `CONFIG_RUST`. That is a build of a module against the kernel's own pinned toolchain. It is not a way to push this userspace crate into a running kernel.

The option is worth having for the deterministic fast path only, and only on kernels that actually enabled Rust. SPEC-017 is the contract. The default backend stays eBPF, which runs on a stock Linux 6.1+ kernel that has no Rust support. The assessment API, the pattern matcher, and CVE reports stay in userspace either way.

## Host package boundary

Implementers MUST NOT install distro packages, MUST NOT edit `/etc` except a file this project owns after the operator asked, and MUST NOT delete files outside the work tree. BPF load and process signals follow DR-003 seatbelts.
