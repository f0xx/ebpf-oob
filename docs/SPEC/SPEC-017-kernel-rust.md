# SPEC-017 — Optional kernel Rust backend

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-003, DR-007 |

## Decision

An optional Rust kernel module makes sense for one job: enforce a policy map the daemon already computed, and export the same events the userspace pipeline already consumes. It does not make sense for the analyst, the report writer, the control socket, or the pattern matcher. Those stay in the daemon. A model inside the kernel would be able to stall a syscall and would be able to take the machine down with a fault. That violates DR-003.

The feature the kernel provides is a Rust build of kernel code (`CONFIG_RUST`), using the rustc version that kernel was built with. The userspace crate `ebpf-oob-core` is not linked into the kernel. Shared material, if any, is a `no_std` description of the map record, copied on purpose in the phase that builds the module. There is no runtime injection of code into a live kernel image.

Many 6.x distribution kernels ship with `CONFIG_RUST` unset. The product MUST keep working on those kernels through the eBPF backend. `probe.backend` defaults to `linux-ebpf`. `linux-rust-lsm` is opt-in.

## When it may load

All of the following are required:

- Linux 6.1 or newer, same floor as SPEC-010.
- `/boot/config-$(uname -r)` or the equivalent running config shows `CONFIG_RUST=y`. If it does not, the daemon logs that and exits 4 when this backend was requested with `--arm-probe`. It does not try to enable Rust in the running kernel.
- `probe.enabled` is true, `probe.backend` is `linux-rust-lsm`, and argv contains `--arm-probe`.
- The operator loads the module. The daemon does not call `init_module` and does not hold `CAP_SYS_MODULE`. After the module is present, the daemon opens its control node.

Phase 1a rejects this backend at config load (SPEC-008). Nothing in phase 0 builds or loads a module.

## What the module contains

- Hooks that read a decision map: blacklist identity, sandbox profile, armed pid, mode ceiling.
- An event export of the SPEC-003 kinds, drop-on-overflow, same as the ring buffer rule.
- A backstop that refuses a map entry naming pid 1, a kernel thread, or the daemon's own pid, even if userspace wrote one.
- A backstop that ignores `suspend`, `kill`, and `deny` entries when the map's mode is `audit` or `notify`.

The module does not parse JSON, speak protobuf, open a TCP socket, or allocate a report.

## ACL

The control node is mode `0600` and owned by root. The only successful writer is a process whose uid matches the uid recorded at the daemon's first open, or a process that holds `CAP_MAC_ADMIN`. Every other opener gets `EPERM`.

A write replaces a generation of the map. The module checks the generation is newer, the mode is a known spelling, and the protected-pid rule above holds. A failed check leaves the previous generation in place.

If the daemon's file descriptor closes, the module drops every `suspend`, `kill`, and `deny` entry and keeps exporting events. Enforcement falls back to audit. It does not keep killing from a stale map.

Pre-commit deny from this module still requires mode `strict` and `--arm-control` in the map the daemon installed. The hook returns allow when those are absent.

## Build

The module is built only inside a kernel tree the operator points at, with that tree's Rust toolchain. `cargo test` does not build it. `testing/` does not load it unless the inventory node is marked `lab-arm` and the operator passed `--lab-arm`. Installing a kernel tree or `CONFIG_RUST` on the developer machine is a question to the operator, not a step an agent takes on its own.
