# SPEC-007 — Daemon

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-001, DR-003, DR-008, DR-009 |

## Binary

`ebpf-oobd` from `daemons/ebpf-oobd`.

## Commands

`--version` / `-V` and `--help` / `-h` exit 0. A bare invocation exits 2.

| Argument | Effect |
| --- | --- |
| `--config PATH` | Read that file. Group or world writable files exit 3. |
| `--replay PATH` | Feed a SPEC-009 fixture. This does not attach BPF. |
| `--oneshot` | Run the pipeline once, write state, and exit 0. |
| `--serve-once` | Same, then bind the seqpacket socket and serve one client. |
| `--state-dir PATH` | Override the state directory for this run. |
| `--notify-out PATH` | Write the notice JSON the tray reads. |
| `--i18n DIR` | Catalog directory. SPEC-021. |
| `--serve` | Stay up until SIGINT or SIGTERM. Does not require `--replay`. |
| `--keygen` | Write `identity.key` in the state directory and print the public key. Refuses to replace an existing key. |
| `--arm-probe` | With `probe.enabled` and backend `linux-ebpf`, attach the observe tracepoints. Failure exits 4. |
| `--arm-control` | Allow `SIGSTOP` and `SIGKILL` when the gate returns them. Pid 1, the daemon, and the protect list are never signaled. |

`--oneshot` and `--serve-once` both require `--config` and `--replay`. The process does not stay running after the replay, and it does not signal.

## Later phases

Phase 1b changes `--arm-probe` from "accepted, no BPF program" to "attach when `probe.enabled` is true". Phase 2 changes `--arm-control` from rejected to "allow `SIGSTOP` and `SIGKILL`". Missing `--arm-probe` with `probe.enabled: true` means log that the probe is not armed and continue. It is not a start failure. Phase 1a rejects `suspend`, `enforce`, and `strict` at load with exit 3. Phase 1b keeps that rejection.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Requested short command succeeded, or a later clean shutdown |
| 2 | Usage |
| 3 | Config rejected |
| 4 | Probe required and unavailable, and the operator passed `--arm-probe` with `probe.required` (that key is not in schema 1; until it exists, probe failure with `--arm-probe` exits 4) |
| 5 | Control socket failed |
| 6 | Internal fault during startup |

Startup config failure exits 3 before a socket is opened. A fault after the socket is up is exit 6 after closing the socket. It is not a signal to other pids.

## Startup order

`--oneshot` and `--serve-once`:

1. Parse arguments.
2. Load and validate config (SPEC-008). Exit 3 before any socket.
3. Write operator lines to stderr when `log.syslog` is set. This phase does not call `openlog`.
4. Load the replay file. Do not arm Linux BPF, including when `--arm-probe` is present.
5. Rebuild the corpus, run the matcher and the gate, write the encrypted lookup and any high-severity advisory.
6. Write metrics text and the notice JSON.
7. `--serve-once` only: bind the seqpacket socket, bind metrics if enabled, accept one client, unlink the socket, exit 0.

Neither command stays running, and neither sends a signal. A process that waits for `SIGTERM` arrives with the live probe. `SIGHUP` does not reload config.

## Socket path

`control.socket` empty or omitted:

- uid 0: `/run/ebpf-oob/control.sock`
- otherwise: `$XDG_RUNTIME_DIR/ebpf-oob/control.sock`

If `XDG_RUNTIME_DIR` is unset for a non-root daemon, exit 5.

## Privilege

Phase 1b SHOULD use `CAP_BPF` and `CAP_PERFMON` where the kernel allows the ring buffer with those capabilities, and SHOULD drop extra capability after load. Phase 2 adds `CAP_KILL` for signals. The daemon MUST NOT be installed setuid. Exact capability bounding is part of the phase 1b change, not phase 0.

## Self protection

The daemon records its pid and the pids of children it spawned. Those pids are protected for the life of the process. Pid 1 is protected. Kernel threads are protected. A kernel thread is a task with no userspace mm, or any task the implementation cannot prove is a normal user thread and whose parent chain reaches pid 2. When unsure, treat it as protected.
