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
- Programs trace the phase 1b kinds in SPEC-003. They copy identifiers and a small argument summary into the event. They do not store environment blocks, file contents, or socket payloads.
- An optional Rust kernel module is a different backend, specified in SPEC-017. Phase 1b does not build it and does not load it.
- The userspace drain is the probe thread from SPEC-002.
- Unload programs on shutdown and on `SIGINT` / `SIGTERM`.
- Failure to load after `--arm-probe`: exit 4. Do not fall through into a mode that signals.

`ld_preload`, LSM, and seccomp are not attached in phase 1b.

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
