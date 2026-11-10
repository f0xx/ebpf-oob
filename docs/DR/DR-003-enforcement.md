# DR-003 — Enforcement, latency, and determinism

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Date | 2026-11-10 |

## Two timescales

The syscall path stays deterministic and does not wait on an analyst. The AI path is an asynchronous consumer of suspicious events and metrics. The application keeps running, and a later userspace decision may still suspend or stop a process when a deterministic control says so.

An assessment that says "this looks suspicious" or "this matches a malware pattern" is a document. It names the application, the syscall, and, when a probe actually captured them, a memory note and register values. It does not stall the core, the sandbox, or the target. Those keep running unless a blacklist, a sandbox profile, or an armed policy gate restricts them.

## Three paths

**Application path.** The target runs at native speed. A missing or slow assessment changes nothing on this path.

**Deterministic path.** The kernel copies a structured event into a ring buffer that is allowed to drop. Rules and the policy gate run in userspace off that queue. They may recommend `none`, `suspend`, `kill`, or `deny`. A fast-path map, when phase 3 installs one, holds only decisions already computed: blacklist identity, sandbox profile, or a pid a previous gate decision armed. The map lookup does not call an analyst. The default carrier for that map is eBPF. An optional Rust kernel module (SPEC-017) may carry the same map on a kernel built with `CONFIG_RUST`. It enforces the map. It does not compute it.

**Assessment path.** A rule or a metric threshold marks an event as suspicious and publishes it on the assessment API (SPEC-015). The pipeline does not wait for the reply. An adapter may answer later with a class such as `suspicious`, `malware`, `destabilizing`, `remote_root`, `suspicious_shell`, or `resource_abuse`. The core stores that reply, emits a report, and, if the reply includes a recommendation, feeds that recommendation through the same policy gate as any other finding. Until the gate and the arm flags allow a signal, the reply has no effect on the process.

## What each mode may do

| Mode | Alerts to clients | `SIGSTOP` | `SIGKILL` | Pre-commit deny |
| --- | --- | --- | --- | --- |
| `audit` | no | no | no | no |
| `notify` | yes | no | no | no |
| `suspend` | yes | yes | no | no |
| `enforce` | yes | yes | yes | no |
| `strict` | yes | yes | yes | yes |

`audit` still writes syslog and metrics. It is not a silent mode.

## Determinism

- Rules may emit confidence `1.0`. An assessment whose source is `Model` MUST be clamped to `0.99` before thresholds.
- Default kill and deny floor is `1.0`. Default suspend floor is `0.95`.
- With those defaults, an assessment can recommend suspend and cannot kill or deny.
- The pattern matcher is the detector that runs in the first implementation phases. An inference runtime is a later adapter behind the assessment port, not a library linked in those phases.
- Lowering the kill floor below the model cap requires `thresholds.allow_model_kill: true`. The loader warns when that flag is set.
- The built-in sample pattern recommends `suspend`, not `kill`.
- Whitelist suppresses suspend, kill, and deny. Findings are still recorded.
- Blacklist matches are rule findings at confidence `1.0`, not model findings.

## Residual race

Until a map is updated, syscalls already in flight complete. That window is accepted. Sandbox profiles installed at `exec` of an opted-in target shrink it for that target. They do not depend on an assessment. This product MUST NOT describe an assessment as prevention.

## Fail direction

- Probe overload drops events and increments a counter. It does not block the target, and it does not start killing.
- A missed fast-path userspace helper, if one exists for argument inspection that BPF cannot express, fails open except for the syscall class a `strict` profile marked fail-closed.
- The helper is a policy lookup. It is not a model.
- Gate or executor fault: stop signaling, alert `internal_fault`, keep the process up.

## Operator seatbelts

Config is not enough to touch the kernel or to signal. `--arm-probe` arms observation. `--arm-control` arms signals and pre-commit denies. The example config ships with the probe disabled and mode `audit`.
