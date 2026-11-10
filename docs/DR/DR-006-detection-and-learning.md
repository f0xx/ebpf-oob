# DR-006 — Detection and learning

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Date | 2026-11-10 |

## Detector port

A detector consumes annotated events and emits findings. The first detector is an in-tree sequence matcher. A model is a later implementation of the same port. The gate treats `FindingSource::Model` differently from `FindingSource::Rule`. Plugins are a third source and cannot emit core reason codes.

The pipeline MUST NOT block the probe thread on a detector.

## Sequence matcher

The canonical pattern `anon_exec_after_ptrace` is `ptrace`, then `memfd_create`, then `execve`, same pid, within 2000 ms, severity `high`, recommendation `suspend`, reason code `1001`. The synthetic fixture is `mocks/sequences/ptrace_memfd_exec.json`.

Correlation `pid_or_child` is a schema value for later. A loader that cannot implement it MUST reject the config. It MUST NOT treat it as `pid`.

## What eBPF is not asked to prove

Instruction mismatch, classic buffer overflows, and undefined behavior inside a process are not syscall patterns. The event kinds `crash`, `oom`, and `external` exist so a later feed can inject them. Phase 1 does not invent those events from the ring buffer. `mprotect` is a real syscall event and MAY be used by a pattern. Presence of `mprotect` is not by itself a finding.

`ld_preload` is derived at `execve` when `LD_PRELOAD` or `LD_AUDIT` is set in the environment. Derivation is detection. The agent does not strip the variable unless a later sandbox profile says so.

No inference runtime is linked in the first implementation phases. The pattern matcher is the detector those phases run. An inference runtime is a required later adapter on the assessment port in SPEC-015. The port is part of the design now so a model can be attached without putting it on the syscall path. The crate is chosen in the phase that implements the adapter, not before.

## Assessment

Suspicious pattern hits and, later, metric thresholds are published to the assessment API. The publisher does not wait. A reply names a class (`suspicious`, `malware`, `destabilizing`, `remote_root`, `suspicious_shell`, `resource_abuse`, or `other`) and the evidence it actually has: application, syscall, and only if a probe stored them for an open case, a memory note and registers. The reply becomes a finding and, for the classes SPEC-015 lists, a local advisory with lab steps to reproduce. Server-owning behavior, including webshell-style execution of the kind the operator called php2shell, is in scope for that advisory even when no CVE id exists yet. The advisory is not submitted anywhere, and writing it does not signal the process.

## Safe SSH

Public-key authentication to the protected `sshd` is a safe pattern. It is not sandboxed and it is not a finding. Work done after that login is still observed, and a later malware or remote-root pattern still applies. SPEC-009 states the rule.

## Learning

- Online weight updates are forbidden.
- When `learning.store_feedback` is true (the default), an operator resume is stored in the lookup database: time, pid, finding ids, and the fact of the resume. The row is a label for offline use.
- A model file, when one exists, MUST be a signed bundle loaded at start or by an admin action. Telemetry MUST NOT mutate it. The signature is from the operator's host key or a key the operator pinned for that bundle, not from an external CA.
