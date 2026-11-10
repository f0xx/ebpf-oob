# DR-001 — Product and safety

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Date | 2026-11-10 |

## Problem

Run applications at native speed and, beside that path, detect behavior that looks like malware or spyware. Notify a trusted operator. Optionally suspend or stop the process when policy says so. Do this without making a model inference part of the syscall return path, and without a false positive taking down the host. This record fixes the safety rules. DR-009 fixes what is in which phase. The license is MIT.

## Users

- A local operator who can edit config and hold a client token.
- A later desktop operator who resumes a process the agent suspended.
- A later peer operator who exchanges signed lists. Peers are not trusted just because they are reachable.

## Product obligations

- The agent MUST observe target behavior out of band. The target keeps running while a detector thinks.
- The agent MUST be able to tell the operator what it would have done, before it is allowed to signal processes.
- The agent MUST support a whitelist of applications that are not sandboxed and are not signaled.
- The agent MUST support a blacklist that is applied deterministically, without a model.
- The agent MUST keep an audit trail of findings and of every process-control decision.
- A human operator MUST be able to continue a process this agent stopped, through an enrolled client.
- The agent MUST watch a standalone machine, a physical server, a virtual machine, and a cloud instance with the same core.
- The agent MUST treat public-key SSH as safe (SPEC-009) and MUST still report later behavior in that session that matches a malware or remote-root pattern.
- The agent MUST write a local advisory, including steps to reproduce in the lab, when a rule or an assessment reports server-owning behavior. The advisory exists before a CVE id does. Writing it MUST NOT signal the process and MUST NOT submit the file anywhere.

## Safety invariants

These hold in every phase that has the relevant code. Phase 0 has no probe and no signal path.

1. The default mode is `audit`. Omitted mode is `audit`.
2. The agent MUST NOT signal a protected process. The protected set always includes pid 1, kernel threads, and the agent's own process tree. Config can add identities. It cannot remove those three.
3. Model inference MUST NOT run on a path that decides whether a syscall returns. An assessment reply arrives later, on the pipeline thread, and still passes the policy gate.
4. Filters and detectors recommend. Only the policy gate and the executor apply process control. An assessment is not a fifth way around the gate. The executor MUST re-check protection and self-pid before any signal.
5. A client without a valid enrollment MUST be rejected before it receives a subscription.
6. A remote list or model MUST NOT become active unless a configured trust anchor verifies it.
7. Live training from telemetry is forbidden. `learning.online` MUST be false.
8. On an internal fault in the gate or the executor, the agent MUST stop signaling and keep logging. It MUST NOT widen kill behavior.
9. The agent MUST NOT modify host configuration outside its own config file, state directory, runtime socket directory, and cgroup it created for a sandbox it owns.
10. Suspend and kill MUST be rate-limited. Audit-mode findings MUST NOT consume that budget.
11. Kernel attachment requires `probe.enabled` and `--arm-probe`. Process signals require a permitting mode and `--arm-control`. Either gate missing means do not do that thing.
12. Factory metrics listen on loopback only.
13. The agent MUST NOT weaken another security model. It does not change SELinux, AppArmor, SMACK, TOMOYO, Yama, lockdown, IMA, cgroup delegation, or XFRM state. SPEC-018.

## Non-goals

- Blocking every syscall until a model returns.
- Claiming that syscall traces prove memory-safety bugs inside a process. Crash, sanitizer, and OOB feeds are external inputs the pipeline can carry. They are not implied by eBPF.
- Silent auto-containment of every unknown binary. Sandbox profiles are opt-in.
- A phone client or a peer protocol in the first implementation phases. The Plasma tray under `clients/tray` is an example notifier, not a second policy engine.
- Selecting an inference library before the assessment adapter exists and a phase names the crate.
