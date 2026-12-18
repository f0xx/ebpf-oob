# DR-009 — Phases, assumptions, questions

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Date | 2026-11-10 |

## Phases

| Phase | Delivers | Does not deliver |
| --- | --- | --- |
| 0 | Docs, schema, protobuf, C ABI, vocabulary crate, inert binaries, `testing/` layout | Sockets, probes, signals, config loader, kernel module |
| 1a | Config loader, pure policy gate, pattern matcher, text rules, binary corpus, encrypted SQLite lookup, replay probe, rule advisory file, control socket, `ebpf-oobctl`, metrics, JSON catalogs, the Python Plasma example tray, generated OpenRC and systemd units, structured logger, optional HTTP analyst, signed corpus updates, resident `--serve` | A kernel module. `linux-rust-lsm` and `confine` stay rejected. The analyst dials only when `assessment.enabled` is true. The example config stays audit with the probe and the analyst off |
| 1b–4 in this tree | Observe tracepoints behind `--arm-probe`, `SIGSTOP`/`SIGKILL`/`SIGCONT` behind `--arm-control`, TCP peer exchange, SMTP when email is fully configured | BPF LSM denies, seccomp on foreign processes, and an out-of-tree kernel module. Those can halt a host and stay off |
| 1b | Observe-only Linux eBPF ring buffer, namespace and cgroup stamps, LSM labels and host facts, behind `probe.enabled` and `--arm-probe`, on Linux 6.1+ | Signals, XFRM subscription, LSM policy writes, seccomp, kernel Rust |
| 1c | Assessment API with adapter `none` and the report writer for replies. Email backend. Optional notifier plugins. Inference runtime is still an empty adapter slot | A linked model, signals |
| 2 | `suspend` and `enforce`, `--arm-control`, `SIGSTOP` / `SIGKILL`, resume, rate limit | Pre-commit deny |
| 3 | `strict`, BPF LSM and seccomp maps, opt-in sandbox (Landlock and a delegated cgroup v2 leaf), `xfrm` and `lsm_denial` events, `ld_preload` derivation, runtime class | Peer network, kernel Rust module, rewriting the host LSM or IPsec configuration |
| 3b | Optional Rust kernel module from SPEC-017, only when that kernel has `CONFIG_RUST` | Replacing eBPF as the default |
| 4 | Peer exchange authenticated by host-generated keys | Tray, phone, an external CA |
| 5 | Mobile client on the same protocol, a tray resume affordance, the named inference runtime behind the assessment port, extra storage backends, non-Linux adapters | A second policy engine |

Exit criteria for each phase are in SPEC-014. A phase MUST NOT be skipped to reach a later one. Phase 3b is optional and does not block phase 4.

## Working assumptions

The operator accepted items 1–16 on 2026-11-10. Items 17–26 record later decisions. They stay binding until this list is edited.

1. Default and omitted mode is `audit`.
2. Linux is the only enforcement OS. The probe requires Linux 6.1 or newer. Kernels before 6.1, including 5.15, are unsupported.
3. An assessment never answers a syscall. Fast-path denies are map lookups.
4. Model confidence is capped at `0.99`. Default kill floor is `1.0`.
5. The sample pattern recommends suspend.
6. Unknown programs are not auto-sandboxed.
7. Online learning stays off. Feedback is a row in the lookup database.
8. Filters recommend. The core applies.
9. The control client is the CLI. The Python Plasma tray is an example notifier with a settings demo, an about box, and desktop notifications. It is not a second policy engine. A resume affordance on the tray waits.
10. Config is JSON schema 1. Rules and advisories are files. The pattern corpus is a binary file. Lookup is an encrypted database, SQLite by default. SPEC-019.
11. Local control requires a Unix socket and a token.
12. Metrics bind on loopback. Prometheus exposition is the default. TimescaleDB, remote write, and NoSQL are optional series sinks.
13. No distro packages are installed as part of implementation.
14. The license is MIT. Crates stay `publish = false` until a release asks otherwise.
15. Kernel attach and process control are double-gated by config and an arm flag.
16. Blacklist and whitelist identities may carry a path prefix, a SHA-256, or both.
17. Public-key SSH to the protected `sshd` is a safe pattern. Later syscalls in that session are still observed.
18. Peer identity is an Ed25519 key generated on this host by an operator command. Peers pin the public key. There is no external CA.
19. The pattern matcher is the deterministic detector. An HTTP analyst (Ollama or an OpenAI-compatible endpoint) may be configured. Its reply is a model finding and is still subject to the gate. No inference crate is linked into the daemon. The default adapter is `none`.
20. Assessment replies and advisory files do not themselves signal a process.
21. Userspace release targets include musl for `x86_64` and `aarch64`, proved in `testing/`, not by installing a musl target on the developer host.
22. Advisories are human-readable files. They are not submitted to a CVE program. `cve_id` stays null until an operator sets one.
23. The default kernel carrier is eBPF. A Rust kernel module is an optional backend for a kernel built with `CONFIG_RUST`, and it only enforces a map the daemon wrote.
24. `tests/` is host unit, smoke, and end-to-end. `testing/` is the other-node harness.
25. Namespaces, cgroup v2, XFRM, and the active LSM are observed and stacked with. The agent does not disable or reconfigure them. Safe IPsec prefixes work like public-key SSH.
26. Email is a required anomaly notifier and sends only when configured. Chat bots are optional notifier plugins.

## Resolved

Nothing blocks phase 0 or phase 1a. The license is MIT. The kernel floor is 6.1+. Peer trust is a host-generated key. The pattern matcher is sufficient until the assessment adapter gains a named inference runtime. Storage is the split in SPEC-019.

## Defaults on this record

The sample sequence plus `enforce` mode plus `--arm-control` is the kill path. It is not the default. Resume is the operator RPC. Learning is a feedback row, not a live weight update. Other operating systems and hypervisors are adapter boundaries. The analyst is the asynchronous assessment API. A Rust kernel module, when the kernel was built for it, is a carrier for the deterministic map and is not a place to run the analyst.
