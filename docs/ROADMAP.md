# Roadmap

Phase 1a is the local pipeline: config, policy gate, pattern matcher, replay, encrypted lookup, control socket, `ebpf-oobctl`, example tray, generated init units, structured logger, optional HTTP analyst, and signed corpus updates. It does not load eBPF and it does not signal a process.

## Done in this tree

- Policy gate with the SPEC-004 vectors. Model confidence stays at or below 0.99. The default kill floor is 1.0, so a model cannot kill.
- Two registered patterns, the `OOBPAT01` corpus, and AES-256-GCM columns in SQLite (file mode `0600`). SQLCipher is not linked.
- Replay fixtures, a seqpacket control socket, Prometheus text, English i18n catalog, and the Python Plasma tray.
- Logger: timestamp, severity, pid, tid, sink, optional color, optional syslog copy.
- HTTP analyst adapters `ollama`, `openai`, and `https`, default off, tested against a loopback server.
- Modelfiles for `ollama create`. Classifier base `qwen2.5:14b-instruct-q4_K_M`. Optional reviewer base `deepseek-r1:7b`.
- Signed `OOBUPD01` updates. Fetch runs only when `updates.enabled` is true.
- Advisory evidence maps onto a pattern only for a registered kind sequence.
- `make test-asan` and `make test-tsan`. CircleCI, Buildkite, and `testing/docker/Dockerfile` run `cargo test` only.
- `testing/scripts/sync.sh` for operator `rsync` and `scp`. `run.sh` still accepts only `local`.

## What you can run today

| Goal | How |
| --- | --- |
| Replay and tests on the development machine | `make test` |
| One-shot audit of a fixture | `ebpf-oobd --config … --oneshot` with probe disabled |
| Desktop notice | `mode: notify` and `testing/scripts/run.sh local` |
| Ask a local model | private config, `assessment.enabled` true, `ollama` adapter |
| Check a binary on an older or non-x86 machine | userspace mode in [basic-howto.md](basic-howto.md). No `--arm-probe` |
| Memory or data-race check | `make test-asan` or `make test-tsan` when nightly is installed |

## Not done

These are the next improvements. Do not start a later row before its phase exit in [DR-009](DR/DR-009-phases-and-questions.md).

1. **Resident daemon.** `--oneshot` and `--serve-once` return. A process that stays up until SIGTERM, with the control socket still open, is still to be built.
2. **Live probe (phase 1b).** The eBPF observe program, attach, and unload. Default `cargo test` must keep skipping it. Floor remains Linux 6.1. `--arm-probe` must stay a no-op until that SPEC is implemented.
3. **Analyst worker.** The HTTP call runs inside the oneshot job, after the rule match, and it does not sit on a syscall return. A separate queue, with a recorded timeout that cannot change the rule decision, is the phase 1c shape. The `process` adapter is still rejected.
4. **Enforcement (phase 2).** Signals, suspend, and resume of a process the test itself spawned. No signal to pid 1. `--arm-control` stays rejected until that work.
5. **Email (SPEC-020).** `email.enabled: true` is still a load error. Send only when the operator configured a real transport.
6. **Page-level SQLCipher.** Columns are encrypted. A SQLCipher build is not in the tree.
7. **Foreign targets on the developer host.** `armv7-unknown-linux-gnueabihf` and the musl targets are specified. They are not installed by `make test`. The Alpine musl image is not the committed Dockerfile; that file is the glibc CI test.
8. **Remote harness.** `run.sh` exits 2 for anything except `local`. Inventory files with real hosts stay outside the tree. `sync.sh` is copy only.
9. **Tray resume.** The example tray shows status. Resume of a confined process stays with phase 2.
10. **Richer CVE mapping.** Only the two registered sequences become patterns. New sequences need a DR, a SPEC-003 reason code, a fixture, and no exploit text.
11. **Update publisher.** Verification and fetch exist. A signed publisher pipeline, key ceremony, and CDN layout are operator work and are not in this repository.
12. **Kernel Rust backend.** Optional, off, and rejected at config load (`linux-rust-lsm`).

## How to improve the project

- Keep the analyst off in the example and in `make test`. Point a private config at a loopback or an operator-run Ollama only when you mean to.
- Prefer the Qwen instruct classifier over a reasoning model for the live adapter. Use the reviewer Modelfile when you want a second JSON opinion.
- Run address and thread sanitizers on changes to the matcher, the encrypted store, the socket, and the update parser. They are nightly and slow; leave them out of the default test.
- Add a musl job beside the current glibc CI job when an Alpine image is written. Do not install the musl target on the developer host to get there.
- Cross-build the three triples in the howto and run the userspace binary on the matching machine. That checks ABI. It does not test eBPF.
- When a CVE write-up matches a registered sequence, feed the evidence kinds through the existing mapper. When it does not match, add the pattern in a spec change instead of inventing a detector in the loader.
- Sign corpus blobs with a key that is not in the git tree. Ship the public key in the operator's config.
