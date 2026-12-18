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

## Still off, on purpose

These stay off because turning them on can halt a host or lock out SSH. The code rejects them at load or does not attach them.

1. **BPF LSM deny and seccomp on processes the daemon did not spawn.** The lab kernels expose `capability` as the active LSM and were built without `CONFIG_FTRACE_SYSCALLS`. Observe kprobes and post-hoc signals are the live path.
2. **`linux-rust-lsm` and `sandbox.default_profile: confine`.** Loading an out-of-tree kernel module, or a landlock profile, is still a config error.
3. **Notifier `.so` plugins.** An empty `notifiers` list is the working configuration. A non-empty list is still rejected.
4. **Page-level SQLCipher.** Rows are encrypted with AES-256-GCM. A SQLCipher library is not linked.
5. **The `process` assessment adapter.** Ollama and OpenAI-compatible HTTP are the live adapters.
6. **UDP and SSH peer transports.** TCP with pinned Ed25519 keys is the live exchange.

## Now in the tree

`--serve` stays up until SIGTERM. `--arm-probe` attaches the observe kprobes, or the audit syscall channel when the kernel has no kprobes. `--arm-control` may `SIGSTOP` or `SIGKILL` after the gate, and never signals pid 1. `ebpf-oobctl resume` sends `SIGCONT` for a pid this daemon stopped. Peers exchange an encrypted payload. After a pattern finding, an enabled analyst is asked on another thread and its summary is logged; that reply does not signal. Email sends when `email.enabled` is true and the credential file is mode `0600`. The example config stays audit, probe off, analyst off.

## How to improve the project

- Keep the analyst off in the example and in `make test`. Point a private config at a loopback or an operator-run Ollama only when you mean to.
- Prefer the Qwen instruct classifier over a reasoning model for the live adapter. Use the reviewer Modelfile when you want a second JSON opinion.
- Run address and thread sanitizers on changes to the matcher, the encrypted store, the socket, and the update parser. They are nightly and slow; leave them out of the default test.
- Add a musl job beside the current glibc CI job when an Alpine image is written. Do not install the musl target on the developer host to get there.
- Cross-build the three triples in the howto and run the userspace binary on the matching machine. That checks ABI. It does not test eBPF.
- When a CVE write-up matches a registered sequence, feed the evidence kinds through the existing mapper. When it does not match, add the pattern in a spec change instead of inventing a detector in the loader.
- Sign corpus blobs with a key that is not in the git tree. Ship the public key in the operator's config.
