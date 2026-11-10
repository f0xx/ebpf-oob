# SPEC-014 — Verification

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-009, and the SPEC each test locks |

## Phase 0 (this tree)

`cargo test` MUST pass. It covers:

- schema, ABI, and entry-symbol constants
- kill floor strictly above the model cap
- reason codes and allow-reason mapping
- event, action, mode, runtime, and severity round-trips
- event and finding rejection
- assessment class spellings and reason codes 1101–1107
- the C header contains each `name = code` marker the Rust enums emit
- `ebpf-oobd` and `ebpf-oobctl` exit 0 on `--version` and 2 on a bare invocation

Also required, outside Cargo:

- `protoc` accepts `core/api/proto/oob/v1/control.proto`
- the C header compiles as C
- the example config, the unknown-root fixture, the replay fixture, and the example advisory are valid JSON

Not required in phase 0: a live kernel, a socket, a packet, a signal, a container, or a remote node. `testing/scripts/run.sh` with any argument other than `local` exits 2.

## Phase 1a

Add tests that:

- load `configs/ebpf-oob.example.json` and a temp copy of `configs/fixtures/unknown-root.json`
- reject a bad `mode`, a bad nested key, `schema: 2`, `learning.online: true`, `pid_or_child`, a non-loopback listen address, and `kill_min_confidence: 0.5` without `allow_model_kill`
- execute every row of the SPEC-004 table
- replay `mocks/sequences/ptrace_memfd_exec.json` and assert the SPEC-009 finding and the audit decision
- perform Hello success and Hello failure on a socketpair or a temp directory socket, including a wrong token and a non-hello first frame
- assert phase 1a refuses `--arm-probe` behavior that would call `bpf` (the flag may be parsed, and the Linux backend MUST NOT be invoked)
- assert mode `enforce` is rejected with exit 3
- assert `probe.backend` `linux-rust-lsm` is rejected with exit 3
- write an advisory for the sample pattern and check the required report fields
- round-trip an encrypted lookup payload and show the plaintext marker is absent from the database file
- accept a Hello on a temp seqpacket socket, reject a wrong token, and reject a non-hello first frame
- from `tests/fixtures/notify.json`, emit `severity.warning` then `severity.alarm` and show both through the tray formatter
- generate an OpenRC script and a systemd unit without installing either
- format a log line with a timestamp, a severity, a pid, and a tid
- parse an Ollama chat body and an OpenAI chat body, and complete one assessment against a loopback HTTP server
- reject an enabled analyst that has no endpoint
- reject a signed update whose payload was changed, and accept the same blob before the change
- turn advisory evidence into a pattern only for a registered kind sequence

## Phase 1b

Add an integration test that is skipped unless the operator exports `EBPF_OOB_ARM_PROBE=1` and the process has the needed capability. Default `cargo test` MUST skip it. The test attaches the observe program, runs a harmless local `execve` of `/bin/true` or equivalent, sees an event, and unloads. The event's namespace and cgroup fields are either filled or explicitly zero. The test does not write an LSM switch and does not change XFRM state. It MUST NOT enable `--arm-control`. The kernel must be 6.1 or newer. The test MUST NOT load the Rust kernel module.

## Phase 1c

The assessment queue accepts a pattern finding and records an adapter timeout as "no reply" without changing the control decision. A fixture reply with class `malware` produces an advisory and a model finding that `decide` still subjects to the mode ceiling.

## Phase 2

Add tests that the executor sends no signal without `--arm-control`, sends no signal to pid 1 even with the flag, and that resume continues only a pid the test double recorded as stopped. Rate-limit vectors from SPEC-004 stay unit tests. A process-level test uses a child the test itself spawned, never a system service.

## Later phases

Each later SPEC names its tests in the change that implements it. A mock remains the default. Live BPF, live signals, and the Rust kernel module stay opt-in. The module's test is skipped unless `EBPF_OOB_ARM_RUST_LSM=1` and the running kernel shows `CONFIG_RUST=y`.

Host `cargo test` and anything under `tests/` MUST NOT contact another node. Scripts under `testing/` are the only place that clones, builds, or runs on Docker, Kubernetes, SSH, or a cloud instance, and only against an inventory that is not the committed example.

## Mocks

`mocks/README.md` describes the fixture rules. New detectors add a synthetic sequence beside the matcher test. Do not record host traffic into `mocks/` without saying so in the SPEC.
