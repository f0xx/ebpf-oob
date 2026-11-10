# Agent notes

Read [docs/README.md](docs/README.md) before changing behavior. Those records are the contract. The license is MIT.

## Order of work

1. Edit the design record if the requirement changed.
2. Edit the specification that traces to it.
3. Implement that specification.
4. Add or update the tests named in SPEC-014.

Do not implement a later phase ahead of the phase exit criteria. The local phase 1a path is in the tree: config, gate, matcher, replay, encrypted lookup, local socket, CLI, example tray, logger, optional HTTP analyst, signed corpus updates. It still does not load BPF and does not signal. The example config leaves the analyst off.

## Host

- Do not install distro packages. Ask first if a crate needs a system toolchain that is not already present.
- Do not edit `/etc` unless the operator asked and the file belongs to this project.
- Do not delete files outside this work tree.
- Do not load BPF, attach an LSM, install seccomp on another process, or signal another process unless the current phase's SPEC says so and the arm flags in DR-003 are part of that work.
- `cargo test` and anything under `tests/` must stay on this machine: no kernel attachment, no kernel module, no signals to processes the test did not spawn, no SSH, no container runtime.
- `testing/` is the only tree that may talk to another node, and only when SPEC-016 says that target is open. `testing/scripts/run.sh local` replays on this machine. Any other argument exits 2. `testing/scripts/sync.sh` is an operator copy tool. Do not run it unless the operator named the destination in the current request. Do not pass `--delete`. Do not disable SSH host-key checks.

## Code

- Core and daemon stay Rust. Filters use the C ABI in `core/plugins/abi/oob_filter.h`.
- `unsafe` is forbidden until a SPEC names the module that needs it.
- New protocol fields, reason codes, and event kinds update SPEC-003 (and the protobuf or the C header when those carry the value) in the same change.
- The example config stays `mode: audit` with the probe disabled and the analyst disabled.

## Assumptions

Working assumptions are listed in [docs/DR/DR-009-phases-and-questions.md](docs/DR/DR-009-phases-and-questions.md). Do not silently reverse them. In particular: the probe floor is Linux 6.1, models do not meet the default kill floor, the analyst is asynchronous, online learning stays off, unknown programs are not auto-sandboxed, and the kernel Rust backend is optional and off.
