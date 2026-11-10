# SPEC-001 — Engineering

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-001, DR-002, DR-007, DR-009 |

## Toolchain

- Rust edition 2021. `rust-version` is 1.85. The workspace is verified with the host `rustc` and `cargo`.
- `unsafe_code` is forbidden at the workspace lint. A later phase that needs FFI MUST narrow the exception to the smallest module, with a `SAFETY` comment, and MUST change this sentence in the same change.
- The top-level build is CMake with the Ninja generator. `Makefile` only calls that. Cargo builds the Rust workspace. CMake writes OpenRC and systemd units into the build directory and does not copy them to `/etc`.
- Cargo dependencies in use: `serde`, `serde_json`, `prost`, `rusqlite` (system SQLite), `aes-gcm`, `argon2`, `rand`, `socket2`. Prometheus text is written by the daemon. A metrics crate is not used.
- The BPF loader crate is chosen in phase 1b. It MUST build with the existing Rust toolchain. If it needs a new distro package or a C toolchain that is not already installed, stop and ask. Do not install it.
- The optional kernel module in SPEC-017 is not part of this workspace build. It uses the rustc pinned by the target kernel. Do not install a kernel tree or turn on `CONFIG_RUST` on the developer machine unless the operator asked.

## Layout

The tree in DR-002 is the layout. New top-level directories need a DR edit. In-tree filters, when they exist, live under `core/plugins/<name>/` as separate crates and still export the C ABI.

`tests/` holds host unit, smoke, and end-to-end tests. `testing/` holds the other-node harness from SPEC-016.

## Host safety

- Do not install distro packages.
- Do not create, edit, or delete files under `/etc` unless the operator asked and the path belongs to this project.
- Do not delete files outside the work tree.
- Do not load BPF, attach LSM, install seccomp on another process, load a kernel module, or send a signal to another process from phase 0 or from a test that uses the default example config.
- Tests MUST use the replay fixture or an in-process fake probe. A test that needs `--arm-probe` is an explicit, documented exception and is not the default `cargo test`.

## Change control

A behavior change updates the DR, then the SPEC, then the code, then the tests in SPEC-014 for that behavior. Vocabulary spellings live in `ebpf-oob-core`. Specs that name a spelling must use the `as_str()` value.

## Crates and the example client

| Package | Binary or lib | Behavior |
| --- | --- | --- |
| `ebpf-oob-core` | lib | Vocabulary, gate, matcher, config, corpus, encrypted lookup, replay |
| `ebpf-oob-proto` | lib | Control-plane protobuf and frame codec |
| `ebpf-oobd` | `ebpf-oobd` | `--oneshot` and `--serve-once` replay. No BPF. No signals |
| `ebpf-oobctl` | `ebpf-oobctl` | `status`, `watch`, and `resume` on the local socket |
| `clients/tray` | Python | Plasma example: tray menu, settings demo, D-Bus notifications |

A bare `ebpf-oobd` exits 2. `--arm-probe` is parsed and does not load a BPF program. `--arm-control` is rejected. Operator lines go to stderr. The process locale for those lines follows SPEC-021.
