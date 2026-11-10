# ebpf-oob

Out-of-band activity detection. Targets keep running. A userspace pipeline reads a stream of what they did and decides whether to record, alert, suspend, or stop. Model inference is not on the syscall return path.

The local pipeline replays fixtures, matches patterns, and can notify the desktop. It does not attach eBPF and it does not signal processes. Copyright is Anton Afanasyeu. Co-authored by Grok 4.7. See [AUTHORS](AUTHORS).

## Read this first

- [docs/README.md](docs/README.md) — design records and specifications
- [docs/DR/DR-009-phases-and-questions.md](docs/DR/DR-009-phases-and-questions.md) — phase plan, assumptions, open questions
- [AGENTS.md](AGENTS.md) — rules for anyone changing the tree

The contract is [docs/README.md](docs/README.md). The license is MIT.

## Layout

| Path | Role |
| --- | --- |
| `core/` | Rust library `ebpf-oob-core` |
| `core/api/proto/` | Control-plane protobuf |
| `core/plugins/abi/` | C filter ABI |
| `core/os/` | Probe adapters. eBPF first. Optional Rust kernel module is SPEC-017 and is not in this crate. |
| `daemons/ebpf-oobd/` | Daemon. Replay, socket, metrics. No BPF and no signals |
| `clients/cli/` | `ebpf-oobctl` |
| `clients/tray/` | Python Plasma example |
| `i18n/` | JSON catalogs. English is required |
| `init/` | OpenRC and systemd templates |
| `proto/` | Control-plane crate |
| `configs/` | Schema, canonical example (`mode: audit`, probe off, assessment off), sample advisory |
| `mocks/` | Synthetic replay sequences |
| `docs/` | DRs and SPECs |
| `tests/` | Host unit, smoke, and end-to-end tests |
| `testing/` | Other-node harness. Phase 0 script exits 2 and contacts nothing |
| `third-party/` | Submodule slot |

## Build

CMake with Ninja is the build. The Makefile calls it. Generated units stay in `build/init/` and are not installed.

```sh
make test
```

That builds the workspace, runs `cargo test`, runs `tests/`, and runs the local harness. A bare `ebpf-oobd` exits 2. Remote harness targets exit 2.

## Current behavior

Default posture, once a later phase actually runs, is audit. The pattern matcher flags suspicious sequences and can ask an asynchronous analyst about them. The analyst's reply is a report. It does not stop the process unless a later mode and `--arm-control` say so. Kill still requires a deterministic rule at confidence 1.0, mode `enforce` or `strict`, and that flag. The kernel path is eBPF. A Rust kernel module is an optional later backend and only on a kernel built with `CONFIG_RUST`.
