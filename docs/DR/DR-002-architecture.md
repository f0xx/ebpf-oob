# DR-002 — Architecture

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Date | 2026-11-10 |

## Components

```text
target process
    │ syscalls (unblocked)
    ▼
kernel probe (eBPF ring buffer, later BPF LSM / seccomp)
    │ drop-on-overflow copy
    ▼
daemon
    ├─ probe thread (no detectors, no analyst)
    ├─ pipeline: normalize → filter chain → pattern matcher → policy gate
    ├─ assessment API: publish suspicious records, accept a later reply
    ├─ executor (the only signal path)
    ├─ report files
    ├─ control socket (enrolled clients)
    └─ status: syslog, Prometheus text, advisory files
```

In-tree pieces:

| Path | Role |
| --- | --- |
| `core/` | Rust library. Types, gate, pipeline, plugin host. No `fn main`. |
| `core/api/proto/` | Control-plane protobuf. |
| `core/plugins/abi/` | C ABI for filters. |
| `core/os/` | Platform probe adapters. Linux is the first one. |
| `daemons/ebpf-oobd/` | Process that loads config, starts the pipeline, serves clients. |
| `clients/` | `ebpf-oobctl` is the control client. `clients/tray` is the Python Plasma example. |
| `i18n/` | JSON catalogs. `en.json` is required. |
| `init/` | OpenRC and systemd templates. The build writes them under the build directory. |
| `proto/` | Generated control-plane crate. |
| `configs/` | Authoring schema and the canonical example. |
| `mocks/` | Replay fixtures. Synthetic only. |
| `tests/` | Host unit, smoke, and end-to-end tests. |
| `testing/` | Other-node harness: container, Kubernetes, SSH, cloud. SPEC-016. |
| `third-party/` | Submodules, if a later SPEC names one. Empty now. |

## Boundaries

- The core library MUST NOT know about GTK, Plasma, Grafana, or a phone UI.
- The daemon is the only long-running process in phase 1. Plugins are in-process `.so` objects, not separate services.
- Clients talk to the daemon. They do not talk to plugins and they do not load BPF.
- The assessment adapter is outside the syscall path. `none` is a valid adapter. The pipeline does not require it to be up.
- Peer exchange, when it exists, is a separate socket and a separate authenticator from the local control socket. Peers pin a host-generated public key.
- Storage is split by job. SPEC-019. Text rules and advisories are files. The hot pattern matcher uses a binary corpus. History and lookup use an encrypted database, SQLite by default.

## Pipeline ownership

The filter chain is core-mediated. The core calls each filter. Filters do not call each other and do not receive a function pointer that signals a process. Each filter may annotate an event and may fill a recommendation. After the chain, in-tree detectors run. The gate runs last.

## Languages

- Core, daemon, and `ebpf-oobctl`: Rust.
- Example tray: Python, Qt 6.
- Filter ABI: C, so a filter may be Rust, C, or C++ behind that ABI.
- Go, a mobile client, and extra storage drivers are allowed later, behind a SPEC, and only as clients or adapters. They are not a second core.
- Dependencies are Cargo crates named by a SPEC. Distro packages are not installed by an agent working on this tree. See SPEC-001.

## Configuration and compatibility

JSON, schema major `1`. Rules are in DR-005 and SPEC-008. Unknown root keys are kept for forward compatibility. Nested objects are strict so a misspelled protection field does not look like an empty protected set.
