# SPEC-016 — Multi-node testing harness

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-007, DR-009, SPEC-001 |

## Two directories

| Path | What runs there |
| --- | --- |
| `tests/` | Host unit tests, smoke tests, and end-to-end tests. `cargo test` on the developer machine. No other node is contacted. |
| `testing/` | Infrastructure for building, running, and testing on another node: a container, a small Kubernetes cluster, a machine reached by SSH, or a cloud instance. |

Crate tests stay beside the crates. `tests/` is not the place for Dockerfiles, manifests, or SSH wrappers.

## Layout

| Path | Purpose |
| --- | --- |
| `testing/nodes/example.yaml` | Inventory shape. No real hosts, keys, or tokens. |
| `testing/docker/` | Alpine image build for the musl daemon, and a later compose file for a two-node lab. |
| `testing/kubernetes/` | A small cluster manifest set. It is not applied to a cluster by `cargo test`. |
| `testing/ssh/` | How an SSH node is driven. Key authorization only. |
| `testing/scripts/run.sh` | Entry point. Phase 0 exits 2 and does not connect anywhere. |

## Nodes

A node kind is `docker`, `kubernetes`, `ssh`, or `cloud`. Each entry has a name and a kind. SSH entries name a user and a host. Cloud entries name a provider and an instance id. Secrets are not committed. The harness reads them from the environment or from a file outside the work tree that the operator points at.

The harness, once implemented:

1. Clones or copies this repo onto the node.
2. Builds the workspace for that node's libc. Alpine uses a musl target. A glibc VM uses the gnu target.
3. Runs `cargo test` on the node, or the phase's smoke command.
4. Tears down processes it started. It does not arm probes and it does not pass `--arm-control` unless the invocation names a lab node and the operator passed `--lab-arm`.

`testing/scripts/run.sh local` replays `tests/fixtures/notify.json` on this machine and exits 0 when the notice file contains a warning and an alarm. Any other argument, including ssh, container, and cloud, prints that the remote harness is closed and exits 2. The script does not install packages and does not contact another node.

## Musl

The Alpine docker node is the proof that `ebpf-oobd` and `ebpf-oobctl` link against musl. The image build uses the Rust toolchain inside the build container. It does not install a musl target on the developer host. The kernel inside that container is still whatever the host kernel is; eBPF attach tests remain the opt-in test in SPEC-014 and require Linux 6.1 or newer.

## Safety

The harness MUST refuse to run when the inventory is the example file. The operator passes a private inventory path. It MUST NOT rewrite the remote machine's `/etc` except a path the operator named for this project. It MUST NOT signal processes it did not start.
