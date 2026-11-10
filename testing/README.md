# Testing harness

This tree builds and runs the project on another node. It is not the host test suite. Host unit, smoke, and end-to-end tests stay in `tests/` and in the crates. The contract is `docs/SPEC/SPEC-016-testing-harness.md`.

| Path | Role |
| --- | --- |
| `nodes/example.yaml` | Inventory shape. Not a real fleet. The harness must refuse this file. |
| `docker/` | Alpine image for the musl userspace build. |
| `kubernetes/` | A small cluster manifest, applied only when an operator points at a lab cluster. |
| `ssh/` | Key-authenticated SSH to a lab machine. |
| `scripts/run.sh` | `local` replays on this machine. Any other argument exits 2 and does not connect. |

A node may be a container, a remote PC or laptop, a virtual machine, or a cloud instance. The daemon's kernel floor is still Linux 6.1 or newer. Public-key SSH is the only remote login this harness uses.
