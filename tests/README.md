# Tests

Host-local tests. Crate tests live next to the crates. This directory runs the replay, the tray formatter, the catalogs, and the generated init scripts.

`cargo test` and `python3 -m unittest discover tests` must not attach eBPF, load a kernel module, signal a process they did not create, or contact another machine.

Other-node infrastructure stays in `testing/`. `scripts/run.sh local` is the on-host replay. Any other argument exits 2.
