# SSH node

The harness may clone this repo onto a lab machine and build it there. Login is public-key SSH only. The script does not invent a password login and does not disable the remote `sshd`.

The phase 0 entry point does not open a connection. A later implementation reads the host from a private inventory, not from `nodes/example.yaml`.
