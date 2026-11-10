# Kubernetes node

A small lab cluster: one daemon pod and, later, a second pod that replays a fixture. Manifests are applied only to a cluster named in a private inventory.

Phase 0 has no manifests. `cargo test` must not call `kubectl`.
