# Docker node

Alpine image build for `ebpf-oobd` and `ebpf-oobctl` linked against musl. The build uses a toolchain inside the image. It does not install a musl target on the developer host.

No Dockerfile is committed in phase 0. Adding one is part of the harness implementation, and it must not be invoked by `cargo test`.
