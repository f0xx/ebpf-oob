# CI image. It runs the workspace tests. It does not attach eBPF and it does not
# contact another machine. The tray tests need a desktop and stay on a workstation.
FROM rust:1.85-bookworm
WORKDIR /src
COPY . .
RUN cargo test --workspace -- --test-threads=8
