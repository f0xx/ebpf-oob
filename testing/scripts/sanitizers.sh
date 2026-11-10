#!/bin/sh
# Nightly sanitizers for the core tests. Address and thread cannot run together.
# rustc has no separate undefined-behavior sanitizer; address covers a subset.
# Usage: sanitizers.sh address|thread|leak
set -eu
mode=${1:-address}
case "$mode" in
  address|thread|leak) ;;
  *) echo "sanitizer must be address, thread, or leak" >&2; exit 2 ;;
esac
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
cd "$root"
# The host rustc is stable. Sanitizers need the nightly binaries on PATH.
nightly=$(dirname "$(rustup which --toolchain nightly rustc)")
export PATH="$nightly:$PATH"
# Target rustflags so host build scripts and proc macros stay unsanitized.
# A separate target directory keeps address and thread builds from linking together.
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-Zsanitizer=$mode"
export CARGO_TARGET_DIR="$root/target/sanitizer-$mode"
# rustdoc does not receive the target sanitizer flag, so doctests are omitted.
# The core crate has no doctests that assert behavior.
exec cargo test -p ebpf-oob-core --lib --tests -Zbuild-std --target x86_64-unknown-linux-gnu -- --test-threads=1
