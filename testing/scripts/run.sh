#!/bin/sh
# Local replay. Remote, ssh, container, and cloud targets stay closed. SPEC-016.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
mode=${1:-local}
case "$mode" in
  local)
    bin="$root/target/debug/ebpf-oobd"
    if [ ! -x "$bin" ]; then
      echo "ebpf-oob testing harness: local binary is not built" >&2
      exit 2
    fi
    state=$(mktemp -d)
    trap 'rm -rf "$state"' EXIT
    "$bin" --config "$root/tests/fixtures/notify.json" \
      --replay "$root/mocks/sequences/ptrace_memfd_exec.json" \
      --oneshot \
      --state-dir "$state" \
      --notify-out "$state/notifications.json"
    grep -q severity.warning "$state/notifications.json"
    grep -q severity.alarm "$state/notifications.json"
    ;;
  *)
    echo "ebpf-oob testing harness: remote, ssh, container, and cloud runs stay closed on this machine" >&2
    exit 2
    ;;
esac
