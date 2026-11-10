#!/bin/sh
# Copy the work tree or one binary. Does not install packages, does not use sudo,
# and does not delete remote files.
# Usage:
#   sync.sh push  user@host [remote_root]
#   sync.sh pull  user@host [remote_root]
#   sync.sh binary user@host path/to/binary [remote_root]
# remote_root defaults to this checkout's absolute path.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
mode=${1:?push, pull, or binary}
dest=${2:?user@host}
remote_root=${3:-$root}
if [ "$mode" = "binary" ]; then
  file=${3:?path to the binary}
  remote_root=${4:-$root}
  scp "$root/$file" "$dest:$remote_root/$file"
  exit 0
fi
case "$mode" in
  push) rsync -a --exclude target --exclude build --exclude .git "$root/" "$dest:$remote_root/" ;;
  pull) rsync -a --exclude target --exclude build --exclude .git "$dest:$remote_root/" "$root/" ;;
  *) echo "usage: sync.sh push|pull|binary user@host [remote_root]" >&2; exit 2 ;;
esac
