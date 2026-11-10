# Plugins

`abi/oob_filter.h` is ABI version 1. Semantics are `docs/SPEC/SPEC-005-plugins.md`.

The core calls filters in order. A filter returns a recommendation. It does not receive a callback that stops a process. No in-tree filter is built in phase 0. `require_signature` defaults to true.
