# OS adapters

| Directory | When |
| --- | --- |
| `linux/` | Phase 1b observe-only eBPF, phase 3 fast path. SPEC-010. Empty until that phase. |
| `posix/` | Shared path and identity helpers if a later port needs them. Empty until a SPEC says so. |

The optional Rust kernel module (SPEC-017) is built inside a kernel tree, not from this crate. The library must compile on a non-Linux host by refusing `--arm-probe`, not by emulating BPF.
