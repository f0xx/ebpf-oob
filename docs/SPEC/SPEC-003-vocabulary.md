# SPEC-003 — Vocabulary

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-003, DR-006 |

The Rust enums are canonical. This table is the cross-check. `core/tests/vocabulary.rs` locks the Rust discriminants to `core/plugins/abi/oob_filter.h`.

## Event kinds

| Code | `as_str` | Produced by phase |
| --- | --- | --- |
| 1 | `execve` | 1b ring buffer |
| 2 | `open` | 1b |
| 3 | `connect` | 1b |
| 4 | `ptrace` | 1b |
| 5 | `memfd_create` | 1b |
| 6 | `mmap` | 1b |
| 7 | `mprotect` | 1b |
| 8 | `setuid` | 1b |
| 9 | `exit` | 1b |
| 10 | `bpf` | 3 |
| 11 | `module_load` | 3 |
| 12 | `ld_preload` | 3, derived |
| 13 | `oom` | external feed, later |
| 14 | `crash` | external feed, later |
| 15 | `external` | plugins, later |
| 16 | `xfrm` | 3, IPsec and XFRM changes |
| 17 | `lsm_denial` | 3, a denial from an already active LSM |

Code 0 is not a kind. `comm` is 1..=16 bytes without NUL. `exe`, when set, is 1..=4096 bytes without NUL. Event id 0 is illegal. `pid` and `tid` are greater than zero. `ppid` may be zero. Namespace inodes and LSM labels are on the event; zeros and an empty label list mean unread. SPEC-018 defines them.

## Actions

| Code | `as_str` |
| --- | --- |
| 0 | `none` |
| 1 | `suspend` |
| 2 | `kill` |
| 3 | `deny` |

## Runtime class

`unknown` 0, `bare` 1 (physical machine, no container or hypervisor marker), `container` 2, `xen_dom0` 3, `xen_domu` 4, `other_hypervisor` 5, `virtual_machine` 6, `cloud` 7.

## Assessment classes

Spellings and reason codes live in `AssessmentClass`. A model finding created from a reply uses the class reason code. `suspicious` is 1101, `malware` 1102, `destabilizing` 1103, `remote_root` 1104, `suspicious_shell` 1105, `resource_abuse` 1106, `other` 1107. Behavior is SPEC-015.

## Reason codes

| Code | Name | Typical source |
| --- | --- | --- |
| 1 | `protected` | gate |
| 2 | `whitelisted` | gate |
| 3 | `rate_limited` | gate |
| 4 | `below_threshold` | gate |
| 5 | `below_ceiling` | gate |
| 6 | `no_recommendation` | gate |
| 7 | `probe_blind` | health |
| 8 | `plugin_fault` | plugin host |
| 9 | `config_rejected` | loader |
| 10 | `internal_fault` | daemon |
| 1001 | `anon_exec_after_ptrace` | rule |
| 1002 | `trace_then_memfd` | rule |
| 1101 | `suspicious` | assessment |
| 1102 | `malware` | assessment |
| 1103 | `destabilizing` | assessment |
| 1104 | `remote_root` | assessment |
| 1105 | `suspicious_shell` | assessment |
| 1106 | `resource_abuse` | assessment |
| 1107 | `other` | assessment |

Ranges: core `1..=999`, in-tree detectors `1000..=9999`, plugins `10000..`. `Finding::new` enforces the range for the finding's source.

## Modes and severities

Modes: `audit`, `notify`, `suspend`, `enforce`, `strict`.

Severities, low to high: `info`, `low`, `medium`, `high`, `critical`. `Severity` implements `Ord` in that order.
