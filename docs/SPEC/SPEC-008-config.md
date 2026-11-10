# SPEC-008 — Config loader

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-005, DR-009 |

Phase 1a implements this. Phase 0 only ships the files.

## Files

| File | Role |
| --- | --- |
| `configs/schema/config.v1.schema.json` | Authoring schema. `additionalProperties: false` at the root and inside known objects. |
| `configs/ebpf-oob.example.json` | Canonical document. MUST match the authoring schema. |
| `configs/fixtures/unknown-root.json` | MUST fail the authoring schema. The runtime loader MUST accept it. |

## Loader algorithm

1. Reject a file that is group-writable or world-writable.
2. Parse JSON. Failure exits 3.
3. Require `schema` equal to the number 1. Anything else exits 3.
4. Ignore unknown root keys. Preserve them if a writer exists.
5. Validate known objects with the authoring schema's nested rules (types, enums, patterns). Failure exits 3. A typo inside `protect` MUST fail. It MUST NOT look like "protect nothing".
6. Apply defaults from the table below when a key is absent.
7. Reject `learning.online: true`.
8. Reject `correlate: "pid_or_child"` until a SPEC marks it implemented.
9. Reject `sandbox.default_profile: "confine"` until sandbox confinement is implemented.
10. Reject modes the running phase does not implement (SPEC-007).
11. Reject `probe.backend` `linux-rust-lsm` until SPEC-017 is implemented. The name is reserved. The example uses `linux-ebpf`.
12. Reject `email.enabled: true` and a non-empty `notifiers` list until SPEC-020 is implemented.
13. Reject `lookup.driver` other than `sqlite`, and `series.driver` other than `prometheus`, until that driver is implemented.
14. If `kill_min_confidence <= 0.99` and `allow_model_kill` is not true, exit 3.
15. If `allow_model_kill` is true, start and log a warning.
16. Reject `metrics.listen` unless the host is `127.0.0.1` or `::1`.
17. Reject a token whose `token_hex` is not 64 lowercase hex characters. The authoring schema already requires this. The loader repeats the check.
18. Empty `tokens` is valid. Every Hello then fails closed.

## Defaults

| Absent key | Default |
| --- | --- |
| `mode` | `audit` |
| `probe.enabled` | false |
| `sandbox.default_profile` | `none` |
| `thresholds.kill_min_confidence` | 1.0 |
| `thresholds.suspend_min_confidence` | 0.95 |
| `thresholds.allow_model_kill` | false |
| `limits.actions_per_minute` | 30 |
| `limits.actions_per_pid_per_minute` | 5 |
| `filters[].require_signature` | true |
| `metrics.enabled` | true |
| `metrics.listen` | `127.0.0.1:9470` |
| `log.syslog` | true |
| `log.sink` | `stderr` |
| `log.color` | `auto` |
| `log.timestamps` | true |
| `log.show_ids` | true |
| `log.min_severity` | `medium` |
| `alerts.min_severity` | `high` |
| `learning.online` | false |
| `learning.store_feedback` | true |
| `lookup.driver` | `sqlite` |
| `series.driver` | `prometheus` |
| `email.enabled` | false |
| `notifiers` | empty |
| `assessment.enabled` | false |
| `assessment.adapter` | `none` |
| `assessment.model` | `ebpf-oob-classifier` |
| `assessment.timeout_ms` | 5000 |
| `updates.enabled` | false |
| `peers` | empty, and the daemon does not dial them |

`peers` non-empty in phase 1a: accept the file, log once that peer exchange is not built, do not connect.

## Example

The example is mode `audit`, probe disabled, assessment adapter `none`, email disabled, SQLite lookup, one pattern (`anon_exec_after_ptrace`, recommend `suspend`), no tokens, no peers, no notifier plugins, model kill not allowed. A daemon started on that file in phase 1a, without arm flags, logs and exposes metrics and does not attach BPF, does not dial an analyst or an SMTP server, and does not signal.
