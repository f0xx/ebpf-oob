# SPEC-011 — Metrics and syslog

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-008 |

## Metrics

When `metrics.enabled` is true, serve Prometheus text `0.0.4` on the listen address after SPEC-008 has accepted it. HTTP `GET /metrics` returns the text. Any other path returns 404. The body MUST NOT contain tokens or paths from the whitelist beyond an opaque hash if a later metric needs a label. Detector labels use the stable id.

Series names are the list in DR-008. Counters are monotonic for the process lifetime. `ebpf_oob_up` is `1` after the control socket is bound and `0` during shutdown drain.

`ebpf_oob_pipeline_lag_seconds` is the age of the oldest queued event. No queue means `0`.

`probe_blind`: if `events_dropped` increases by more than 1000 in 60 seconds, or the lag stays above 5 seconds for 60 seconds, log reason `7` once per window and set a gauge `ebpf_oob_probe_blind` to `1` until a full window is clean. When `series.driver` is not `prometheus`, the same samples are also written to that sink. Phase 1a implements the Prometheus exposition only.

## Log line

A line is: optional `HH:MM:SS.mmmZ`, severity in uppercase, optional `pid=` and `tid=`, then the message. `log.sink` is `stderr`, `stdout`, or `syslog`. `log.color` is `auto`, `always`, or `never`. `auto` colors a terminal and leaves syslog plain. `log.timestamps` and `log.show_ids` default to true. `log.syslog` true also copies the plain line to the local syslog socket. If that socket is absent, the configured sink is still used.

## Syslog

Identity `ebpf-oobd`, facility `user`. When `log.syslog` is false, write the same lines to the configured sink.

Severity map:

| Finding | Syslog |
| --- | --- |
| `info` | debug |
| `low` | info |
| `medium` | notice |
| `high` | warning |
| `critical` | crit |

Lines below `log.min_severity` are not emitted, except the control-decision lines DR-008 requires at warning or above.

A finding line includes: detector, reason code, severity, confidence, recommend, control decision, allow reason when present, pid, comm. It does not include environment or tokens.

## Phase 0

No listener and no syslog calls.
