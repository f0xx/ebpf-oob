# DR-008 — Observability

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Date | 2026-11-10 |

## Metrics

Grafana compatibility means Prometheus text exposition that Grafana can scrape. This repository does not ship Grafana and does not install it.

The default listen address is `127.0.0.1:9470`. The loader MUST reject a non-loopback address in schema 1. Binding happens only while the daemon is actually running in a phase that implements metrics. `series.driver` defaults to `prometheus`, which is this exposition. `prometheus_remote_write`, `timescaledb`, and `nosql` are optional sinks for the same series. They are off until configured, and a phase that has not implemented a driver rejects it at load.

Required series, once the pipeline exists:

- `ebpf_oob_up`
- `ebpf_oob_events_accepted_total`
- `ebpf_oob_events_dropped_total`
- `ebpf_oob_findings_total` labeled by severity and detector
- `ebpf_oob_control_decisions_total` labeled by decision and allow reason
- `ebpf_oob_pipeline_lag_seconds`
- `ebpf_oob_probe_armed`
- `ebpf_oob_control_armed`

A drop rate that indicates the agent is blind MUST raise health reason `probe_blind`. It MUST NOT signal user processes.

## Logs

Syslog identity `ebpf-oobd`. Default minimum severity `medium`. Mapping from finding severity is in SPEC-011. Secrets stay out of the line (DR-004).

Every applied control decision, including `allow`, SHOULD be loggable at debug. Decisions that are `suspend`, `kill`, `deny`, or `allow` for `protected`, `whitelisted`, or `rate_limited` MUST be logged at warning or higher regardless of the finding severity.

## State and notification

Where each record lives is SPEC-019. The state directory is `$XDG_STATE_HOME/ebpf-oob` when unprivileged, or `/var/lib/ebpf-oob` when uid 0. The runtime socket directory is `$XDG_RUNTIME_DIR/ebpf-oob` or `/run/ebpf-oob` for uid 0, mode `0700`.

The agent creates only those directories, and only in a phase whose daemon actually runs.

Email is required for anomaly reports and is specified in SPEC-020. It sends only when the operator configures it. Chat bots are optional notifier plugins, loaded on demand, and are not part of the core binary.
