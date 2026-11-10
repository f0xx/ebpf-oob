# SPEC-002 — Core library

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-002, DR-003 |

## Library surface

The crate `ebpf-oob-core` exports `action`, `assessment`, `config`, `corpus`, `event`, `finding`, `i18n`, `id`, `metrics`, `pattern`, `pipeline`, `policy`, `reason`, `replay`, `report`, `rules`, and `store`, plus:

- `CONFIG_SCHEMA = 1`
- `FILTER_ABI_V1 = 1`
- `FILTER_ENTRY_SYMBOL = "oob_filter_v1"`
- `VERSION`

`policy::decide` is the SPEC-004 gate. It does not signal. Config, corpus, replay, reports, and the lookup store do file I/O. The crate does not load BPF and does not send signals.

## Pipeline shape (phase 1a)

```text
Probe::poll() -> Event
    -> FilterChain::annotate() -> annotations + optional ActionKind
    -> Detectors::observe() -> Vec<Finding>
    -> publish SuspiciousRecord (non-blocking; reply arrives later)
    -> policy::decide() -> ControlDecision
    -> Executor::apply()
```

Rules:

- `Probe::poll` runs on the probe thread and MUST NOT call a detector, a filter, `decide`, or an assessment adapter.
- The channel from the probe thread to the pipeline is bounded. When it is full, the newest event is dropped and `events_dropped` increments. The probe thread MUST NOT wait on a detector.
- Filters see one event at a time on the pipeline thread.
- The executor is the only caller of `kill`. Phase 1a executor logs the decision and MUST NOT call `kill`.
- A panic in the gate or the executor is `REASON_INTERNAL_FAULT`. The daemon stops applying `Suspend`, `Kill`, and `Deny` for the rest of the process lifetime and keeps accepting events for the log.

## Storage port (phase 1a)

SPEC-019 is the layout. The phase 1a trait is:

```text
put_finding(record)
put_decision(record)
put_feedback(record)
lookup_findings(pidns, pid, since) -> records
```

The implementation is encrypted SQLite. Text rules and the binary corpus are files, not tables. Advisory reports are files. The probe thread does not call this trait.

## Platform port

```text
trait Probe {
    fn arm(&mut self) -> Result<(), ProbeError>;
    fn poll(&mut self) -> Option<Event>;
    fn disarm(&mut self);
}
```

Phase 1a provides a replay probe. Phase 1b provides `linux-ebpf`. `core/os/linux` holds that adapter. `core/os/posix` stays a note until a non-Linux SPEC exists. The trait itself can live in the core crate when phase 1a starts.

## Public mutability

Events and findings that enter `decide` MUST have passed `check()`. Pipeline code MUST use `Event::checked` and `Finding::new`.
