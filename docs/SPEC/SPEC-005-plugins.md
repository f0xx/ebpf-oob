# SPEC-005 — Plugins

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-002, DR-004, DR-007 |

## Load

- The config lists filters in call order.
- When `require_signature` is missing it is true.
- Verify a detached signature before `dlopen`. Failure skips that filter, logs `plugin_fault`, and continues with the rest.
- `dlopen` flags are `RTLD_NOW | RTLD_LOCAL`.
- The symbol is `oob_filter_v1`. It returns a pointer to `oob_filter`. `abi` must equal `OOB_FILTER_ABI_V1`. A mismatch skips the filter.
- `init` nonzero skips the filter. The chain still starts.

Phase 1a MAY implement the host against the ABI with a test double linked into the test binary. It does not need a production `.so`.

## Calls

`on_event` receives a borrowed `oob_event_view` valid only for the call. The filter fills `oob_recommendation`. Return 0 on success. A nonzero return counts as an error. Three consecutive errors unload the filter for the rest of the process.

The host calls `on_event` on one pipeline thread. The filter MUST NOT do network I/O, MUST NOT call `dlopen`, and MUST NOT signal a process. The only callbacks are `log` and `annotate` on `oob_host_api`. Those MUST NOT re-enter the pipeline.

A filter SHOULD return within 1 ms. The host increments `filter_slow_total` when it does not, and still accepts the recommendation. Slowness is not a target-kill condition.

Annotations are UTF-8 keys and opaque values attached to the event for later detectors. Unknown annotation keys are kept. They are not control actions.

## Recommendations

The largest severity recommendation among filters and detectors is not taken by rank in phase 1a. The rule is:

- In-tree detectors run after filters.
- If any source recommends `deny`, the candidate is `deny`.
- Else if any source recommends `kill`, the candidate is `kill`.
- Else if any source recommends `suspend`, the candidate is `suspend`.
- Else `none`.

The gate still applies confidence, mode, protection, whitelist, and rate limit. A plugin recommendation uses `FindingSource::Plugin` and a reason code `>= 10000`. Plugin confidence is not the model cap. A plugin can emit `1.0`, which is why signature verification defaults on. Unsigned plugins MUST NOT load from the example config.

## Panic

The host catches a panic at the FFI boundary, unloads that filter, and records `plugin_fault`. Other filters keep running. The event is still offered to in-tree detectors.
