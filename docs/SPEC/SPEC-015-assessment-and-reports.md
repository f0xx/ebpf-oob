# SPEC-015 — Assessment API and CVE reports

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-003, DR-006, DR-009 |

## Role

The pattern matcher is the deterministic detector. The HTTP analyst is optional and defaults to off. No inference library is linked into the daemon. The daemon speaks HTTP to an Ollama or OpenAI-compatible server that the operator names.

The port is asynchronous. The pipeline publishes a suspicious record and continues. The core, the sandbox, and the target keep working while the adapter is thinking, while it is down, and when `assessment.adapter` is `none`.

## Suspicious record

A record is published when any of these happen:

- A pattern finding is emitted (the sample pattern included).
- A metric threshold defined in a later SPEC is crossed. Phase 1c MAY start with pattern findings only.
- A plugin annotation asks for an assessment. The plugin still cannot signal.

The record carries event ids, pid, comm, exe when known, the syscall kind, the runtime class, and the pattern or metric id. It does not carry environment blocks, file contents, or a memory dump.

Publishing MUST NOT run on the probe thread and MUST NOT block that thread. A full assessment queue drops the newest record, increments a counter, and leaves the target alone.

## Reply

An adapter returns an `Assessment` (protobuf in the control plane, the same fields in the JSON report):

| Field | Required | Meaning |
| --- | --- | --- |
| `class` | yes | `AssessmentClass::as_str()` |
| `summary` | yes | One short paragraph. No exploit recipe. |
| `application` | yes | Exe or comm the reply is about |
| `syscall` | no | Event-kind spelling, when the reply is about one syscall |
| `memory_note` | no | A description of a region the probe captured. Absent unless a later probe stored one for an already open case |
| `registers` | no | Name and hex value pairs. Absent unless that same probe stored them. Not collected for every syscall |
| `event_ids` | yes | Evidence already in the pipeline |
| `recommend` | yes | `none`, `suspend`, `kill`, or `deny` |
| `confidence` | yes | `0.0..=1.0`. Source `Model` is clamped by SPEC-004 |
| `other_label` | when class is `other` | A stable id |

`memory_note` and `registers` are optional because a syscall ring buffer does not contain them. Phase 1b MUST leave them empty. A later probe MAY fill them for a pid that already has an open case. It MUST NOT ptrace every process to collect them.

The reply is applied on the pipeline thread when it arrives. A recommendation becomes a `Finding` with `FindingSource::Model` and `AssessmentClass::reason_code()`, then `decide`. The process is not stopped, suspended, or denied by the arrival of the reply unless that gate result is one the current mode and `--arm-control` already allow. `class: suspicious` uses recommendation `none` unless the adapter sets another value; the gate still applies.

If the adapter errors or times out, the suspicious record stays in the lookup database and the target is unchanged.

## Adapters

| `assessment.adapter` | Behavior |
| --- | --- |
| `none` | Do not dial. |
| `ollama` | `POST {endpoint}/api/chat`. The model name is `assessment.model`. |
| `openai` | `POST {endpoint}/v1/chat/completions`. A bearer token is read from `assessment.api_key_path` when that file is set. |
| `https` | Same request shape as `openai`. |
| `process` | Not implemented. `enabled: true` with this adapter is a config error. |

`enabled: false` does not dial, and it is the example default. `enabled: true` requires `endpoint`. A timeout or a body that is not the assessment JSON leaves the rule decision unchanged. The reply becomes a model finding and still passes through SPEC-004. Confidence stays at or below the model cap there.

The classifier Modelfile is `models/ollama/classifier.Modelfile`. Its base model is `qwen2.5:14b-instruct-q4_K_M` because that instruct model follows a JSON schema. `models/ollama/reviewer.Modelfile` uses `deepseek-r1:7b` as an optional second opinion and still requires one JSON object at the end. Create them with `ollama create`. The daemon does not download weights.

An advisory's `evidence` array becomes a pattern only when the kind sequence is already in the registry (`anon_exec_after_ptrace` or `trace_then_memfd`). Any other sequence, including an unknown CVE id, does not create a detector.

## Reports

A report is a local JSON file in the state directory, `reports/<id>.json`. It is not uploaded anywhere.

| Class | File |
| --- | --- |
| `suspicious`, `other` | Case note, `report_kind: case_note` |
| `malware`, `destabilizing`, `remote_root`, `suspicious_shell`, `resource_abuse` | Advisory, `report_kind: advisory` |

A rule finding at severity `high` or above also writes an advisory, with `source: rule` and class `malware` when the pattern id is `anon_exec_after_ptrace`. That covers the sample sequence before any model exists. The goal of the advisory is to describe server-owning behavior, including webshell-style execution such as the operator's php2shell example, from what was observed, including when no CVE id exists yet.

Advisory fields:

- `schema`: 1
- `id`, `observed_at`, `node_id`, `runtime`
- `application`, `class`, `summary`, `impact`
- `evidence`: the ordered events (kind, pid, comm, exe, ts)
- `memory_note`, `registers`: copied from the assessment when present
- `steps_to_reproduce`: ordered lab steps. Each step is either `replay` of a fixture id under `mocks/` or `testing/`, or a sentence that restates the observed syscall order. A step MUST NOT contain shellcode, a weaponized request, or a payload that was not already in the captured events.
- `core_action`: the gate decision and whether a signal was sent
- `suggested_containment`: text for the operator. The daemon MUST NOT apply it as a side effect of writing the file
- `cve_id`: null until an operator fills an external id

The authoring schema is `configs/schema/report.v1.schema.json`. The sample advisory is `configs/reports/anon_exec_after_ptrace.example.json`.

Phase 1a writes the rule advisory for the sample pattern from the replay fixture. Phase 1c writes advisories from adapter replies. Neither phase submits the file to a CVE program.
