# Config

| File | Role |
| --- | --- |
| `schema/config.v1.schema.json` | Authoring schema for schema 1. Strict at the root. |
| `schema/report.v1.schema.json` | Advisory and case-note schema. |
| `ebpf-oob.example.json` | Canonical file. Audit mode, probe off, assessment off, one sample pattern. |
| `reports/anon_exec_after_ptrace.example.json` | Synthetic advisory for the sample pattern. |
| `fixtures/unknown-root.json` | Extra root key. The authoring schema rejects it. The runtime loader must accept it (SPEC-008). |

Lookup, the pattern corpus, email, and notifier plugins are in the example and in SPEC-019 and SPEC-020. Loader rules are `docs/SPEC/SPEC-008-config.md`. There is no `/etc` path.
