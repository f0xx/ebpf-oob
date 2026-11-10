# ebpf-oob documents

Operator steps for building, updating, and contributing are in [basic-howto.md](basic-howto.md). The remaining work is in [ROADMAP.md](ROADMAP.md).

Document-driven development for this repository:

1. Change a design record (DR) when the requirement changes.
2. Change the specification (SPEC) that traces to it.
3. Change code and tests to match the specification.

Normative words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are used as in RFC 2119.

Status `accepted-with-assumptions` means the record is binding for implementation, including the working assumptions in [DR-009](DR/DR-009-phases-and-questions.md). Override an assumption by editing that record first.

## Design records

| ID | Subject |
| --- | --- |
| [DR-001](DR/DR-001-product-and-safety.md) | Product, users, safety invariants |
| [DR-002](DR/DR-002-architecture.md) | Components and trust boundaries |
| [DR-003](DR/DR-003-enforcement.md) | Fast path, slow path, latency, determinism |
| [DR-004](DR/DR-004-trust-and-crypto.md) | Clients, plugins, peers, cryptography |
| [DR-005](DR/DR-005-configuration-and-lists.md) | Config, lists, compatibility |
| [DR-006](DR/DR-006-detection-and-learning.md) | Detectors, models, feedback |
| [DR-007](DR/DR-007-platforms-and-plugins.md) | OS, containers, hypervisors, plugins |
| [DR-008](DR/DR-008-observability.md) | Metrics, logs, health |
| [DR-009](DR/DR-009-phases-and-questions.md) | Phases, assumptions, open questions |

## Specifications

| ID | Subject |
| --- | --- |
| [SPEC-001](SPEC/SPEC-001-engineering.md) | Repository, build, host safety |
| [SPEC-002](SPEC/SPEC-002-core.md) | Core library shape |
| [SPEC-003](SPEC/SPEC-003-vocabulary.md) | Events, findings, reason codes |
| [SPEC-004](SPEC/SPEC-004-policy-gate.md) | Policy gate algorithm and vectors |
| [SPEC-005](SPEC/SPEC-005-plugins.md) | Filter chain and C ABI behavior |
| [SPEC-006](SPEC/SPEC-006-control-protocol.md) | Local control protocol |
| [SPEC-007](SPEC/SPEC-007-daemon.md) | Daemon lifecycle |
| [SPEC-008](SPEC/SPEC-008-config.md) | Config loader semantics |
| [SPEC-009](SPEC/SPEC-009-detection.md) | Pattern detector and replay fixtures |
| [SPEC-010](SPEC/SPEC-010-linux-probes.md) | Linux probes |
| [SPEC-011](SPEC/SPEC-011-observability.md) | Metrics and syslog |
| [SPEC-012](SPEC/SPEC-012-clients.md) | Clients and enrollment |
| [SPEC-013](SPEC/SPEC-013-node-exchange.md) | Later peer exchange |
| [SPEC-014](SPEC/SPEC-014-verification.md) | Tests and phase exit criteria |
| [SPEC-015](SPEC/SPEC-015-assessment-and-reports.md) | Assessment API and CVE-style reports |
| [SPEC-016](SPEC/SPEC-016-testing-harness.md) | Other-node harness (`testing/`) |
| [SPEC-017](SPEC/SPEC-017-kernel-rust.md) | Optional Rust kernel module |
| [SPEC-018](SPEC/SPEC-018-isolation-and-lsm.md) | Namespaces, cgroups, IPsec, LSM coexistence |
| [SPEC-019](SPEC/SPEC-019-storage.md) | Rules, corpus, lookup database, advisories |
| [SPEC-020](SPEC/SPEC-020-notifiers.md) | Email and optional bot plugins |
| [SPEC-021](SPEC/SPEC-021-i18n.md) | Catalogs and locale environment |
