# DR-005 — Configuration and lists

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Date | 2026-11-10 |

## Document

- Encoding: UTF-8 JSON.
- Major schema: `1`. The key `schema` is required.
- The authoring schema is `configs/schema/config.v1.schema.json`. The canonical example is `configs/ebpf-oob.example.json`. The example MUST validate against the authoring schema.
- A loader MUST ignore unknown root keys so a newer file can be read by an older binary.
- A loader MUST reject unknown keys inside known nested objects, unknown enum spellings, and wrong JSON types.
- A loader MUST refuse to start if `schema` is not `1`.
- A loader that rewrites a file MUST preserve unknown root keys and the `extensions` object.
- Omitted `mode` means `audit`.
- `learning.online` MUST be false whenever the key is present. Absence means false.

## Lists

An identity matches on `exe_prefix`, `sha256`, or both. A hit on either configured field is a hit. `sha256` is the hex SHA-256 of the file bytes, computed when the path is first used, not on every syscall.

- Whitelist: do not sandbox, do not suspend, do not kill, do not deny. Still record findings.
- Blacklist: emit a rule finding at confidence `1.0` recommending the action the mode is allowed to apply, capped by the same gate as any other rule. In `audit` and `notify` that recommendation becomes no signal.
- A blacklist entry that arrived from a peer is inert until SPEC-013 verification succeeds. Local file entries are operator config and are active without a peer signature.

## Sandbox

`sandbox.default_profile` defaults to `none`. `confine` is a later phase. The loader MUST reject `confine` until the phase that implements it is present, the same way it rejects unbuilt modes.

## Permissions

The daemon MUST refuse a config file that is writable by group or other, unless a future flag exists and the operator passed it. That flag is not part of schema 1. Phase 1 implements the refusal.

## Where the file lives

The daemon reads `--config PATH` or `EBPF_OOB_CONFIG`. There is no default path under `/etc`. Packaging that installs a unit or an `/etc` file is a separate change and needs an explicit operator request.
