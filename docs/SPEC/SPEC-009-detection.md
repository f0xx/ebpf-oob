# SPEC-009 — Detection and replay

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-006 |

## Replay file

`mocks/sequences/*.json` and any operator replay use this shape:

```text
schema: 1
id: stable id
events: array
```

Each event has `kind`, `pid`, `tid`, `ppid`, `uid`, `gid`, `comm`, optional `exe`, optional `ts_ns`, optional `id`. Extra keys are ignored.

When `id` is omitted, the replay probe assigns 1, 2, 3, ... in order. When `ts_ns` is omitted, the probe assigns `0`, then previous plus `1000000`. That is a 1 ms gap. A pattern `within_ms` of 2000 therefore matches the shipped fixture.

The probe emits events through `Event::checked`. A fixture row that fails that check is a probe error for that row and a test failure. It is not a process signal.

`mocks/sequences/ptrace_memfd_exec.json` is synthetic. Tests MUST NOT replace it with a capture from the developer machine unless a SPEC says a capture corpus exists.

## Pattern matcher

State is per pid: the last matched prefix of each pattern and the timestamp of the oldest event in that prefix. A new event that continues the prefix advances it. A gap greater than `within_ms` resets that pattern for that pid. Kinds that are not the next step reset the prefix. The completing event emits one `Finding`:

- `detector` = pattern `id`
- `source` = `Rule`
- `confidence` = `1.0`
- `reason_code` = the registry code for that id
- `severity` and `recommend` from the pattern
- `event_ids` = the ids in the matched sequence, completing id last

Registry: `anon_exec_after_ptrace` = `1001`. New in-tree patterns allocate the next free code in `1000..=9999` in SPEC-003 in the same change.

Phase 1a matcher implements `correlate: "pid"` only. From phase 1b, that correlation is the pair (pid namespace inode, pid). Inode zero matches on pid alone so existing fixtures stay valid.

The matcher does not call `decide`. The pipeline does.

## Window memory

Per pid, retain at most 64 events or 60 seconds, whichever is smaller, for prefix state. This bound is separate from the rate-limit window.

## Built-in pattern and the fixture

Feeding `ptrace_memfd_exec.json` through the matcher with the example pattern MUST produce exactly one finding: detector `anon_exec_after_ptrace`, reason `1001`, severity `high`, recommend `suspend`, three event ids. In mode `audit`, `decide` on that finding for an unprotected pid MUST return `Allow(BelowCeiling)`. Phase 1a also writes the advisory in `configs/reports/anon_exec_after_ptrace.example.json` shape (SPEC-015) with `core_action` describing that allow.

`trace_then_memfd` is reason `1002`: `ptrace`, then `memfd_create`, severity `medium`, recommend `none`. `tests/fixtures/notify.json` loads it beside the example pattern and sets `alerts.min_severity` to `medium` and mode `notify`. The same fixture then completes a WARNING notice and an ALARM notice. The example config does not include this second pattern, so the one-finding check above still holds.

## Safe SSH

Public-key SSH is a safe pattern, id `ssh_pubkey_session`. An accepted session of the protected `sshd` binary MUST NOT become a finding only because it is SSH, and it MUST NOT be sandboxed only because it is SSH. Syscalls after login are still observed. `anon_exec_after_ptrace` and any later malware, remote-root, or suspicious-shell pattern still fire inside that session. Password-guessing floods are not this safe pattern; they can be a metric in a later SPEC. The pattern matcher does not treat "connect to port 22" as malice.
