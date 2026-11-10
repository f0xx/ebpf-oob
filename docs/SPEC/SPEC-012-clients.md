# SPEC-012 — Clients

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-004, DR-009 |

## Control client

`ebpf-oobctl` supports `--version` and `--help`. `status`, `watch`, and `resume PID` require `--socket` and `--token-hex`. `resume` in this phase prints `continued false`. The client does not read the daemon config to obtain a token.

## Phase 1a

Subcommands:

| Command | Role needed | Effect |
| --- | --- | --- |
| `status` | observer | `GetStatus`, print mode, schema, arm flags, drop counter |
| `watch` | observer | Subscribe to `alerts` and `actions`, print one line per message |
| `resume PID` | operator | `Resume`. In phase 1a the ack is not continued |

Global flags: `--socket PATH`, `--token-hex HEX`. Both required. The client MUST NOT read the daemon config file to steal tokens. The operator passes the token.

The client checks that the socket is a Unix socket and refuses a `host:port` argument.

## Alert selection

A finding is pushed when all of these hold:

- mode is not `audit`
- severity is greater than or equal to `alerts.min_severity`
- the client subscribed to `alerts`

Identical `(detector, pid, reason_code)` alerts SHOULD be coalesced to one push per 10 seconds. The daemon still counts every finding in metrics.

## Example tray

`clients/tray` is a Python process. It uses Qt 6 (`PySide6`) so a Plasma Wayland session can show a StatusNotifier icon. The menu has Settings, About, and Quit. Settings is a demo window that loads and saves the daemon JSON, including `mode`. It is not an installed KCM and it does not write into the Plasma session directory. About names the copyright holder.

The tray does not decide control. It reads the notice file the daemon writes and shows desktop notifications through `org.freedesktop.Notifications`:

- service status: `active`, `off`, `disabled`
- `high` and `critical` findings: title `ALARM` in English
- `medium` and `low` findings at or above `alerts.min_severity`: title `WARNING` in English, plus the catalog description

Audit mode writes no activity notice. Strings come from SPEC-021.

A later tray may add a resume affordance over the control socket. That is not this example.

## Later clients

- Mobile: the same protobuf over the phase 4 peer channel, role-limited. It is not a second cleartext API.
- Grafana: not a client. An operator scrapes `/metrics`.
