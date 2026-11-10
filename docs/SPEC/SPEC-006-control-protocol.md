# SPEC-006 — Control protocol

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-004, DR-008 |

The protobuf file `core/api/proto/oob/v1/control.proto` is the message layout. This SPEC is the session.

## Transport

Phase 1a: Unix `SOCK_SEQPACKET` only. Path from SPEC-007. Directory mode `0700`. Socket mode `0600`.

Framing, including on seqpacket: a 4-byte big-endian length, then one `Envelope`. Length MUST be `1..=1048576`. Zero-length and oversized frames close the connection.

## Session

The first body MUST be `Hello`. Any earlier body is `ProtocolError` and the connection closes.

`Hello.token_hex` is 64 lowercase hex characters. The daemon decodes them and compares in constant time to each configured token. Unknown token: error, close, no partial subscription.

Granted role is the minimum of the requested role and the token role, ordered `observer < operator < admin`. Granted topics are the intersection of requested topics and the topics that role may use. Unknown topic or unknown role string: error, close.

Topics:

| Topic | Payload | Roles |
| --- | --- | --- |
| `alerts` | `Alert` | all |
| `actions` | `ActionNotice` | all |
| `health` | `Status` | all |
| `assessments` | `Assessment` | all |

`Subscribe` after Hello adds topics within the grant. `Unsubscribe` removes them. Raw syscall events are not a topic.

`Resume` is legal for `operator` and `admin`. The daemon continues the pid only when this process stopped it and has not already continued it. Otherwise `ResumeAck.continued` is false. Phase 1a implements the RPC and always returns `continued: false` with detail `process control is not built`.

`GetStatus` returns `Status` for any granted role.

## Push rules

Alert push follows SPEC-012. `audit` mode accepts subscriptions and MUST NOT push `Alert` messages. It MAY push `health`. Assessment notices are written as advisory files in every mode, including `audit`. They are pushed on `assessments` only when the mode pushes alerts. Action notices for `allow` are not pushed. Action notices for `suspend`, `kill`, `deny`, and for allow reasons `protected`, `whitelisted`, and `rate_limited` are pushed on `actions` when the mode pushes alerts.

## Errors

`ProtocolError.code`:

| Code | Meaning |
| --- | --- |
| 1 | Not hello |
| 2 | Bad token |
| 3 | Bad role or topic |
| 4 | Bad frame |
| 5 | Unauthorized RPC |
| 6 | Internal |

`detail` is a short stable string. It MUST NOT echo the token.
