# DR-004 — Trust, identity, and cryptography

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Date | 2026-11-10 |

## Local clients

A client is a process that connects to the daemon's Unix socket. Certification in the first client phase is:

- `SO_PEERCRED` on a `SOCK_SEQPACKET` Unix socket. A non-Unix connection MUST be rejected.
- A token of 32 random bytes, carried as 64 lowercase hex characters.
- Constant-time compare against tokens in the config.
- Optional `allowed_uids`. When the list is non-empty, the peer uid MUST be in it. The token remains mandatory when the uid matches.
- The server grants the lesser of the requested role and the token's role.

Roles:

| Role | May |
| --- | --- |
| `observer` | Subscribe to alerts, action notices, and health. |
| `operator` | Observer rights, plus resume a pid this agent stopped. |
| `admin` | Operator rights, plus later config replacement. Phase 1 does not hot-apply config. |

Empty `control.tokens` means every Hello fails. There is no anonymous same-user exception.

## Plugins

Default `require_signature` is true. Phase 1 ships no production filters. A test filter MUST go through an in-process test hook or an explicitly unsigned test config that is not the example file. A plugin without a valid signature MUST NOT load when `require_signature` is true.

Signature algorithm is selected in the phase that first loads a signed `.so`. It MUST be a detached signature verified before `dlopen`. Unsigned `dlopen` of a path from the default config is forbidden.

## Peers

Out of scope until DR-009 phase 4. The requirements that phase must meet are in SPEC-013: mutual authentication, end-to-end encryption, TCP first, UDP with FEC as a fallback transport, SSH as a transport option, and no application of a remote list or model until signature verification succeeds. NAT traversal is configuration for that phase, not a promise that phase 1 opens holes.

The trust anchor is a key generated on this host. Peers pin that public key. An external CA is not the anchor. The daemon MUST NOT mint the key as a side effect of startup. The operator generates it with a local command, and the private file is mode `0600` in the state directory.

## Secrets

Logs, metrics, and alerts MUST NOT contain tokens, signature keys, or raw environment blocks. `LD_PRELOAD` detection records that the variable was present, not its full value.
