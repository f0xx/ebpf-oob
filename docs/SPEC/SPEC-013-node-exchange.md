# SPEC-013 — Node exchange

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-004, DR-009 |

This SPEC is a reservation. Phase 1a MUST NOT open a TCP, UDP, or SSH session because `peers` is non-empty. It logs once and continues.

Phase 4 implements the following. The trust anchor is the host-generated key from DR-004.

## Identity

- Algorithm: Ed25519.
- The operator creates the key with a local subcommand specified when phase 4 is implemented. Startup MUST NOT create a key.
- Private key path: the state directory from DR-008, file `identity.key`, mode `0600`.
- Peers are configured with the pinned public key of the remote host. There is no CA, no intermediate, and no trust-on-first-use.
- A peer whose presented key does not match the pin is rejected before any list or report is parsed.

## Session

- Application messages are protobuf, a sibling of the local control file, not a reuse of the unauthenticated local Hello token.
- Transport preference: TCP. If TCP cannot be established and the peer config says `udp`, use UDP with forward error correction and a reliability layer that delivers each message once, in order, or not at all.
- `ssh` means the daemon connects through an SSH tunnel the operator configured. The daemon does not shell out to an unspecified binary in phase 4 until the SPEC names the invocation. Prefer a library or a `ProxyCommand` the operator wrote.
- NAT traversal, when configured, is a connection aid for the TCP session. It is off unless the peer object enables it. The field is added to the schema in the phase 4 change.
- Every byte of the application session is encrypted and authenticated before a list or model is parsed. Each side authenticates with its host key. Verification is against the pin in local config.

## Authority

A received whitelist, blacklist, or model bundle carries a signature by the sender's host key and an expiry. The daemon verifies that signature against the pinned key, checks the expiry, and checks a monotonic revision. Failure leaves the previous local set in place. Success replaces only the list class the message is allowed to update. Local operator entries remain. A peer MUST NOT remove a local whitelist entry. A peer MAY add a blacklist entry. A peer MUST NOT raise the local mode.

Apply happens after verification, on the pipeline thread, through the same structures the config loader uses. There is no second enforcement path for remote input.

## Rollback

If the daemon restarts and the signed blob is missing or fails verification, it starts from the local file only. It does not keep an unverifiable cache as if it were still signed.
