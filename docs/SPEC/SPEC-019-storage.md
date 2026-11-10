# SPEC-019 — Storage

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-005, DR-008, DR-009 |

Four jobs, four stores. The pattern matcher does not query a database on the per-event path.

| Job | Store | Why |
| --- | --- | --- |
| Per-app rules, edited by an operator | Text files, one directory per app | A person can read them, and one app's rules can be permissioned without exposing another's |
| Pattern match | Memory-mapped binary corpus | Fixed layout, seek by offset, no parse on the hot path |
| History, cases, identity cache, feedback | Encrypted lookup database. Default driver `sqlite` | Indexed lookup. Postgres and TimescaleDB are the other built-in drivers |
| Advisories | Human-readable JSON files | SPEC-015. A person opens them. They are not rows |
| Metrics | Prometheus text, plus an optional series driver | Grafana scrapes Prometheus. TimescaleDB, Prometheus remote write, or a NoSQL driver are optional sinks |

## Text rules

`rules.directory` empty means `<state>/rules`. Each immediate subdirectory is one stable app id. Files inside are UTF-8 JSON using the pattern object from the config schema. Mode of each directory is `0750`. Mode of each file is `0640`. The daemon user is the owner. Another app's user MUST NOT be granted read. The daemon is the reader.

The in-config `detectors.patterns` array remains valid. Those patterns are global. Per-app files add patterns that apply only when the event's exe or cgroup matches that app id. An unknown app id has no extra rules.

## Binary corpus

`corpus.path` empty means `<state>/corpus.bin`. The daemon rebuilds it when the digest of the text rules changes, and it refuses a file whose checksums fail.

Integers are little-endian. `endian_check` is `0x01020304`.

| Offset | Field | Size |
| --- | --- | --- |
| 0 | magic `OOBPAT01` | 8 |
| 8 | version `1` | u16 |
| 10 | reserved `0` | u16 |
| 12 | endian_check | u32 |
| 16 | feature_len | u32 |
| 20 | toc_offset | u32 |
| 24 | toc_entries | u32 |
| 28 | content_offset | u32 |
| 32 | content_len | u32 |
| 36 | header_crc32 of bytes 0..36 | u32 |
| 40 | reserved zero | 24 |
| 64 | features | feature_len |
| toc_offset | TOC | toc_entries records |
| content_offset | content | content_len |

Features, packed:

- `id_len` u16, UTF-8 id, `value_len` u32, value bytes

TOC record:

- `id_len` u16, UTF-8 pattern id, `offset` u32 from `content_offset`, `length` u32, `crc32` u32 of that slice

The content slice is the compiled pattern. The matcher maps the file and uses the TOC. It does not scan the text rules on each event. A missing corpus in `audit` is rebuilt. A missing or bad corpus in `suspend`, `enforce`, or `strict` is exit 3.

## Signed updates

`updates.enabled` defaults to false. When it is true, `url` and `pubkey_hex` are required. The downloaded blob is `OOBUPD01`, a 64-byte ed25519 signature, then the payload. The payload replaces the corpus only after the signature verifies against `pubkey_hex`. A bad signature keeps the corpus already on disk. The publisher's secret key is not stored in this tree. Tests sign a blob locally. The default test run does not dial an update URL.

## Lookup database

`lookup.driver` defaults to `sqlite`. `target` empty means `<state>/lookup.db`. `postgres` and `timescaledb` require `target` to be a URL. The URL's userinfo MUST NOT be in the config file. It comes from the key file or the environment.

The payload columns are encrypted at rest:

- SQLCipher is not installed on the development host, so phase 1a does not use a page-level VFS. Every payload blob is `12-byte nonce || AES-256-GCM ciphertext`. The database file is mode `0600`. A missing key does not open a plaintext payload store.
- The key is 32 bytes from `key_path` (mode `0600`) or derived with Argon2id from `EBPF_OOB_DB_PASSWORD`. If both are absent, the daemon creates `<state>/lookup.key` mode `0600` and reuses it. The password is never written to the JSON config, the logs, or the advisory.
- The index columns named below stay visible to SQLite so the lookup can run. They are not a substitute for the encrypted payload.
- Server drivers use the server's TLS and the account's password from `key_path`. The daemon does not create the server.

Compiled pattern content, little-endian, is the corpus slice: version `u16` = 1, sequence length `u16`, `within_ms` `u32`, severity `u8`, recommend `u8`, correlate `u8` (`1` = pid), reserved `u8`, reason `u32`, then one `u32` kind per step, then `u16` app-id length and the UTF-8 app id. An empty app id is a global pattern.

Indexes the implementation must have: `(pidns, pid, detector, observed_at)` on findings, `observed_at` on decisions, and `sha256` on the identity cache. Feedback rows (resume labels) go here when `learning.store_feedback` is true.

The probe thread MUST NOT open the database.

## What stays a file

Advisories under `<state>/reports/`. The host key `identity.key`. Rule text. The corpus. Config. Credentials. None of these are inserted as blobs into the lookup database.

## Phase

Phase 1a implements text rules, the corpus compiler, and encrypted SQLite. Other lookup drivers are accepted by the schema and rejected at load with exit 3 until the phase that names them. Series sinks other than `prometheus` are likewise rejected until implemented. Prometheus exposition itself is SPEC-011 and does not need a database.
