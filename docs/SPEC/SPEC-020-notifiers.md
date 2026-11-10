# SPEC-020 — Email and notifier plugins

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-008, DR-009 |

## Email

Email is a required backend. It ships in phase 1c. Until that phase, `email.enabled: true` is a config error and the daemon exits 3. `enabled: false` is the example and the default.

When enabled, a finding at or above `alerts.min_severity` produces one message. The message contains the detector id, the assessment class when there is one, the confidence, the pid, the comm, the control decision, and the advisory path when a report was written. It MUST NOT contain tokens, the database key, or the SMTP password.

Coalesce `(detector, pid, reason_code)` to one message per 10 seconds, same window as client alerts.

Transport is `starttls` (port 587) or `tls` (port 465). Cleartext SMTP is not a schema value and MUST be rejected. The credential file at `credential_path` is mode `0600` and holds the username and password. A group-writable or world-readable credential file is exit 3. `from` and at least one `to` are required when enabled.

Failure to send is a log line and a counter. It does not change the control decision and it does not block the pipeline. The advisory file is still written.

## Bots

Telegram, Slack, and any later chat system are optional notifier plugins. They are not linked into the core. `notifiers` is empty in the example.

A notifier is a shared object with the same load rules as SPEC-005: signature required by default, `RTLD_NOW | RTLD_LOCAL`, one call at a time from a notifier thread that is not the probe thread. The symbol is `oob_notifier_v1`. The record it receives is the same fields as the email body. It has no function for signaling a process.

Phase 1c loads the list. An empty list is success. A plugin that fails to load is logged and skipped. The email backend does not depend on any plugin.

## Phase 1a

Phase 1a does not dial SMTP and does not `dlopen` a notifier. Enabled email or a non-empty `notifiers` array is exit 3 in that phase.
