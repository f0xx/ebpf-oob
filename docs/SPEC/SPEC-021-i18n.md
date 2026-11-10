# SPEC-021 — Catalogs

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-009 |

User-visible strings live in JSON catalogs under `i18n/`. English (`i18n/en.json`) is part of the tree. Another language is a file `i18n/<tag>.json` with the same keys, added by a contributor. The runtime does not need `msgfmt`.

## Locale

The language tag is the first of these that is set and is not empty, `C`, or `POSIX`:

1. `LC_ALL`
2. `LC_MESSAGES`
3. `LANG`

The tag is the text before `.`. `en_US` tries `en_US.json`, then `en.json`. A missing key uses the English string, then the key itself. The tray translates notices for the desktop locale. The daemon translates its own operator lines for the daemon process locale.

## Keys

`menu.*`, `settings.*`, and `about.*` are the tray. `status.active`, `status.off`, and `status.disabled` are service state. `severity.alarm` and `severity.warning` are the popup titles. `activity.<pattern id>` is the description. English titles are the words `ALARM` and `WARNING`.
