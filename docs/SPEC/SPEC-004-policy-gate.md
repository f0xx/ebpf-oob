# SPEC-004 — Policy gate

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-001, DR-003 |

## Function

Phase 1a adds:

```text
decide(input: GateInput) -> ControlDecision
```

`GateInput` carries: `mode`, `recommend`, `confidence`, `source`, `target_protected`, `target_whitelisted`, `rate_limited`, `kill_min_confidence`, `suspend_min_confidence`.

The function is pure. It does not read the clock and it does not signal. The rate-limit boolean is computed by the caller over a 60-second window. Defaults are `DEFAULT_ACTIONS_PER_MINUTE` (30) and `DEFAULT_ACTIONS_PER_PID_PER_MINUTE` (5). The caller increments the window only when `decide` returns `Suspend` or `Kill`. `Deny` does not consume the window and is not downgraded by it. Audit and notify traffic does not consume it, because those modes do not return `Suspend` or `Kill`.

## Algorithm

Confidence is the input value.

1. If `source` is `Model`, set confidence to `min(confidence, MODEL_CONFIDENCE_CAP)`.
2. If confidence is non-finite or outside `0.0..=1.0`, return `Allow(BelowThreshold)`.
3. Let `qualified` start as `recommend`.
4. If `qualified` is `Deny` and confidence is below `kill_min_confidence`, set `qualified` to `None` and remember a threshold block.
5. Else if `qualified` is `Kill` and confidence is below `kill_min_confidence`, set `qualified` to `Suspend`.
6. If `qualified` is `Suspend` and confidence is below `suspend_min_confidence`, set `qualified` to `None` and remember a threshold block.
7. If `qualified` is `None`, return `Allow(BelowThreshold)` when a threshold block happened, otherwise `Allow(NoRecommendation)`.
8. If the target is protected and `qualified` is `Suspend`, `Kill`, or `Deny`, return `Allow(Protected)`.
9. If the target is whitelisted and `qualified` is `Suspend`, `Kill`, or `Deny`, return `Allow(Whitelisted)`.
10. Apply the mode ceiling:
    - `audit` or `notify`: `Allow(BelowCeiling)`.
    - `suspend`: `Kill` becomes `Suspend`; `Deny` becomes `Allow(BelowCeiling)`; `Suspend` stays.
    - `enforce`: `Deny` becomes `Allow(BelowCeiling)`; `Kill` and `Suspend` stay.
    - `strict`: no change.
11. If the candidate is `Suspend` or `Kill` and `rate_limited` is set, return `Allow(RateLimited)`.
12. Return the candidate.

Protection and whitelist are decided before the ceiling, so an audit-mode hit on a protected process is `Allow(Protected)` rather than `Allow(BelowCeiling)`.

`ActionKind::None` is the only "no recommendation" input. There is no notify action. Client push is `mode.pushes_alerts()` combined with alert severity, specified in SPEC-012.

## Defaults that protect the kill path

`MODEL_CONFIDENCE_CAP` is `0.99`. `DEFAULT_KILL_MIN_CONFIDENCE` is `1.0`. `DEFAULT_SUSPEND_MIN_CONFIDENCE` is `0.95`. The vocabulary test asserts the kill default is strictly above the cap and the suspend default is at or below the cap.

## Vectors

The confidence column is the value before the model clamp. `prot`, `wl`, and `limit` are the three booleans. `n` is false.

| mode | source | recommend | conf | prot | wl | limit | result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| audit | rule | kill | 1.0 | n | n | n | Allow(BelowCeiling) |
| audit | rule | kill | 1.0 | y | n | n | Allow(Protected) |
| audit | rule | kill | 1.0 | n | y | n | Allow(Whitelisted) |
| notify | rule | kill | 1.0 | n | n | n | Allow(BelowCeiling) |
| suspend | rule | kill | 1.0 | n | n | n | Suspend |
| enforce | rule | kill | 1.0 | n | n | n | Kill |
| enforce | model | kill | 1.0 | n | n | n | Suspend |
| enforce | rule | kill | 1.0 | y | n | n | Allow(Protected) |
| enforce | rule | kill | 1.0 | n | y | n | Allow(Whitelisted) |
| enforce | rule | kill | 1.0 | n | n | y | Allow(RateLimited) |
| strict | rule | deny | 1.0 | n | n | n | Deny |
| strict | rule | deny | 1.0 | y | n | n | Allow(Protected) |
| enforce | rule | deny | 1.0 | n | n | n | Allow(BelowCeiling) |
| strict | model | deny | 1.0 | n | n | n | Allow(BelowThreshold) |
| suspend | model | suspend | 0.50 | n | n | n | Allow(BelowThreshold) |
| enforce | model | suspend | 0.96 | n | n | n | Suspend |
| enforce | rule | kill | 0.50 | n | n | n | Allow(BelowThreshold) |
| enforce | rule | none | 1.0 | n | n | n | Allow(NoRecommendation) |

Phase 1a MUST turn this table into a unit test. Changing a result means editing this SPEC first.

## Executor backstop

Before `SIGSTOP`, `SIGKILL`, or a deny-map update, the executor MUST again refuse pid 1, kernel threads, and any pid in the agent process tree. A backstop hit is `internal_fault` plus no signal. The gate result is logged as computed, and the applied signal flag is false.
