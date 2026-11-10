use ebpf_oob_core::action::{ActionKind, ControlDecision};
use ebpf_oob_core::finding::FindingSource;
use ebpf_oob_core::policy::{decide, AllowReason, GateInput, Mode};

fn gate(
    mode: Mode,
    source: FindingSource,
    recommend: ActionKind,
    confidence: f32,
    protected: bool,
    whitelisted: bool,
    rate_limited: bool,
) -> ControlDecision {
    decide(&GateInput {
        mode,
        recommend,
        confidence,
        source,
        target_protected: protected,
        target_whitelisted: whitelisted,
        rate_limited,
        kill_min_confidence: 1.0,
        suspend_min_confidence: 0.95,
    })
}

#[test]
fn spec_004_vectors() {
    let rule = FindingSource::Rule;
    let model = FindingSource::Model;
    let rows = [
        (Mode::Audit, rule, ActionKind::Kill, 1.0, false, false, false, ControlDecision::Allow(AllowReason::BelowCeiling)),
        (Mode::Audit, rule, ActionKind::Kill, 1.0, true, false, false, ControlDecision::Allow(AllowReason::Protected)),
        (Mode::Audit, rule, ActionKind::Kill, 1.0, false, true, false, ControlDecision::Allow(AllowReason::Whitelisted)),
        (Mode::Notify, rule, ActionKind::Kill, 1.0, false, false, false, ControlDecision::Allow(AllowReason::BelowCeiling)),
        (Mode::Suspend, rule, ActionKind::Kill, 1.0, false, false, false, ControlDecision::Suspend),
        (Mode::Enforce, rule, ActionKind::Kill, 1.0, false, false, false, ControlDecision::Kill),
        (Mode::Enforce, model, ActionKind::Kill, 1.0, false, false, false, ControlDecision::Suspend),
        (Mode::Enforce, rule, ActionKind::Kill, 1.0, true, false, false, ControlDecision::Allow(AllowReason::Protected)),
        (Mode::Enforce, rule, ActionKind::Kill, 1.0, false, true, false, ControlDecision::Allow(AllowReason::Whitelisted)),
        (Mode::Enforce, rule, ActionKind::Kill, 1.0, false, false, true, ControlDecision::Allow(AllowReason::RateLimited)),
        (Mode::Strict, rule, ActionKind::Deny, 1.0, false, false, false, ControlDecision::Deny),
        (Mode::Strict, rule, ActionKind::Deny, 1.0, true, false, false, ControlDecision::Allow(AllowReason::Protected)),
        (Mode::Enforce, rule, ActionKind::Deny, 1.0, false, false, false, ControlDecision::Allow(AllowReason::BelowCeiling)),
        (Mode::Strict, model, ActionKind::Deny, 1.0, false, false, false, ControlDecision::Allow(AllowReason::BelowThreshold)),
        (Mode::Suspend, model, ActionKind::Suspend, 0.50, false, false, false, ControlDecision::Allow(AllowReason::BelowThreshold)),
        (Mode::Enforce, model, ActionKind::Suspend, 0.96, false, false, false, ControlDecision::Suspend),
        (Mode::Enforce, rule, ActionKind::Kill, 0.50, false, false, false, ControlDecision::Allow(AllowReason::BelowThreshold)),
        (Mode::Enforce, rule, ActionKind::None, 1.0, false, false, false, ControlDecision::Allow(AllowReason::NoRecommendation)),
    ];
    for (index, row) in rows.iter().enumerate() {
        let got = gate(row.0, row.1, row.2, row.3, row.4, row.5, row.6);
        assert_eq!(got, row.7, "vector {index}");
    }
}
