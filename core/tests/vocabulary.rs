use ebpf_oob_core::action::{ActionKind, ControlDecision};
use ebpf_oob_core::assessment::AssessmentClass;
use ebpf_oob_core::event::{
    Event, EventError, EventKind, Namespaces, RuntimeClass, SecurityContext, SecurityModel,
    COMM_MAX,
};
use ebpf_oob_core::finding::{Finding, FindingError, FindingSource, Severity};
use ebpf_oob_core::id::is_stable_id;
use ebpf_oob_core::policy::{AllowReason, Mode};
use ebpf_oob_core::reason::{
    DETECTOR_REASON_MIN, PLUGIN_REASON_MIN, REASON_ASSESS_DESTABILIZING, REASON_ASSESS_MALWARE,
    REASON_ASSESS_OTHER, REASON_ASSESS_REMOTE_ROOT, REASON_ASSESS_RESOURCE_ABUSE,
    REASON_ASSESS_SUSPICIOUS, REASON_ASSESS_SUSPICIOUS_SHELL, REASON_BELOW_CEILING,
    REASON_BELOW_THRESHOLD, REASON_CONFIG_REJECTED, REASON_INTERNAL_FAULT,
    REASON_NO_RECOMMENDATION, REASON_PATTERN_ANON_EXEC, REASON_PATTERN_TRACE_MEMFD,
    REASON_PLUGIN_FAULT, REASON_PROBE_BLIND,
    REASON_PROTECTED, REASON_RATE_LIMIT, REASON_WHITELIST,
};

#[test]
fn versions_and_safety_defaults_match_the_spec() {
    assert_eq!(ebpf_oob_core::CONFIG_SCHEMA, 1);
    assert_eq!(ebpf_oob_core::FILTER_ABI_V1, 1);
    assert_eq!(ebpf_oob_core::FILTER_ENTRY_SYMBOL, "oob_filter_v1");
    assert!(!ebpf_oob_core::VERSION.is_empty());
}

#[test]
fn reason_registry_matches_spec_003() {
    assert_eq!(REASON_PROTECTED, 1);
    assert_eq!(REASON_WHITELIST, 2);
    assert_eq!(REASON_RATE_LIMIT, 3);
    assert_eq!(REASON_BELOW_THRESHOLD, 4);
    assert_eq!(REASON_BELOW_CEILING, 5);
    assert_eq!(REASON_NO_RECOMMENDATION, 6);
    assert_eq!(REASON_PROBE_BLIND, 7);
    assert_eq!(REASON_PLUGIN_FAULT, 8);
    assert_eq!(REASON_CONFIG_REJECTED, 9);
    assert_eq!(REASON_INTERNAL_FAULT, 10);
    assert_eq!(REASON_PATTERN_ANON_EXEC, 1001);
    assert_eq!(REASON_PATTERN_TRACE_MEMFD, 1002);
    assert_eq!(REASON_ASSESS_SUSPICIOUS, 1101);
    assert_eq!(REASON_ASSESS_MALWARE, 1102);
    assert_eq!(REASON_ASSESS_DESTABILIZING, 1103);
    assert_eq!(REASON_ASSESS_REMOTE_ROOT, 1104);
    assert_eq!(REASON_ASSESS_SUSPICIOUS_SHELL, 1105);
    assert_eq!(REASON_ASSESS_RESOURCE_ABUSE, 1106);
    assert_eq!(REASON_ASSESS_OTHER, 1107);
    assert_eq!(DETECTOR_REASON_MIN, 1000);
    assert_eq!(PLUGIN_REASON_MIN, 10_000);
}

#[test]
fn vocabulary_roundtrips_and_header_agrees() {
    let header = include_str!("../plugins/abi/oob_filter.h");
    assert!(header.contains("#define OOB_FILTER_ABI_V1 1"));
    assert!(header.contains("oob_filter_v1"));

    for code in 0..64u32 {
        if let Some(kind) = EventKind::from_u32(code) {
            assert_eq!(kind as u32, code);
            assert_eq!(EventKind::parse(kind.as_str()), Some(kind));
            let marker = format!("{} = {code}", kind.as_str());
            assert!(header.contains(&marker), "header missing {marker}");
        }
    }
    assert_eq!(EventKind::from_u32(1), Some(EventKind::Execve));
    assert_eq!(EventKind::from_u32(15), Some(EventKind::External));
    assert_eq!(EventKind::from_u32(17), Some(EventKind::LsmDenial));
    assert_eq!(EventKind::from_u32(18), None);
    assert_eq!(EventKind::parse("exec"), None);

    for code in 0..8u32 {
        if let Some(action) = ActionKind::from_u32(code) {
            assert_eq!(action as u32, code);
            assert_eq!(ActionKind::parse(action.as_str()), Some(action));
            let marker = format!("action {} = {code}", action.as_str());
            assert!(header.contains(&marker), "header missing {marker}");
        }
    }

    for mode in [
        Mode::Audit,
        Mode::Notify,
        Mode::Suspend,
        Mode::Enforce,
        Mode::Strict,
    ] {
        assert_eq!(Mode::parse(mode.as_str()), Some(mode));
    }
    assert_eq!(Mode::parse("kill"), None);
    assert!(!Mode::Audit.pushes_alerts());
    assert!(Mode::Notify.pushes_alerts());
    assert!(!Mode::Notify.allows_suspend());
    assert!(Mode::Suspend.allows_suspend() && !Mode::Suspend.allows_kill());
    assert!(Mode::Enforce.allows_kill() && !Mode::Enforce.allows_deny());
    assert!(Mode::Strict.allows_deny());

    for class in [
        RuntimeClass::Unknown,
        RuntimeClass::Bare,
        RuntimeClass::Container,
        RuntimeClass::XenDom0,
        RuntimeClass::XenDomU,
        RuntimeClass::OtherHypervisor,
        RuntimeClass::VirtualMachine,
        RuntimeClass::Cloud,
    ] {
        assert_eq!(RuntimeClass::parse(class.as_str()), Some(class));
    }

    for severity in [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ] {
        assert_eq!(Severity::parse(severity.as_str()), Some(severity));
    }
    assert!(Severity::Critical > Severity::High);
}

#[test]
fn allow_reasons_use_the_registry() {
    let paired = [
        (AllowReason::Protected, REASON_PROTECTED),
        (AllowReason::Whitelisted, REASON_WHITELIST),
        (AllowReason::RateLimited, REASON_RATE_LIMIT),
        (AllowReason::BelowThreshold, REASON_BELOW_THRESHOLD),
        (AllowReason::BelowCeiling, REASON_BELOW_CEILING),
        (AllowReason::NoRecommendation, REASON_NO_RECOMMENDATION),
    ];
    for (reason, code) in paired {
        assert_eq!(reason.reason_code(), code);
        let decision = ControlDecision::Allow(reason);
        assert_eq!(decision.as_str(), "allow");
        assert_eq!(decision.reason_code(), Some(code));
    }
    assert_eq!(ControlDecision::Kill.reason_code(), None);
    assert_eq!(ControlDecision::Suspend.as_str(), "suspend");
}

fn sample_event(id: u64, kind: EventKind, comm: &str, pid: i32) -> Result<Event, EventError> {
    Event {
        id,
        ts_ns: 0,
        kind,
        pid,
        tid: pid,
        ppid: 0,
        uid: 1000,
        gid: 1000,
        cgroup_id: 0,
        comm: comm.to_owned(),
        exe: None,
        runtime: RuntimeClass::Unknown,
        namespaces: Namespaces::default(),
        security: Vec::new(),
    }
    .checked()
}

#[test]
fn event_and_finding_invariants() {
    let event = sample_event(1, EventKind::Ptrace, "sample", 4242).unwrap();
    assert_eq!(event.kind, EventKind::Ptrace);
    assert_eq!(
        sample_event(0, EventKind::Exit, "x", 1).unwrap_err(),
        EventError::IdZero
    );
    assert_eq!(
        sample_event(1, EventKind::Exit, "", 1).unwrap_err(),
        EventError::Comm
    );
    assert_eq!(
        sample_event(1, EventKind::Exit, &"x".repeat(COMM_MAX + 1), 1).unwrap_err(),
        EventError::Comm
    );

    let finding = Finding::new(
        "anon_exec_after_ptrace",
        REASON_PATTERN_ANON_EXEC,
        Severity::High,
        1.0,
        FindingSource::Rule,
        ActionKind::Suspend,
        vec![1, 2, 3],
    )
    .unwrap();
    assert_eq!(finding.recommend, ActionKind::Suspend);

    assert_eq!(
        Finding::new(
            "Anon",
            1001,
            Severity::High,
            1.0,
            FindingSource::Rule,
            ActionKind::Suspend,
            vec![1]
        )
        .unwrap_err(),
        FindingError::Detector
    );
    assert_eq!(
        Finding::new(
            "model_a",
            1001,
            Severity::High,
            f32::NAN,
            FindingSource::Model,
            ActionKind::Kill,
            vec![1]
        )
        .unwrap_err(),
        FindingError::Confidence
    );
    assert!(is_stable_id("anon_exec_after_ptrace"));
    assert!(!is_stable_id("a"));
    assert!(!is_stable_id("1abc"));
}

#[test]
fn assessment_classes_match_spec_015() {
    for class in [
        AssessmentClass::Suspicious,
        AssessmentClass::Malware,
        AssessmentClass::Destabilizing,
        AssessmentClass::RemoteRoot,
        AssessmentClass::SuspiciousShell,
        AssessmentClass::ResourceAbuse,
        AssessmentClass::Other,
    ] {
        assert_eq!(AssessmentClass::parse(class.as_str()), Some(class));
        assert_eq!(class.reason_code(), 1100 + class as u32);
    }
    assert!(!AssessmentClass::Suspicious.full_report());
    assert!(AssessmentClass::Malware.full_report());
    assert!(AssessmentClass::RemoteRoot.full_report());
    assert_eq!(AssessmentClass::parse("malware_pattern"), None);
}

#[test]
fn security_models_and_event_labels() {
    for model in [
        SecurityModel::Selinux,
        SecurityModel::Apparmor,
        SecurityModel::Smack,
        SecurityModel::Tomoyo,
        SecurityModel::Bpf,
        SecurityModel::Yama,
        SecurityModel::Landlock,
        SecurityModel::Lockdown,
        SecurityModel::Ima,
        SecurityModel::Other,
    ] {
        assert_eq!(SecurityModel::parse(model.as_str()), Some(model));
    }
    let mut event = sample_event(1, EventKind::Xfrm, "xfrm", 9).unwrap();
    event.security.push(SecurityContext {
        model: SecurityModel::Selinux,
        value: "system_u:system_r:unconfined_t:s0".to_owned(),
    });
    assert!(event.check().is_ok());
    event.security[0].value.clear();
    assert_eq!(event.check(), Err(EventError::Security));
}
