use majik_license::core::errors::MajikLicenseErrorCategory;
use majik_license::core::limits::{
    parse_license_limits_overrides, resolve_license_limits, LicenseLimitsError,
    LicenseLimitsOverrides, DEFAULT_LICENSE_LIMITS, HARD_LICENSE_LIMITS,
    MAX_SUBJECT_SESSION_PROOF_AGE_SECONDS,
};
use serde_json::json;

#[test]
fn uses_protocol_hard_ceilings_by_default() {
    let limits = resolve_license_limits(None).expect("default limits must resolve");
    assert_eq!(limits, HARD_LICENSE_LIMITS);
    assert_eq!(DEFAULT_LICENSE_LIMITS, HARD_LICENSE_LIMITS);
}

#[test]
fn allows_applications_to_configure_stricter_values() {
    let overrides = LicenseLimitsOverrides {
        max_subjects: Some(20),
        max_document_bytes: Some(1024),
        ..LicenseLimitsOverrides::default()
    };
    let limits = resolve_license_limits(Some(&overrides)).expect("stricter limits must resolve");

    assert_eq!(limits.max_subjects(), 20);
    assert_eq!(limits.max_document_bytes(), 1024);
    assert_eq!(
        limits.max_payload_bytes(),
        HARD_LICENSE_LIMITS.max_payload_bytes()
    );
}

#[test]
fn does_not_allow_applications_to_raise_a_protocol_hard_ceiling() {
    let overrides = LicenseLimitsOverrides {
        max_subjects: Some(HARD_LICENSE_LIMITS.max_subjects() as u64 + 1),
        ..LicenseLimitsOverrides::default()
    };
    let error = resolve_license_limits(Some(&overrides)).expect_err("raised ceiling must fail");

    match error {
        LicenseLimitsError::Limit(error) => {
            assert_eq!(error.code(), "INPUT_LIMIT_EXCEEDED");
            assert_eq!(error.category(), MajikLicenseErrorCategory::Limit);
            let context = error
                .context()
                .expect("limit failures include safe context");
            assert_eq!(context.get("limit"), Some(&"maxSubjects".into()));
        }
        LicenseLimitsError::Input(_) => panic!("expected a hard-ceiling error"),
    }
}

#[test]
fn rejects_zero_negative_and_non_integer_limits() {
    let zero = parse_license_limits_overrides(&json!({"maxSubjects": 0}))
        .expect("zero is an integer and is checked by the resolver");
    assert!(matches!(
        resolve_license_limits(Some(&zero)),
        Err(LicenseLimitsError::Input(_))
    ));

    for invalid in [
        json!({"maxSubjects": -1}),
        json!({"maxSubjects": 1.5}),
        json!({"maxSubjects": 9007199254740992_u64}),
    ] {
        assert!(parse_license_limits_overrides(&invalid).is_err());
    }
}

#[test]
fn rejects_unknown_limit_names_and_non_object_configuration() {
    assert!(parse_license_limits_overrides(&json!({"maxUnknown": 1})).is_err());
    assert!(parse_license_limits_overrides(&json!([])).is_err());
    assert!(parse_license_limits_overrides(&json!(null)).is_err());
}

#[test]
fn resolved_limits_are_immutable_and_proof_age_matches_v1_ceiling() {
    let limits = resolve_license_limits(None).expect("default limits must resolve");
    assert_eq!(limits.max_subjects(), 1024);
    assert_eq!(limits.max_nodes(), 100_000);
    assert_eq!(MAX_SUBJECT_SESSION_PROOF_AGE_SECONDS, 86_400);
}
