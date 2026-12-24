use crate::phase4_fixture::{draft_claims, pending_document};
use majik_license::core::limits::LicenseLimitsOverrides;
use majik_license::factory::{
    FactoryOptions, LicenseDocumentCodecs, MajikLicenseFactory, SerializationFormat,
};
use serde_json::{json, Value};

#[test]
fn factory_parses_and_round_trips_strict_json_and_mjklic_cbor() {
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    let source = pending_document();
    let license = factory.from_json(&source).unwrap();
    let json = factory.stringify_json(&license).unwrap();
    assert_eq!(
        factory.parse_json(&json).unwrap().to_json(),
        license.to_json()
    );
    let bytes = factory.to_cbor(&license).unwrap();
    assert_eq!(
        factory.parse_cbor(&bytes).unwrap().to_json(),
        license.to_json()
    );
    assert_eq!(
        factory
            .parse(&bytes, SerializationFormat::Mjklic)
            .unwrap()
            .to_json(),
        license.to_json()
    );
    assert_eq!(
        factory
            .parse(&bytes, SerializationFormat::Cbor)
            .unwrap()
            .to_json(),
        license.to_json()
    );
}
#[test]
fn factory_creates_validated_single_multi_and_perpetual_drafts() {
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    let mut single = draft_claims("single-license");
    single
        .as_object_mut()
        .unwrap()
        .insert("subject".into(), json!({"subjectId":"subject-1"}));
    let single = factory.create_single_user_license_draft(&single).unwrap();
    assert_eq!(single.payload().subjects.len(), 1);
    assert_eq!(single.payload().subjects[0].subject_id, "subject-1");

    let mut multi = draft_claims("multi-license");
    multi.as_object_mut().unwrap().insert(
        "subjects".into(),
        json!([{"subjectId":"subject-1"},{"subjectId":"subject-2"}]),
    );
    let multi = factory.create_multi_user_license_draft(&multi).unwrap();
    assert_eq!(multi.payload().subjects.len(), 2);

    let perpetual = factory
        .create_perpetual_license_draft(&draft_claims("perpetual-license"))
        .unwrap();
    assert!(perpetual.payload().validity.expires_at.is_none());
}
#[test]
fn factory_rejects_invalid_profiles_duplicate_json_keys_and_unsupported_versions() {
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    assert!(factory
        .create_single_user_license_draft(&draft_claims("missing-subject"))
        .is_err());
    let mut one = draft_claims("one-subject");
    one.as_object_mut()
        .unwrap()
        .insert("subjects".into(), json!([{"subjectId":"subject-1"}]));
    assert!(factory.create_multi_user_license_draft(&one).is_err());
    let mut expiring = draft_claims("perpetual-invalid");
    expiring["validity"]["expiresAt"] = Value::String("2027-01-01T00:00:00.000Z".into());
    assert!(factory.create_perpetual_license_draft(&expiring).is_err());
    assert!(factory
        .parse_json(r#"{"format":"MJKLIC","format":"MJKLIC"}"#)
        .is_err());
    let mut unsupported = pending_document();
    unsupported["protocolVersion"] = Value::from(2);
    assert!(factory
        .parse_json(&serde_json::to_string(&unsupported).unwrap())
        .is_err());
}
#[test]
fn factory_enforces_application_document_limits_before_parsing() {
    let factory = MajikLicenseFactory::with_options(
        LicenseDocumentCodecs::default(),
        FactoryOptions {
            limits: Some(LicenseLimitsOverrides {
                max_document_bytes: Some(8),
                ..LicenseLimitsOverrides::default()
            }),
        },
    )
    .unwrap();
    assert!(factory.parse_json(r#"{"format":"MJKLIC"}"#).is_err());
    assert!(factory.parse_cbor(&[0xa0; 9]).is_err());
}
