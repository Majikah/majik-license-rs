//! Focused source-parity checks for foundational shared domain types.

use majik_license::core::types::acceptance::{
    RecipientAcceptancePolicy, SubjectProofPolicy,
};
use majik_license::core::types::audience::{AudienceContext, AudiencePolicy};
use majik_license::core::types::constraints::LicenseConstraint;
use majik_license::core::types::entitlement::{EntitlementGrant, EntitlementScope};
use majik_license::core::types::issuer::{IssuerDescriptor, TrustedIssuerKeyStatus};
use majik_license::core::types::key::{
    PublicKeyDescriptor, PublicKeyEncoding, SubjectKeyBinding,
};
use majik_license::core::types::subject::{
    LicenseSubject, SubjectIdentityDescriptor,
};
use majik_license::core::types::validity::{LicenseValidity, TimeContext};
use serde_json::json;

#[test]
fn acceptance_and_subject_proof_policies_keep_separate_discriminants() {
    let acceptance = RecipientAcceptancePolicy::Threshold { threshold: 2 };
    let subject_proof = SubjectProofPolicy::Session {
        max_age_seconds: 300,
    };

    assert_eq!(
        serde_json::to_value(acceptance).expect("serialize acceptance policy"),
        json!({"mode": "threshold", "threshold": 2})
    );
    assert_eq!(
        serde_json::to_value(subject_proof).expect("serialize subject proof policy"),
        json!({"mode": "session", "maxAgeSeconds": 300})
    );
}

#[test]
fn entitlement_scope_and_constraint_unions_preserve_source_tags() {
    let scope = EntitlementScope::Subject {
        subject_id: "subject-001".to_owned(),
    };
    let constraint = LicenseConstraint::MaxDevices {
        maximum: 3,
        subject_id: Some("subject-001".to_owned()),
    };

    assert_eq!(
        serde_json::to_value(scope).expect("serialize entitlement scope"),
        json!({"kind": "subject", "subjectId": "subject-001"})
    );
    assert_eq!(
        serde_json::to_value(constraint).expect("serialize constraint"),
        json!({"type": "max-devices", "maximum": 3, "subjectId": "subject-001"})
    );
}

#[test]
fn public_key_bindings_represent_public_material_and_omit_absent_provenance() {
    let descriptor = PublicKeyDescriptor {
        key_id: "issuer-key-01".to_owned(),
        algorithm_id: "ML-DSA-87".to_owned(),
        encoding: PublicKeyEncoding::Base64Url,
        public_key: "AQID".to_owned(),
    };
    let binding = SubjectKeyBinding {
        fingerprint: "sha256:example".to_owned(),
        keys: vec![descriptor.clone()],
        enrolled_at: None,
        enrollment_proof_id: None,
    };

    let encoded = serde_json::to_value(binding).expect("serialize key binding");
    assert_eq!(encoded["keys"][0]["encoding"], "base64url");
    assert_eq!(encoded["keys"][0]["publicKey"], "AQID");
    assert!(encoded.get("enrolledAt").is_none());
    assert!(encoded.get("enrollmentProofId").is_none());

    let subject = LicenseSubject {
        subject_id: "subject-001".to_owned(),
        identity: Some(SubjectIdentityDescriptor {
            type_name: "account".to_owned(),
            value: "account-42".to_owned(),
        }),
        key_bindings: Some(vec![SubjectKeyBinding {
            fingerprint: "sha256:example".to_owned(),
            keys: vec![descriptor],
            enrolled_at: None,
            enrollment_proof_id: None,
        }]),
        acceptance_key_binding_fingerprint: None,
        entitlements: None,
        metadata: None,
    };
    let subject_json = serde_json::to_value(subject).expect("serialize subject");
    assert_eq!(subject_json["subjectId"], "subject-001");
    assert_eq!(subject_json["identity"]["type"], "account");
    assert!(subject_json["identity"].get("typeName").is_none());
}

#[test]
fn issuer_and_time_contracts_keep_camel_case_fields_and_trust_status() {
    let issuer = IssuerDescriptor {
        issuer_id: "publisher-01".to_owned(),
        key_id: "key-01".to_owned(),
        signer_id: "signer-01".to_owned(),
        display_name: None,
    };
    let validity = LicenseValidity {
        issued_at: "2026-01-01T00:00:00Z".to_owned(),
        not_before: None,
        expires_at: None,
    };
    let time = TimeContext {
        now: "2026-01-02T00:00:00Z".to_owned(),
        trusted: true,
    };

    assert_eq!(
        serde_json::to_value(issuer).expect("serialize issuer"),
        json!({
            "issuerId": "publisher-01",
            "keyId": "key-01",
            "signerId": "signer-01"
        })
    );
    assert_eq!(
        serde_json::to_value(validity).expect("serialize validity"),
        json!({"issuedAt": "2026-01-01T00:00:00Z"})
    );
    assert_eq!(
        serde_json::to_value(time).expect("serialize time context")["trusted"],
        true
    );
    assert_eq!(
        serde_json::to_value(TrustedIssuerKeyStatus::Retired)
            .expect("serialize key status"),
        json!("retired")
    );
}

#[test]
fn audience_and_entitlement_grants_retain_their_typed_context() {
    let audience = AudienceContext {
        expected_audience: "com.example.product".to_owned(),
        policy: Some(AudiencePolicy::AnyListed),
    };
    let grant = EntitlementGrant {
        name: "export".to_owned(),
        scope: EntitlementScope::License,
        value: Some(json!({"formats": ["pdf", "cbor"]})),
        quantity: Some(5.0),
        unit: Some("exports".to_owned()),
    };

    assert_eq!(
        serde_json::to_value(audience).expect("serialize audience context"),
        json!({
            "expectedAudience": "com.example.product",
            "policy": "any-listed"
        })
    );
    assert_eq!(
        serde_json::to_value(grant).expect("serialize entitlement grant")["scope"],
        json!({"kind": "license"})
    );
}
