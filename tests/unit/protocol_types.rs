//! Focused source-parity checks for MJKLIC V1 payload, document, and proof records.

use majik_license::core::types::acceptance::RecipientAcceptancePolicy;
use majik_license::core::types::activation::{
    ActivationReceiptStatementV1, ActivationReceiptV1, ActivationStatus, LicenseActivationPolicyV1,
    MAX_ACTIVATION_ENROLLMENT_CHALLENGE_AGE_SECONDS,
};
use majik_license::core::types::device::{
    DeviceBindingPolicy, DeviceProofChallengeConsumptionResult,
    MAX_DEVICE_PROOF_CHALLENGE_AGE_SECONDS,
};
use majik_license::core::types::document::{LicenseLifecycleState, MjklicDocumentV1};
use majik_license::core::types::extensions::LicenseExtension;
use majik_license::core::types::license_metadata::{
    LicenseApplicationMetadata, LicenseIssuerMetadata, LicenseMetadata, LicenseSoftwareMetadata,
};
use majik_license::core::types::payload::LicensePayloadV1;
use majik_license::core::types::proofs::{
    LicenseDigest, LicenseProofBundleV1, MajikLicenseFinalizationStatementV1,
    MajikSignatureEnvelopeV2Data, RecipientAcceptanceStatementV1,
};
use majik_license::core::types::revocation::{
    LicenseRelationship, RevocationStatus, RevocationStatusValue,
};
use majik_license::core::types::subject_enrollment::{
    SubjectEnrollmentChallengeConsumptionResult, MAX_SUBJECT_ENROLLMENT_CHALLENGE_AGE_SECONDS,
};
use majik_license::core::types::subject_proof::SubjectSessionChallengeConsumptionResult;
use serde_json::json;
use std::collections::BTreeMap;

fn digest() -> LicenseDigest {
    LicenseDigest {
        algorithm: "SHA-256".to_owned(),
        value: "AQID".to_owned(),
    }
}

fn metadata() -> LicenseMetadata {
    LicenseMetadata {
        software: LicenseSoftwareMetadata {
            name: "Software".to_owned(),
            identifier: None,
            version: None,
            vendor: None,
            description: None,
            website_url: None,
            logo_url: None,
        },
        issuer: LicenseIssuerMetadata {
            name: "Publisher".to_owned(),
            website_url: None,
            support_url: None,
            privacy_policy_url: None,
            terms_of_service_url: None,
        },
        application: LicenseApplicationMetadata {
            name: "Application".to_owned(),
            identifier: None,
            version: None,
            build: None,
            channel: None,
            website_url: None,
            icon_url: None,
        },
        platform: None,
        description: None,
        custom_fields: BTreeMap::from([("com.example.tier".to_owned(), json!("pro"))])
            .into_iter()
            .collect(),
    }
}

#[test]
fn activation_policy_status_and_receipt_are_separate_contracts() {
    assert_eq!(
        serde_json::to_value(LicenseActivationPolicyV1::Required).unwrap(),
        json!({"mode": "required"})
    );
    assert_eq!(
        serde_json::to_value(ActivationStatus::NotRequired).unwrap(),
        json!("not-required")
    );
    assert_eq!(ActivationStatus::Activated.as_str(), "activated");
    assert_eq!(MAX_ACTIVATION_ENROLLMENT_CHALLENGE_AGE_SECONDS, 300);

    let statement = ActivationReceiptStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        purpose: "activate-license".to_owned(),
        license_id: "lic-1".to_owned(),
        finalized_license_digest: digest(),
        issuer_id: "issuer-1".to_owned(),
        activation_authority:
            majik_license::core::types::activation::ActivationAuthorityDescriptor {
                authority_id: "authority-1".to_owned(),
                key_id: "key-1".to_owned(),
            },
        subject_id: "subject-1".to_owned(),
        recipient_key_binding: majik_license::core::types::key::SubjectKeyBinding {
            fingerprint: "fp-1".to_owned(),
            keys: vec![],
            enrolled_at: None,
            enrollment_proof_id: None,
        },
        recipient_key_fingerprint: "fp-1".to_owned(),
        required_algorithms: vec!["ML-DSA-87".to_owned()],
        device_key_fingerprint: None,
        activation_id: "act-1".to_owned(),
        challenge_id: "challenge-1".to_owned(),
        activated_at: "2026-12-24T00:00:00Z".to_owned(),
        expires_at: None,
        seat_reference: None,
        activation_scope: None,
    };
    let receipt = ActivationReceiptV1 {
        format: "MJKLIC-ACTIVATION-RECEIPT".to_owned(),
        version: 1,
        statement,
        authority_signature: Default::default(),
    };
    let encoded = serde_json::to_value(receipt).unwrap();
    assert_eq!(encoded["format"], "MJKLIC-ACTIVATION-RECEIPT");
    assert_eq!(encoded["statement"]["purpose"], "activate-license");
    assert!(encoded["statement"].get("deviceKeyFingerprint").is_none());
}

#[test]
fn device_policy_and_consumption_results_preserve_source_tags() {
    let policy = DeviceBindingPolicy::RegisteredKey {
        required: true,
        allowed_fingerprints: Some(vec!["fp-1".to_owned()]),
    };
    assert_eq!(
        serde_json::to_value(policy).unwrap(),
        json!({
            "mode": "registered-key",
            "required": true,
            "allowedFingerprints": ["fp-1"]
        })
    );
    assert_eq!(
        serde_json::to_value(DeviceProofChallengeConsumptionResult::ReplayDetected).unwrap(),
        json!({"status": "replay-detected"})
    );
    assert_eq!(MAX_DEVICE_PROOF_CHALLENGE_AGE_SECONDS, 300);
}

#[test]
fn revocation_and_relationship_types_keep_distinct_outcomes() {
    let status = RevocationStatus {
        revocation_id: "rev-1".to_owned(),
        license_id: "lic-1".to_owned(),
        issuer_id: "issuer-1".to_owned(),
        status: RevocationStatusValue::Unknown,
        checked_at: "2026-12-24T00:00:00Z".to_owned(),
        expires_at: "2026-12-24T00:05:00Z".to_owned(),
    };
    assert_eq!(
        serde_json::to_value(status).unwrap()["status"],
        json!("unknown")
    );
    let relation = LicenseRelationship::Supersedes {
        license_id: "lic-old".to_owned(),
        reason: Some("renewal".to_owned()),
    };
    assert_eq!(
        serde_json::to_value(relation).unwrap(),
        json!({"kind": "supersedes", "licenseId": "lic-old", "reason": "renewal"})
    );
}

#[test]
fn enrollment_and_session_challenge_results_are_tagged_and_separate() {
    assert_eq!(MAX_SUBJECT_ENROLLMENT_CHALLENGE_AGE_SECONDS, 300);
    assert_eq!(
        serde_json::to_value(
            SubjectEnrollmentChallengeConsumptionResult::AlreadyConsumed {
                consumed_at: "2026-12-24T00:00:00Z".to_owned()
            }
        )
        .unwrap(),
        json!({
            "status": "already-consumed",
            "consumedAt": "2026-12-24T00:00:00Z"
        })
    );
    assert_eq!(
        serde_json::to_value(SubjectSessionChallengeConsumptionResult::ChallengeBindingMismatch)
            .unwrap(),
        json!({"status": "challenge-binding-mismatch"})
    );
}

#[test]
fn document_proof_payload_and_metadata_contracts_compose() {
    let envelope = MajikSignatureEnvelopeV2Data {
        version: 2,
        additional_fields: Default::default(),
    };
    let proof_bundle = LicenseProofBundleV1 {
        signature_envelope: envelope,
        finalization_attestation: None,
    };
    let payload = LicensePayloadV1 {
        schema: "MJKLIC-PAYLOAD".to_owned(),
        schema_version: 1,
        license_id: "lic-1".to_owned(),
        issuer: majik_license::core::types::issuer::IssuerDescriptor {
            issuer_id: "issuer-1".to_owned(),
            key_id: "key-1".to_owned(),
            signer_id: "signer-1".to_owned(),
            display_name: None,
        },
        audience: vec!["com.example.app".to_owned()],
        subjects: vec![],
        entitlements: vec![],
        constraints: None,
        validity: majik_license::core::types::validity::LicenseValidity {
            issued_at: "2026-12-24T00:00:00Z".to_owned(),
            not_before: None,
            expires_at: None,
        },
        acceptance_policy: RecipientAcceptancePolicy::None,
        activation_policy: LicenseActivationPolicyV1::None,
        subject_proof_policy: None,
        device_binding_policy: None,
        revocation: None,
        relationships: None,
        extensions: Some(vec![LicenseExtension {
            namespace: "com.example.policy".to_owned(),
            critical: true,
            value: json!({"policy": "example"}),
        }]),
    };
    let document = MjklicDocumentV1 {
        format: "MJKLIC".to_owned(),
        protocol_version: 1,
        container_version: 1,
        payload,
        proofs: proof_bundle,
        metadata: Some(metadata()),
    };
    let encoded = serde_json::to_value(document).unwrap();

    assert_eq!(encoded["format"], "MJKLIC");
    assert_eq!(
        encoded["payload"]["activationPolicy"],
        json!({"mode": "none"})
    );
    assert!(encoded["payload"]["extensions"][0]["critical"]
        .as_bool()
        .expect("critical extension flag"));
    assert_eq!(encoded["metadata"]["software"]["name"], "Software");
    assert_eq!(encoded["metadata"]["com.example.tier"], "pro");
    assert_eq!(
        serde_json::to_value(LicenseLifecycleState::Pending).unwrap(),
        json!("pending")
    );
}

#[test]
fn purpose_statements_keep_explicit_context_and_digest_fields() {
    let acceptance = RecipientAcceptanceStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        purpose: "accept-license".to_owned(),
        license_id: "lic-1".to_owned(),
        issuer_id: "issuer-1".to_owned(),
        issuer_key_id: "key-1".to_owned(),
        payload_digest: digest(),
        audience: vec!["com.example.app".to_owned()],
        subject_id: "subject-1".to_owned(),
        subject_key_fingerprint: "fp-1".to_owned(),
        required_algorithms: vec!["ML-DSA-87".to_owned()],
        accepted_at: "2026-12-24T00:00:00Z".to_owned(),
    };
    let acceptance_json = serde_json::to_value(acceptance).unwrap();
    assert_eq!(acceptance_json["purpose"], "accept-license");
    assert_eq!(acceptance_json["subjectKeyFingerprint"], "fp-1");

    let finalization = MajikLicenseFinalizationStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        license_id: "lic-1".to_owned(),
        issuer_id: "issuer-1".to_owned(),
        payload_digest: digest(),
        sealed_envelope_digest: digest(),
        seal_hash: digest(),
        seal_timestamp: "2026-12-24T00:01:00Z".to_owned(),
        sealed_by: "signer-1".to_owned(),
        required_algorithms: vec!["ML-DSA-87".to_owned()],
        finalized_at: "2026-12-24T00:01:00Z".to_owned(),
    };
    let finalization_json = serde_json::to_value(finalization).unwrap();
    assert_eq!(
        finalization_json["sealedEnvelopeDigest"]["algorithm"],
        "SHA-256"
    );
    assert_eq!(finalization_json["finalizedAt"], "2026-12-24T00:01:00Z");
}
