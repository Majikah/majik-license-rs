use majik_license::core::model::{LicenseDocumentModel, MajikLicense, MajikLicenseDraft};
use majik_license::core::schema::SchemaVersionDescriptor;
use majik_license::core::types::document::LicenseLifecycleState;
use serde_json::{json, Value};

fn base_payload() -> Value {
    json!({
        "schema":"MJKLIC-PAYLOAD",
        "schemaVersion":1,
        "licenseId":"license-001",
        "issuer":{"issuerId":"publisher.example","keyId":"issuer-key","signerId":"issuer-fingerprint"},
        "audience":["com.publisher.desktop"],
        "subjects":[{
            "subjectId":"subject-001",
            "entitlements":[{
                "name":"feature.subject",
                "scope":{"kind":"subject","subjectId":"subject-001"},
                "quantity":1
            }]
        }],
        "entitlements":[{
            "name":"feature.license",
            "scope":{"kind":"license"},
            "value":true
        }],
        "validity":{"issuedAt":"2026-01-01T00:00:00.000Z"},
        "acceptancePolicy":{"mode":"none"},
        "activationPolicy":{"mode":"none"}
    })
}

fn base_document() -> Value {
    json!({
        "format":"MJKLIC",
        "protocolVersion":1,
        "containerVersion":1,
        "payload":base_payload(),
        "proofs":{"signatureEnvelope":{"version":2,"signatures":[{}]}}
    })
}

#[test]
fn draft_snapshots_payload_and_supports_immutable_replacement() {
    let mut input = base_payload();
    let draft = MajikLicenseDraft::create(&input, None).unwrap();
    input["issuer"]["issuerId"] = json!("attacker.example");

    assert_eq!(draft.payload().issuer.issuer_id, "publisher.example");
    assert_eq!(draft.to_json().issuer.issuer_id, "publisher.example");

    let replacement = draft
        .with_payload(&{
            let mut changed = base_payload();
            changed["licenseId"] = json!("license-002");
            changed
        })
        .unwrap();
    assert_eq!(replacement.payload().license_id, "license-002");
    assert_eq!(draft.payload().license_id, "license-001");
}

#[test]
fn draft_metadata_remains_outside_payload_and_can_be_replaced_or_removed() {
    let draft = MajikLicenseDraft::create(&base_payload(), None).unwrap();
    let metadata = json!({
        "software":{"name":"Software"},
        "issuer":{"name":"Publisher"},
        "application":{"name":"Application"},
        "com.example.channel":"stable"
    });
    let with_metadata = draft.with_metadata(Some(&metadata)).unwrap();
    assert!(with_metadata.metadata().is_some());
    assert_eq!(with_metadata.payload(), draft.payload());

    let replacement = json!({
        "software":{"name":"Software"},
        "issuer":{"name":"Publisher"},
        "application":{"name":"Application"},
        "description":"replacement"
    });
    let updated = with_metadata.with_metadata(Some(&replacement)).unwrap();
    assert_eq!(
        updated.metadata().unwrap().description.as_deref(),
        Some("replacement")
    );
    let removed = updated.with_metadata(None).unwrap();
    assert!(removed.metadata().is_none());
}

#[test]
fn document_model_derives_lifecycle_and_exposes_version_descriptor() {
    let input = base_document();
    let license = MajikLicense::from_document(&input, None).unwrap();

    assert_eq!(license.lifecycle_state(), LicenseLifecycleState::Pending);
    assert!(license.is_pending());
    assert!(!license.is_finalized());
    assert_eq!(
        license.protocol_descriptor(),
        SchemaVersionDescriptor {
            protocol_version: 1,
            payload_schema_version: 1,
            container_version: 1
        }
    );
    assert_eq!(license.document().format, "MJKLIC");
    assert_eq!(license.payload().license_id, "license-001");
    assert_eq!(license.to_json().payload.license_id, "license-001");
}

#[test]
fn finalization_attestation_presence_is_the_only_document_lifecycle_signal() {
    let mut pending = base_document();
    pending["proofs"]["finalizationAttestation"] = json!({
        "statement":{
            "protocolVersion":1,
            "payloadSchemaVersion":1,
            "containerVersion":1,
            "licenseId":"license-001",
            "issuerId":"publisher.example",
            "payloadDigest":{"algorithm":"sha-256","value":"payload-digest"},
            "sealedEnvelopeDigest":{"algorithm":"sha-256","value":"envelope-digest"},
            "sealHash":{"algorithm":"sha-256","value":"seal-hash"},
            "sealTimestamp":"2026-01-01T00:00:00.000Z",
            "sealedBy":"issuer-fingerprint",
            "requiredAlgorithms":["classic:ed25519"],
            "finalizedAt":"2026-01-01T00:00:01.000Z"
        },
        "issuerSignature":{"version":2}
    });
    let finalized = MajikLicense::from_document(&pending, None).unwrap();
    assert_eq!(
        finalized.lifecycle_state(),
        LicenseLifecycleState::Finalized
    );
    assert!(finalized.is_finalized());
    assert!(!finalized.is_pending());
}

#[test]
fn metadata_replacement_does_not_change_document_claims_or_proofs() {
    let license = MajikLicense::from_document(&base_document(), None).unwrap();
    let metadata = json!({
        "software":{"name":"Software"},
        "issuer":{"name":"Publisher"},
        "application":{"name":"Application"},
        "com.example.channel":"stable"
    });
    let updated = license.with_metadata(Some(&metadata)).unwrap();
    assert_eq!(updated.payload(), license.payload());
    assert_eq!(updated.document().proofs, license.document().proofs);
    assert!(updated.metadata().is_some());

    let removed = updated.with_metadata(None).unwrap();
    assert!(removed.metadata().is_none());
    assert_eq!(removed.payload(), license.payload());
    assert_eq!(removed.document().proofs, license.document().proofs);
}

#[test]
fn entitlement_helpers_are_claim_presence_only_and_scope_aware() {
    let license = MajikLicense::from_document(&base_document(), None).unwrap();
    assert!(license.has_entitlement("feature.license", None));
    assert!(!license.has_entitlement("feature.subject", None));
    assert!(license.has_entitlement("feature.subject", Some("subject-001")));
    assert_eq!(license.entitlements(None).len(), 1);
    assert_eq!(license.entitlements(Some("subject-001")).len(), 2);
    assert!(license.entitlements(Some("missing")).is_empty());
}

#[test]
fn the_document_model_trait_exposes_protocol_neutral_contracts() {
    let license = MajikLicense::from_document(&base_document(), None).unwrap();
    assert_eq!(license.protocol_descriptor().protocol_version, 1);
    assert_eq!(LicenseDocumentModel::document(&license).format, "MJKLIC");
    assert_eq!(
        LicenseDocumentModel::payload(&license).license_id,
        "license-001"
    );
}
