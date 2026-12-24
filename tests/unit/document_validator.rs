use majik_license::core::limits::LicenseLimitsOverrides;
use majik_license::core::validation::{validate_license_document_v1, CoreValidationError};
use serde_json::{json, Value};

fn base_payload() -> Value {
    json!({
        "schema": "MJKLIC-PAYLOAD",
        "schemaVersion": 1,
        "licenseId": "license-001",
        "issuer": {
            "issuerId": "publisher.example",
            "keyId": "issuer-key",
            "signerId": "issuer-fingerprint"
        },
        "audience": ["com.publisher.desktop"],
        "subjects": [{"subjectId":"subject-001"}],
        "entitlements": [],
        "validity": {"issuedAt":"2026-01-01T00:00:00.000Z"},
        "acceptancePolicy": {"mode":"none"},
        "activationPolicy": {"mode":"none"}
    })
}

fn base_document() -> Value {
    json!({
        "format":"MJKLIC",
        "protocolVersion":1,
        "containerVersion":1,
        "payload":base_payload(),
        "proofs":{
            "signatureEnvelope":{
                "version":2,
                "signatures":[{"details":{"role":"issuer"}}]
            }
        }
    })
}

#[test]
fn validates_v1_document_and_signature_v2_envelope_separately() {
    let value = validate_license_document_v1(&base_document(), None).unwrap();
    assert_eq!(value.protocol_version, 1);
    assert_eq!(value.container_version, 1);
    assert_eq!(value.proofs.signature_envelope.version, 2);
}

#[test]
fn accepts_outer_display_metadata_separate_from_signed_payload() {
    let mut input = base_document();
    input["metadata"] = json!({
        "software":{"name":"Display Software","version":"1.0"},
        "issuer":{"name":"Unverified Publisher Label"},
        "application":{"name":"Display Application"},
        "com.example.channel":"stable"
    });
    let validated = validate_license_document_v1(&input, None).unwrap();
    assert!(validated.metadata.is_some());
    assert_eq!(validated.payload.license_id, "license-001");
}

#[test]
fn rejects_bad_outer_metadata_and_secret_fields_in_nested_proof_data() {
    let mut bad_metadata = base_document();
    bad_metadata["metadata"] = json!({
        "software":{"name":"Software"},
        "issuer":{"name":"Publisher"},
        "application":{"name":"Application"},
        "com.example.privateKey":"not-allowed"
    });
    assert!(validate_license_document_v1(&bad_metadata, None).is_err());

    let mut secret_proof = base_document();
    secret_proof["proofs"]["signatureEnvelope"]["privateKey"] = json!("not-allowed");
    assert!(validate_license_document_v1(&secret_proof, None).is_err());

    for field in [
        "privateEncryptionKey",
        "api_secret",
        "symmetricDerivedSecret",
    ] {
        let mut nested_secret = base_document();
        nested_secret["proofs"]["signatureEnvelope"][field] = json!("not-allowed");
        assert!(
            validate_license_document_v1(&nested_secret, None).is_err(),
            "{field}"
        );
    }
}

#[test]
fn requires_a_mandatory_signature_and_signature_proof_limit() {
    let mut no_signature = base_document();
    no_signature["proofs"]["signatureEnvelope"]["signatures"] = json!([]);
    assert!(matches!(
        validate_license_document_v1(&no_signature, None),
        Err(CoreValidationError::Limit(_))
    ));

    let mut over_limit = base_document();
    over_limit["proofs"]["signatureEnvelope"]["signatures"] =
        json!([{"role":"issuer"},{"role":"recipient"}]);
    let limits = LicenseLimitsOverrides {
        max_signature_proofs: Some(1),
        ..LicenseLimitsOverrides::default()
    };
    assert!(validate_license_document_v1(&over_limit, Some(&limits)).is_err());
}

#[test]
fn rejects_unsupported_document_and_envelope_versions() {
    let mut protocol = base_document();
    protocol["protocolVersion"] = json!(2);
    assert!(matches!(
        validate_license_document_v1(&protocol, None),
        Err(CoreValidationError::UnsupportedVersion(_))
    ));

    let mut container = base_document();
    container["containerVersion"] = json!(2);
    assert!(validate_license_document_v1(&container, None).is_err());

    let mut envelope = base_document();
    envelope["proofs"]["signatureEnvelope"]["version"] = json!(1);
    assert!(validate_license_document_v1(&envelope, None).is_err());
}

#[test]
fn bounds_aggregate_nodes_nesting_depth_and_document_bytes() {
    let document = base_document();
    let nodes = LicenseLimitsOverrides {
        max_nodes: Some(4),
        ..LicenseLimitsOverrides::default()
    };
    assert!(validate_license_document_v1(&document, Some(&nodes)).is_err());

    let depth = LicenseLimitsOverrides {
        max_nesting_depth: Some(2),
        ..LicenseLimitsOverrides::default()
    };
    assert!(validate_license_document_v1(&document, Some(&depth)).is_err());

    let bytes = LicenseLimitsOverrides {
        max_document_bytes: Some(128),
        ..LicenseLimitsOverrides::default()
    };
    assert!(validate_license_document_v1(&document, Some(&bytes)).is_err());
}

#[test]
fn rejects_finalization_attestation_that_does_not_match_document_payload() {
    let mut document = base_document();
    document["proofs"]["finalizationAttestation"] = json!({
        "statement":{
            "protocolVersion":1,
            "payloadSchemaVersion":1,
            "containerVersion":1,
            "licenseId":"another-license",
            "issuerId":"publisher.example",
            "payloadDigest":{"algorithm":"sha-256","value":"digest"},
            "sealedEnvelopeDigest":{"algorithm":"sha-256","value":"digest"},
            "sealHash":{"algorithm":"sha-256","value":"digest"},
            "sealTimestamp":"2026-01-01T00:00:00.000Z",
            "sealedBy":"issuer-fingerprint",
            "requiredAlgorithms":["classic:ed25519"],
            "finalizedAt":"2026-01-01T00:00:00.000Z"
        },
        "issuerSignature":{"version":2}
    });
    assert!(validate_license_document_v1(&document, None).is_err());
}

#[test]
fn rejects_finalization_context_mismatched_by_issuer_as_well_as_license() {
    let mut document = base_document();
    document["proofs"]["finalizationAttestation"] = json!({
        "statement":{
            "protocolVersion":1,
            "payloadSchemaVersion":1,
            "containerVersion":1,
            "licenseId":"license-001",
            "issuerId":"another-publisher",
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
    assert!(validate_license_document_v1(&document, None).is_err());
}

#[test]
fn preserves_signature_envelope_additional_data_as_a_detached_snapshot() {
    let mut document = base_document();
    document["proofs"]["signatureEnvelope"]["custom"] = json!({"details":{"role":"issuer"}});
    let validated = validate_license_document_v1(&document, None).unwrap();
    assert_eq!(
        validated.proofs.signature_envelope.additional_fields["custom"]["details"]["role"],
        json!("issuer")
    );
    document["proofs"]["signatureEnvelope"]["custom"]["details"]["role"] = json!("mutated");
    assert_eq!(
        validated.proofs.signature_envelope.additional_fields["custom"]["details"]["role"],
        json!("issuer")
    );
}

#[test]
fn accepts_a_matching_finalization_attestation_as_structural_data() {
    let mut document = base_document();
    document["proofs"]["finalizationAttestation"] = json!({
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
    let validated = validate_license_document_v1(&document, None).unwrap();
    assert!(validated.proofs.finalization_attestation.is_some());
}
