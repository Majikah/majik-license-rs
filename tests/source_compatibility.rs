mod helpers;

use serde_json::Value;
use std::collections::HashSet;

const SOURCE_VECTORS: &str =
    include_str!("vectors/phase6-v1-conformance-vectors.json");
const SOURCE_PARITY: &str = include_str!("TEST_PARITY.md");

#[test]
fn published_cbor_vectors_have_unique_ids_and_valid_hex() {
    let document: Value =
        serde_json::from_str(SOURCE_VECTORS).expect("source vector JSON must parse");
    assert_eq!(
        document.get("vectorSet").and_then(Value::as_str),
        Some("MJKLIC-V1-CONFORMANCE")
    );
    assert_eq!(document.get("version").and_then(Value::as_u64), Some(1));

    let vectors = document
        .get("cborVectors")
        .and_then(Value::as_array)
        .expect("cborVectors must be an array");
    assert!(!vectors.is_empty());

    let mut ids = HashSet::new();
    for vector in vectors {
        let id = vector
            .get("id")
            .and_then(Value::as_str)
            .expect("each CBOR vector must have an id");
        assert!(ids.insert(id), "duplicate CBOR vector id: {id}");

        let encoded = vector
            .get("hex")
            .and_then(Value::as_str)
            .expect("each CBOR vector must contain hex");
        assert!(
            !hex::decode(encoded)
                .expect("CBOR vector hex must be valid")
                .is_empty(),
            "CBOR vector {id} must not be empty"
        );
    }
}

#[test]
fn published_domain_vectors_match_exact_domain_transcripts() {
    let document: Value =
        serde_json::from_str(SOURCE_VECTORS).expect("source vector JSON must parse");
    let payload = document
        .get("payloadUtf8")
        .and_then(Value::as_str)
        .expect("payloadUtf8 must be present");
    let vectors = document
        .get("domainVectors")
        .and_then(Value::as_array)
        .expect("domainVectors must be an array");
    assert!(!vectors.is_empty());

    let mut actual_ids = Vec::new();
    for vector in vectors {
        let id = vector
            .get("id")
            .and_then(Value::as_str)
            .expect("each domain vector must have an id");
        actual_ids.push(id);

        let domain = vector
            .get("domain")
            .and_then(Value::as_str)
            .expect("each domain vector must have a domain");
        let domain_hex = vector
            .get("domainHex")
            .and_then(Value::as_str)
            .expect("each domain vector must have domainHex");
        let signed_content_hex = vector
            .get("signedContentHex")
            .and_then(Value::as_str)
            .expect("each domain vector must have signedContentHex");

        assert_eq!(domain_hex, hex::encode(domain.as_bytes()));
        let expected_transcript = [domain.as_bytes(), payload.as_bytes()].concat();
        assert_eq!(signed_content_hex, hex::encode(expected_transcript));
    }

    let expected_ids = [
        "license-payload",
        "recipient-acceptance",
        "finalization",
        "activation-receipt",
        "subject-session",
        "device-session",
        "subject-enrollment",
    ];
    assert_eq!(actual_ids, expected_ids);
}

#[test]
fn source_suite_inventory_is_contiguous_and_complete() {
    let suite_ids: Vec<usize> = SOURCE_PARITY
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('|').map(str::trim);
            fields.next()?;
            fields.next()?.parse::<usize>().ok()
        })
        .collect();

    assert_eq!(suite_ids, (1..=36).collect::<Vec<_>>());
}

#[test]
fn subject_enrollment_test_material_is_deterministic() {
    use helpers::subject_enrollment::{
        deterministic_challenge_nonce, SUBJECT_ENROLLMENT_DOMAIN,
    };

    assert_eq!(
        SUBJECT_ENROLLMENT_DOMAIN,
        b"MJKLIC:SUBJECT-ENROLLMENT:V1\0"
    );

    let first = deterministic_challenge_nonce(7);
    assert_eq!(first, [7; 32]);
    assert_eq!(first, deterministic_challenge_nonce(7));
    assert_ne!(first, deterministic_challenge_nonce(8));
}
