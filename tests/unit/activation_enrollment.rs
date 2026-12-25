use majik_license::activation::{
    compute_activation_recipient_key_binding_digest_v1,
    encode_activation_recipient_key_proof_statement_v1,
};
use majik_license::core::cbor::CborV1Codec;
use majik_license::core::limits::DEFAULT_LICENSE_LIMITS;
use majik_license::core::types::activation::ActivationRecipientKeyProofStatementV1;
use majik_license::core::types::key::{PublicKeyDescriptor, PublicKeyEncoding, SubjectKeyBinding};
use majik_license::core::types::proofs::LicenseDigest;

fn binding() -> SubjectKeyBinding {
    SubjectKeyBinding {
        fingerprint: "recipient-fingerprint".to_owned(),
        keys: vec![
            PublicKeyDescriptor {
                key_id: "classic:ed25519".to_owned(),
                algorithm_id: "classic:ed25519".to_owned(),
                encoding: PublicKeyEncoding::Base64Url,
                public_key: "YWJj".to_owned(),
            },
            PublicKeyDescriptor {
                key_id: "pq:ml-dsa-87".to_owned(),
                algorithm_id: "pq:ml-dsa-87".to_owned(),
                encoding: PublicKeyEncoding::Base64Url,
                public_key: "ZGVm".to_owned(),
            },
        ],
        enrolled_at: None,
        enrollment_proof_id: None,
    }
}

fn statement() -> ActivationRecipientKeyProofStatementV1 {
    ActivationRecipientKeyProofStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        purpose: "enroll-recipient-key-at-activation".to_owned(),
        license_id: "license-001".to_owned(),
        finalized_license_digest: LicenseDigest {
            algorithm: "sha-256".to_owned(),
            value: "01".repeat(32),
        },
        issuer_id: "publisher.example".to_owned(),
        activation_authority:
            majik_license::core::types::activation::ActivationAuthorityDescriptor {
                authority_id: "activation.example".to_owned(),
                key_id: "activation-key".to_owned(),
            },
        subject_id: "subject-001".to_owned(),
        recipient_key_fingerprint: "recipient-fingerprint".to_owned(),
        recipient_key_binding_digest: LicenseDigest {
            algorithm: "sha-256".to_owned(),
            value: "02".repeat(32),
        },
        required_algorithms: vec!["classic:ed25519".to_owned()],
        challenge_id: "challenge-001".to_owned(),
        nonce: vec![11; 32],
        challenge_issued_at: "2026-12-25T00:00:00.000Z".to_owned(),
        challenge_expires_at: "2026-12-25T00:05:00.000Z".to_owned(),
        proved_at: "2026-12-25T00:01:00.000Z".to_owned(),
    }
}

#[test]
fn activation_recipient_key_set_digest_is_order_independent() {
    let codec = CborV1Codec::new();
    let first = compute_activation_recipient_key_binding_digest_v1(
        &binding(),
        &codec,
        DEFAULT_LICENSE_LIMITS,
    )
    .unwrap();
    let mut reversed = binding();
    reversed.keys.reverse();
    let second = compute_activation_recipient_key_binding_digest_v1(
        &reversed,
        &codec,
        DEFAULT_LICENSE_LIMITS,
    )
    .unwrap();
    assert_eq!(first, second);
}

#[test]
fn activation_recipient_key_set_digest_changes_when_a_public_key_changes() {
    let codec = CborV1Codec::new();
    let first = compute_activation_recipient_key_binding_digest_v1(
        &binding(),
        &codec,
        DEFAULT_LICENSE_LIMITS,
    )
    .unwrap();
    let mut changed = binding();
    changed.keys[0].public_key = "YWJk".to_owned();
    let second = compute_activation_recipient_key_binding_digest_v1(
        &changed,
        &codec,
        DEFAULT_LICENSE_LIMITS,
    )
    .unwrap();
    assert_ne!(first, second);
}

#[test]
fn activation_enrollment_nonce_is_encoded_as_a_cbor_byte_string() {
    use ciborium::value::Value as CborValue;
    let codec = CborV1Codec::new();
    let bytes = encode_activation_recipient_key_proof_statement_v1(
        &statement(),
        &codec,
        DEFAULT_LICENSE_LIMITS,
    )
    .unwrap();
    let decoded: CborValue = ciborium::de::from_reader(bytes.as_slice()).unwrap();
    let CborValue::Map(entries) = decoded else {
        panic!("expected map")
    };
    let nonce = entries
        .iter()
        .find_map(|(key, value)| match key {
            CborValue::Text(key) if key == "nonce" => Some(value),
            _ => None,
        })
        .unwrap();
    assert_eq!(nonce, &CborValue::Bytes(vec![11; 32]));
}

#[test]
fn activation_key_binding_rejects_duplicate_or_noncanonical_descriptors() {
    let codec = CborV1Codec::new();
    let mut invalid = binding();
    invalid.keys[1].algorithm_id = invalid.keys[0].algorithm_id.clone();
    invalid.keys[1].key_id = invalid.keys[0].key_id.clone();
    assert!(compute_activation_recipient_key_binding_digest_v1(
        &invalid,
        &codec,
        DEFAULT_LICENSE_LIMITS,
    )
    .is_err());
}
