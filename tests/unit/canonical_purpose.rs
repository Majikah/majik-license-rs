use crate::phase4_fixture::pending_document;
use ciborium::value::Value;
use majik_license::core::cbor::{
    CborDecodeOptions, CborMapKeys, CborProfile, CborV1Codec, DeterministicCborCodec,
};
use majik_license::core::limits::DEFAULT_LICENSE_LIMITS;
use majik_license::protocol::v1::{DeterministicCborV1PayloadCanonicalizer, V1SigningPurpose};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorSet {
    payload_utf8: String,
    domain_vectors: Vec<DomainVector>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DomainVector {
    id: String,
    domain: String,
    domain_hex: String,
    signed_content_hex: String,
}
fn purpose(id: &str) -> Option<V1SigningPurpose> {
    match id {
        "license-payload" => Some(V1SigningPurpose::LicensePayload),
        "recipient-acceptance" => Some(V1SigningPurpose::RecipientAcceptance),
        "finalization" => Some(V1SigningPurpose::Finalization),
        "activation-receipt" => Some(V1SigningPurpose::ActivationReceipt),
        "subject-session" => Some(V1SigningPurpose::SubjectSession),
        "device-session" => Some(V1SigningPurpose::DeviceSession),
        "subject-enrollment" => Some(V1SigningPurpose::SubjectEnrollment),
        "activation-enrollment" => Some(V1SigningPurpose::ActivationEnrollment),
        _ => None,
    }
}
fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    let Value::Map(entries) = value else {
        panic!("expected map")
    };
    entries
        .iter()
        .find_map(|(key, value)| match key {
            Value::Text(key) if key == name => Some(value),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing field {name}"))
}
fn array_item(value: &Value, index: usize) -> &Value {
    let Value::Array(items) = value else {
        panic!("expected array")
    };
    &items[index]
}

#[test]
fn v1_signing_purpose_bytes_match_every_published_domain_vector() {
    let vectors: VectorSet = serde_json::from_str(include_str!(
        "../vectors/phase6-v1-conformance-vectors.json"
    ))
    .unwrap();
    assert_eq!(vectors.domain_vectors.len(), 7);
    for vector in vectors.domain_vectors {
        let purpose = purpose(&vector.id).expect("known domain identifier");
        assert_eq!(purpose.domain(), vector.domain, "domain {}", vector.id);
        assert_eq!(
            hex::encode(purpose.domain().as_bytes()),
            vector.domain_hex,
            "domain {}",
            vector.id
        );
        assert_eq!(
            hex::encode(purpose.separated_bytes(vectors.payload_utf8.as_bytes())),
            vector.signed_content_hex,
            "signed content {}",
            vector.id
        );
        assert!(
            purpose.domain().as_bytes().ends_with(&[0]),
            "domain {} must terminate with NUL",
            vector.id
        );
    }
}

#[test]
fn v1_payload_canonicalizer_maps_only_declared_public_keys_to_cbor_bytes() {
    let document = pending_document();
    let payload = document.get("payload").unwrap().clone();
    let canonicalizer = DeterministicCborV1PayloadCanonicalizer::new(Arc::new(CborV1Codec::new()));
    let bytes = canonicalizer
        .encode(&payload, DEFAULT_LICENSE_LIMITS)
        .unwrap();
    let decoded = CborV1Codec::new()
        .decode(
            &bytes,
            CborDecodeOptions {
                limits: DEFAULT_LICENSE_LIMITS,
                profile: CborProfile::Rfc8949CoreDeterministic,
                require_deterministic: true,
                allow_tags: false,
                allow_indefinite_lengths: false,
                map_keys: CborMapKeys::TextOnly,
                reject_duplicate_map_keys: true,
                reject_trailing_data: true,
            },
        )
        .unwrap();
    let subject = array_item(field(&decoded, "subjects"), 0);
    let binding = array_item(field(subject, "keyBindings"), 0);
    let key = array_item(field(binding, "keys"), 0);
    assert_eq!(field(key, "publicKey"), &Value::Bytes(b"abc".to_vec()));
}

#[test]
fn activation_enrollment_purpose_has_its_own_domain_even_without_a_published_shared_vector() {
    assert_eq!(
        V1SigningPurpose::ActivationEnrollment.domain().as_bytes(),
        b"MJKLIC:ACTIVATION-ENROLLMENT:V1\\0"
    );
}
