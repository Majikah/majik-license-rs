use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ciborium::value::Value;
use majik_license::core::cbor::{
    CborDecodeOptions, CborMapKeys, CborProfile, CborV1Codec, DeterministicCborCodec,
};
use majik_license::core::limits::DEFAULT_LICENSE_LIMITS;
use majik_license::core::types::document::MjklicDocumentV1;
use majik_license::core::validation::validate_license_document_v1;
use majik_license::format::mjklic::{
    MjklicContainerCodec, MJKLIC_CONTAINER_VERSION, MJKLIC_EXTENSION, MJKLIC_FORMAT,
    MJKLIC_PROTOCOL_VERSION,
};
use serde_json::{json, Value as JsonValue};

fn signature_record() -> JsonValue {
    json!({
        "version": 2,
        "payloadVersion": 2,
        "signerId": STANDARD.encode(vec![9u8; 32]),
        "keys": [{
            "id": "classic:ed25519",
            "publicKey": STANDARD.encode(vec![7u8; 32])
        }],
        "contentHash": {
            "alg": "hash:sha-256",
            "hash": "04".repeat(32)
        },
        "timestamp": "2026-01-01T00:00:00.000Z",
        "signatures": [{
            "alg": "classic:ed25519",
            "signature": STANDARD.encode(vec![5u8; 64])
        }]
    })
}

fn document_value() -> JsonValue {
    json!({
        "format": "MJKLIC",
        "protocolVersion": 1,
        "containerVersion": 1,
        "payload": {
            "schema": "MJKLIC-PAYLOAD",
            "schemaVersion": 1,
            "licenseId": "license-001",
            "issuer": {
                "issuerId": "publisher.example",
                "keyId": "issuer-key",
                "signerId": "issuer-fingerprint"
            },
            "audience": ["com.publisher.desktop"],
            "subjects": [{
                "subjectId": "subject-001",
                "acceptanceKeyBindingFingerprint": "subject-key-fingerprint",
                "keyBindings": [{
                    "fingerprint": "subject-key-fingerprint",
                    "keys": [{
                        "keyId": "subject-ed25519",
                        "algorithmId": "classic:ed25519",
                        "encoding": "base64url",
                        "publicKey": "YWJj"
                    }]
                }]
            }],
            "entitlements": [{
                "name": "feature.premium",
                "scope": { "kind": "license" },
                "quantity": 5
            }],
            "validity": { "issuedAt": "2026-01-01T00:00:00.000Z" },
            "acceptancePolicy": { "mode": "all" },
            "activationPolicy": { "mode": "none" }
        },
        "proofs": {
            "signatureEnvelope": {
                "version": 2,
                "alg": ["classic:ed25519"],
                "signatures": [signature_record()]
            }
        },
        "metadata": {
            "software": { "name": "Software" },
            "issuer": { "name": "Publisher" },
            "application": { "name": "Application" },
            "description": "Display-only metadata",
            "com.example.note": "YWJj"
        }
    })
}

fn document() -> MjklicDocumentV1 {
    validate_license_document_v1(&document_value(), None).unwrap()
}

fn finalized_document() -> MjklicDocumentV1 {
    let mut value = document_value();
    value["proofs"]["finalizationAttestation"] = json!({
        "statement": {
            "protocolVersion": 1,
            "payloadSchemaVersion": 1,
            "containerVersion": 1,
            "licenseId": "license-001",
            "issuerId": "publisher.example",
            "payloadDigest": {
                "algorithm": "sha-256",
                "value": "01".repeat(32)
            },
            "sealedEnvelopeDigest": {
                "algorithm": "sha-256",
                "value": "02".repeat(32)
            },
            "sealHash": {
                "algorithm": "sha-256",
                "value": "03".repeat(32)
            },
            "sealTimestamp": "2026-01-01T00:00:00.000Z",
            "sealedBy": "issuer-fingerprint",
            "requiredAlgorithms": ["classic:ed25519"],
            "finalizedAt": "2026-01-01T00:00:01.000Z"
        },
        "issuerSignature": signature_record()
    });
    validate_license_document_v1(&value, None).unwrap()
}

fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    let Value::Map(entries) = value else {
        panic!("expected CBOR map for {name}");
    };
    entries
        .iter()
        .find_map(|(key, value)| match key {
            Value::Text(key) if key == name => Some(value),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing CBOR field {name}"))
}

fn array_item(value: &Value, index: usize) -> &Value {
    let Value::Array(items) = value else {
        panic!("expected CBOR array");
    };
    &items[index]
}

#[test]
fn mjklic_container_round_trips_a_validated_v1_document() {
    let codec = MjklicContainerCodec::new();
    let source = document();

    let bytes = codec.encode(&source).unwrap();
    assert!(!bytes.is_empty());

    let restored = codec.decode(&bytes).unwrap();
    assert_eq!(restored, source);
}

#[test]
fn mjklic_container_round_trips_finalization_digest_and_issuer_signature_bytes() {
    let codec = MjklicContainerCodec::new();
    let source = finalized_document();
    let bytes = codec.encode(&source).unwrap();
    let cbor = CborV1Codec::new()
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

    let attestation = field(field(&cbor, "proofs"), "finalizationAttestation");
    let statement = field(attestation, "statement");
    for name in ["payloadDigest", "sealedEnvelopeDigest", "sealHash"] {
        assert!(matches!(
            field(field(statement, name), "hash"),
            Value::Bytes(_)
        ));
    }
    assert!(matches!(
        field(field(attestation, "issuerSignature"), "signerId"),
        Value::Bytes(_)
    ));

    assert_eq!(codec.decode(&bytes).unwrap(), source);
}

#[test]
fn mjklic_container_maps_only_schema_declared_binary_fields_to_cbor_bytes() {
    let codec = MjklicContainerCodec::new();
    let bytes = codec.encode(&document()).unwrap();
    let cbor = CborV1Codec::new()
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

    let payload = field(&cbor, "payload");
    let subject = array_item(field(payload, "subjects"), 0);
    let binding = array_item(field(subject, "keyBindings"), 0);
    let key = array_item(field(binding, "keys"), 0);
    assert_eq!(field(key, "publicKey"), &Value::Bytes(b"abc".to_vec()));

    // The domain model stores quantities as f64, but integral safe values use
    // CBOR integer major types in the MJKLIC V1 wire representation.
    let entitlement = array_item(field(payload, "entitlements"), 0);
    assert_eq!(field(entitlement, "quantity"), &Value::Integer(5.into()));

    let proofs = field(&cbor, "proofs");
    let envelope = field(proofs, "signatureEnvelope");
    let signature = array_item(field(envelope, "signatures"), 0);
    assert!(matches!(field(signature, "signerId"), Value::Bytes(_)));
    let signer_key = array_item(field(signature, "keys"), 0);
    assert!(matches!(field(signer_key, "publicKey"), Value::Bytes(_)));
    let content_hash = field(signature, "contentHash");
    assert!(matches!(field(content_hash, "hash"), Value::Bytes(_)));
    let signed = array_item(field(signature, "signatures"), 0);
    assert!(matches!(field(signed, "signature"), Value::Bytes(_)));

    let metadata = field(&cbor, "metadata");
    assert_eq!(
        field(metadata, "com.example.note"),
        &Value::Text("YWJj".to_owned())
    );
}

#[test]
fn mjklic_container_rejects_truncation_and_concatenated_items() {
    let codec = MjklicContainerCodec::new();
    let bytes = codec.encode(&document()).unwrap();
    assert!(bytes.len() > 1);

    for length in 0..bytes.len() {
        assert!(
            codec.decode(&bytes[..length]).is_err(),
            "accepted truncated prefix of {length} bytes"
        );
    }

    let mut concatenated = bytes.clone();
    concatenated.extend_from_slice(&bytes);
    assert!(codec.decode(&concatenated).is_err());
}

#[test]
fn mjklic_container_constants_identify_the_v1_binary_format() {
    assert_eq!(MJKLIC_FORMAT, "MJKLIC");
    assert_eq!(MJKLIC_EXTENSION, ".mjklic");
    assert_eq!(MJKLIC_PROTOCOL_VERSION, 1);
    assert_eq!(MJKLIC_CONTAINER_VERSION, 1);
}
