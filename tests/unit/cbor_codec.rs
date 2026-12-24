use ciborium::value::Value;
use majik_license::core::cbor::{
    assert_deterministic_cbor, CborDecodeOptions, CborMapKeys, CborProfile, CborV1Codec,
    DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS,
};
use majik_license::core::errors::MajikLicenseCodecError;
use majik_license::core::limits::{
    resolve_license_limits, LicenseLimitsOverrides, DEFAULT_LICENSE_LIMITS,
};

fn decode_options(limits: majik_license::core::limits::LicenseLimits) -> CborDecodeOptions {
    CborDecodeOptions {
        limits,
        profile: CborProfile::Rfc8949CoreDeterministic,
        require_deterministic: true,
        allow_tags: false,
        allow_indefinite_lengths: false,
        map_keys: CborMapKeys::TextOnly,
        reject_duplicate_map_keys: true,
        reject_trailing_data: true,
    }
}

fn message(error: MajikLicenseCodecError) -> String {
    error.to_string()
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn assert_cbor_value_semantically_equal(actual: &Value, expected: &Value) {
    match (actual, expected) {
        (Value::Map(actual), Value::Map(expected)) => {
            assert_eq!(actual.len(), expected.len());
            for (expected_key, expected_value) in expected {
                let actual_value = actual
                    .iter()
                    .find_map(|(actual_key, value)| {
                        (actual_key == expected_key).then_some(value)
                    })
                    .expect("CBOR map contains every expected key");
                assert_cbor_value_semantically_equal(actual_value, expected_value);
            }
        }
        (Value::Array(actual), Value::Array(expected)) => {
            assert_eq!(actual.len(), expected.len());
            for (actual, expected) in actual.iter().zip(expected) {
                assert_cbor_value_semantically_equal(actual, expected);
            }
        }
        _ => assert_eq!(actual, expected),
    }
}

#[test]
fn deterministic_cbor_round_trips_scalar_collection_and_byte_string_values() {
    let codec = CborV1Codec::new();
    let input = Value::Map(vec![
        (text("format"), text("MJKLIC")),
        (text("protocolVersion"), Value::Integer(1.into())),
        (text("enabled"), Value::Bool(true)),
        (text("nothing"), Value::Null),
        (text("publicKey"), Value::Bytes(vec![0, 1, 2, 127, 255])),
        (
            text("subjects"),
            Value::Array(vec![Value::Map(vec![
                (text("subjectId"), text("subject-001")),
                (
                    text("keys"),
                    Value::Array(vec![text("classic:ed25519"), text("pq:ml-dsa-87")]),
                ),
            ])]),
        ),
    ]);

    let bytes = codec.encode(&input, MJKLIC_V1_CBOR_OPTIONS).unwrap();
    let restored = codec
        .decode(&bytes, decode_options(DEFAULT_LICENSE_LIMITS))
        .unwrap();

    // RFC 8949 deterministic decoding returns maps in canonical key order.
    // CBOR map equality is semantic and does not depend on insertion order.
    assert_cbor_value_semantically_equal(&restored, &input);
}

#[test]
fn deterministic_cbor_map_order_is_independent_of_insertion_order() {
    let codec = CborV1Codec::new();
    let left = Value::Map(vec![
        (text("z"), Value::Integer(1.into())),
        (text("aa"), Value::Integer(2.into())),
        (text("a"), Value::Integer(3.into())),
    ]);
    let right = Value::Map(vec![
        (text("a"), Value::Integer(3.into())),
        (text("aa"), Value::Integer(2.into())),
        (text("z"), Value::Integer(1.into())),
    ]);

    let left_bytes = codec.encode(&left, MJKLIC_V1_CBOR_OPTIONS).unwrap();
    let right_bytes = codec.encode(&right, MJKLIC_V1_CBOR_OPTIONS).unwrap();
    assert_eq!(left_bytes, right_bytes);
    assert_eq!(
        left_bytes,
        vec![0xa3, 0x61, 0x61, 0x03, 0x61, 0x7a, 0x01, 0x62, 0x61, 0x61, 0x02]
    );
}

#[test]
fn deterministic_cbor_matches_independent_rfc8949_core_deterministic_vectors() {
    let codec = CborV1Codec::new();
    let vectors = [
        (0i64, vec![0x00]),
        (1, vec![0x01]),
        (10, vec![0x0a]),
        (23, vec![0x17]),
        (24, vec![0x18, 0x18]),
        (25, vec![0x18, 0x19]),
        (100, vec![0x18, 0x64]),
        (1000, vec![0x19, 0x03, 0xe8]),
        (-1, vec![0x20]),
        (-10, vec![0x29]),
        (-24, vec![0x37]),
        (-25, vec![0x38, 0x18]),
        (-1000, vec![0x39, 0x03, 0xe7]),
    ];

    for (value, expected) in vectors {
        let encoded = codec
            .encode(&Value::Integer(value.into()), MJKLIC_V1_CBOR_OPTIONS)
            .unwrap();
        assert_eq!(encoded, expected);
        assert_eq!(
            codec
                .decode(&encoded, decode_options(DEFAULT_LICENSE_LIMITS))
                .unwrap(),
            Value::Integer(value.into())
        );
    }

    assert_eq!(
        codec
            .encode(&Value::Bytes(vec![1, 2, 3]), MJKLIC_V1_CBOR_OPTIONS)
            .unwrap(),
        vec![0x43, 1, 2, 3]
    );
    assert_eq!(
        codec.encode(&text("IETF"), MJKLIC_V1_CBOR_OPTIONS).unwrap(),
        vec![0x64, b'I', b'E', b'T', b'F']
    );
    assert_eq!(
        codec
            .encode(
                &Value::Array(vec![
                    Value::Integer(1.into()),
                    Value::Integer(2.into()),
                    Value::Integer(3.into())
                ]),
                MJKLIC_V1_CBOR_OPTIONS
            )
            .unwrap(),
        vec![0x83, 1, 2, 3]
    );
}

#[test]
fn deterministic_cbor_accepts_safe_integer_endpoints_and_rejects_out_of_range_values() {
    let codec = CborV1Codec::new();
    let maximum = 9_007_199_254_740_991i64;
    let positive = codec
        .encode(&Value::Integer(maximum.into()), MJKLIC_V1_CBOR_OPTIONS)
        .unwrap();
    let negative = codec
        .encode(&Value::Integer((-maximum).into()), MJKLIC_V1_CBOR_OPTIONS)
        .unwrap();

    assert_eq!(positive[0], 0x1b);
    assert_eq!(negative[0], 0x3b);
    assert_eq!(
        codec
            .decode(&positive, decode_options(DEFAULT_LICENSE_LIMITS))
            .unwrap(),
        Value::Integer(maximum.into())
    );
    assert_eq!(
        codec
            .decode(&negative, decode_options(DEFAULT_LICENSE_LIMITS))
            .unwrap(),
        Value::Integer((-maximum).into())
    );
    assert!(codec
        .encode(
            &Value::Integer((maximum + 1).into()),
            MJKLIC_V1_CBOR_OPTIONS
        )
        .is_err());
}

#[test]
fn deterministic_cbor_rejects_duplicate_map_keys_before_materialization() {
    let codec = CborV1Codec::new();
    let duplicate = [0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02];
    let error = codec
        .decode(&duplicate, decode_options(DEFAULT_LICENSE_LIMITS))
        .unwrap_err();
    assert!(message(error).contains("Duplicate CBOR map key"));
}

#[test]
fn deterministic_cbor_rejects_indefinite_tagged_float_noncanonical_and_trailing_input() {
    let cases: &[(&str, &[u8])] = &[
        ("indefinite array", &[0x9f, 0xff]),
        ("indefinite byte string", &[0x5f, 0xff]),
        ("indefinite text string", &[0x7f, 0xff]),
        ("tag", &[0xc0, 0x00]),
        ("float", &[0xfa, 0x3f, 0x80, 0x00, 0x00]),
        ("undefined", &[0xf7]),
        ("unassigned simple value", &[0xf3]),
        ("non-preferred integer", &[0x18, 0x01]),
        ("non-preferred text length", &[0x78, 0x01, 0x61]),
        ("non-preferred byte length", &[0x58, 0x01, 0x00]),
        ("non-preferred array length", &[0x98, 0x01, 0x01]),
        ("non-preferred map length", &[0xb8, 0x01, 0x61, 0x61, 0x01]),
        ("trailing item", &[0x01, 0x02]),
        ("non-text map key", &[0xa1, 0x01, 0x01]),
        (
            "non-deterministic map order",
            &[0xa2, 0x61, b'b', 0x01, 0x61, b'a', 0x02],
        ),
        ("invalid UTF-8", &[0x61, 0xff]),
        (
            "prototype-sensitive map key",
            &[
                0xa1, 0x69, b'_', b'_', b'p', b'r', b'o', b't', b'o', b'_', b'_', 0x01,
            ],
        ),
        ("truncated map", &[0xa1]),
        ("truncated uint64", &[0x1b, 0x00, 0x01]),
        ("truncated text", &[0x63, 0x61]),
        ("truncated array", &[0x81]),
        (
            "unsafe negative integer",
            &[0x3b, 0x00, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ];

    let codec = CborV1Codec::new();
    for (name, bytes) in cases {
        let result = codec.decode(bytes, decode_options(DEFAULT_LICENSE_LIMITS));
        assert!(result.is_err(), "accepted {name}");
        assert!(assert_deterministic_cbor(bytes, DEFAULT_LICENSE_LIMITS).is_err());
    }
}

#[test]
fn deterministic_cbor_encoder_rejects_non_text_keys_duplicate_keys_and_unsupported_values() {
    let codec = CborV1Codec::new();

    let non_text_key = Value::Map(vec![(Value::Integer(1.into()), text("one"))]);
    assert!(message(
        codec
            .encode(&non_text_key, MJKLIC_V1_CBOR_OPTIONS)
            .unwrap_err()
    )
    .contains("keys must be text"));

    let duplicate = Value::Map(vec![
        (text("same"), Value::Integer(1.into())),
        (text("same"), Value::Integer(2.into())),
    ]);
    assert!(message(
        codec
            .encode(&duplicate, MJKLIC_V1_CBOR_OPTIONS)
            .unwrap_err()
    )
    .contains("duplicate"));

    assert!(codec
        .encode(&Value::Float(1.5), MJKLIC_V1_CBOR_OPTIONS)
        .is_err());
    assert!(codec
        .encode(
            &Value::Tag(0, Box::new(text("tagged"))),
            MJKLIC_V1_CBOR_OPTIONS
        )
        .is_err());

    let prototype_key = Value::Map(vec![(text("__proto__"), Value::Null)]);
    assert!(codec
        .encode(&prototype_key, MJKLIC_V1_CBOR_OPTIONS)
        .is_err());
}

#[test]
fn deterministic_cbor_enforces_document_depth_and_node_limits() {
    let short = resolve_license_limits(Some(&LicenseLimitsOverrides {
        max_document_bytes: Some(2),
        ..LicenseLimitsOverrides::default()
    }))
    .unwrap();
    let codec = CborV1Codec::with_limits(short);
    assert!(codec
        .decode(&[0x43, 1, 2, 3], decode_options(short))
        .is_err());

    let shallow = resolve_license_limits(Some(&LicenseLimitsOverrides {
        max_nesting_depth: Some(2),
        ..LicenseLimitsOverrides::default()
    }))
    .unwrap();
    let normal = CborV1Codec::new();
    let nested = normal
        .encode(
            &Value::Map(vec![(
                text("a"),
                Value::Map(vec![(
                    text("b"),
                    Value::Array(vec![Value::Integer(1.into())]),
                )]),
            )]),
            MJKLIC_V1_CBOR_OPTIONS,
        )
        .unwrap();
    assert!(CborV1Codec::with_limits(shallow)
        .decode(&nested, decode_options(shallow))
        .is_err());

    let tiny_nodes = resolve_license_limits(Some(&LicenseLimitsOverrides {
        max_nodes: Some(3),
        ..LicenseLimitsOverrides::default()
    }))
    .unwrap();
    let many = normal
        .encode(
            &Value::Array(vec![
                Value::Integer(1.into()),
                Value::Integer(2.into()),
                Value::Integer(3.into()),
            ]),
            MJKLIC_V1_CBOR_OPTIONS,
        )
        .unwrap();
    assert!(CborV1Codec::with_limits(tiny_nodes)
        .decode(&many, decode_options(tiny_nodes))
        .is_err());
}

#[test]
fn deterministic_cbor_requires_the_complete_protocol_profile() {
    let codec = CborV1Codec::new();
    let mut options = MJKLIC_V1_CBOR_OPTIONS;
    options.allow_tags = true;
    assert!(codec.encode(&Value::Null, options).is_err());

    let mut options = decode_options(DEFAULT_LICENSE_LIMITS);
    options.reject_duplicate_map_keys = false;
    assert!(codec.decode(&[0xf6], options).is_err());
}
