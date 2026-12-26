use majik_license::core::errors::MajikLicenseCodecError;
use majik_license::core::limits::{
    resolve_license_limits, LicenseLimitsOverrides, DEFAULT_LICENSE_LIMITS,
};
use majik_license::serialization::json::{StrictJsonCodecV1, StrictJsonDecodeOptions};
use serde_json::json;

fn options(overrides: LicenseLimitsOverrides) -> StrictJsonDecodeOptions {
    let limits = resolve_license_limits(Some(&overrides)).unwrap();
    StrictJsonDecodeOptions::required(limits)
}

fn message(error: MajikLicenseCodecError) -> String {
    error.to_string()
}

#[test]
fn strict_json_round_trips_json_values_and_normalizes_negative_zero() {
    let codec = StrictJsonCodecV1::new();
    let input = json!({
        "format": "MJKLIC",
        "enabled": true,
        "nothing": null,
        "items": ["text", 0, -1, 9_007_199_254_740_991i64],
        "nested": { "escaped": "quote: \" and newline: \n" }
    });

    let encoded = codec.encode(&input).unwrap();
    let decoded = codec
        .decode(&encoded, StrictJsonDecodeOptions::default())
        .unwrap();

    assert_eq!(decoded, input);
    assert_eq!(
        codec
            .decode(r#"{"value":-0}"#, StrictJsonDecodeOptions::default())
            .unwrap()["value"],
        json!(0)
    );
    assert_eq!(
        codec.encode(&json!({"value": -0})).unwrap(),
        r#"{"value":0}"#
    );
}

#[test]
fn strict_json_rejects_duplicate_keys_at_every_depth_and_after_escape_decoding() {
    let codec = StrictJsonCodecV1::new();
    let options = StrictJsonDecodeOptions::default();

    let top_level = codec.decode(r#"{"a":1,"a":2}"#, options).unwrap_err();
    assert!(message(top_level).contains("duplicate"));

    let nested = codec
        .decode(r#"{"outer":{"a":1,"\u0061":2}}"#, options)
        .unwrap_err();
    assert!(message(nested).contains("duplicate"));
}

#[test]
fn strict_json_rejects_prototype_sensitive_names_before_map_insertion() {
    let codec = StrictJsonCodecV1::new();
    for input in [
        r#"{"__proto__":{"polluted":true}}"#,
        r#"{"nested":{"constructor":1}}"#,
        r#"{"prototype":1}"#,
    ] {
        let error = codec
            .decode(input, StrictJsonDecodeOptions::default())
            .unwrap_err();
        assert!(message(error).contains("prototype-sensitive"));
    }

    let error = codec
        .encode(&json!({"constructor": "not allowed"}))
        .unwrap_err();
    assert!(message(error).contains("prototype-sensitive"));
}

#[test]
fn strict_json_rejects_unsafe_numbers_and_malformed_number_syntax() {
    let codec = StrictJsonCodecV1::new();
    let options = StrictJsonDecodeOptions::default();

    for input in [
        r#"{"value":1.5}"#,
        r#"{"value":9007199254740992}"#,
        r#"{"value":1e-3}"#,
        r#"{"value":01}"#,
    ] {
        assert!(codec.decode(input, options).is_err(), "{input}");
    }

    assert_eq!(
        codec.decode(r#"{"value":1e3}"#, options).unwrap()["value"],
        json!(1000)
    );
    assert!(codec.encode(&json!({"value": 1.25})).is_err());
}

#[test]
fn strict_json_rejects_unpaired_surrogates_invalid_escapes_and_trailing_data() {
    let codec = StrictJsonCodecV1::new();
    let options = StrictJsonDecodeOptions::default();

    for input in [
        r#""\ud800""#,
        r#"{"value":"\q"}"#,
        "{\"value\":\"line\nbreak\"}",
        r#"{"a":1} {"b":2}"#,
        r#"{"a":[1,]}"#,
    ] {
        assert!(codec.decode(input, options).is_err(), "{input:?}");
    }
}

#[test]
fn strict_json_enforces_document_string_depth_and_aggregate_node_limits() {
    let codec = StrictJsonCodecV1::new();

    let document = options(LicenseLimitsOverrides {
        max_document_bytes: Some(12),
        ..LicenseLimitsOverrides::default()
    });
    assert!(message(
        codec
            .decode(r#"{"this is too long":1}"#, document)
            .unwrap_err()
    )
    .contains("document-size"));

    let string = options(LicenseLimitsOverrides {
        max_metadata_string_bytes: Some(8),
        ..LicenseLimitsOverrides::default()
    });
    assert!(message(
        codec
            .decode(r#"{"value":"123456789"}"#, string)
            .unwrap_err()
    )
    .contains("string byte limit"));

    let depth = options(LicenseLimitsOverrides {
        max_nesting_depth: Some(2),
        ..LicenseLimitsOverrides::default()
    });
    assert!(
        message(codec.decode(r#"{"a":{"b":{"c":1}}}"#, depth).unwrap_err())
            .contains("nesting-depth")
    );

    let nodes = options(LicenseLimitsOverrides {
        max_nodes: Some(4),
        ..LicenseLimitsOverrides::default()
    });
    assert!(
        message(codec.decode(r#"{"a":[1,2,3]}"#, nodes).unwrap_err()).contains("aggregate node")
    );
}

#[test]
fn strict_json_rejects_oversized_escaped_strings_before_decoding() {
    let codec = StrictJsonCodecV1::new();
    let raw = format!(
        "\\"{}\\"",
        r"\u0000".repeat(DEFAULT_LICENSE_LIMITS.max_metadata_string_bytes() + 1)
    );
    let error = codec
        .decode(&raw, StrictJsonDecodeOptions::default())
        .unwrap_err();
    assert!(message(error).contains("encoded string byte limit"));
}

#[test]
fn strict_json_requires_duplicate_and_prototype_key_rejection() {
    let codec = StrictJsonCodecV1::new();
    let options = StrictJsonDecodeOptions {
        limits: DEFAULT_LICENSE_LIMITS,
        reject_duplicate_object_keys: false,
        reject_prototype_sensitive_keys: true,
    };
    assert!(message(codec.decode("{}", options).unwrap_err()).contains("requires"));
}
