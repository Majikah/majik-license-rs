//! Deterministic adversarial parser regressions.
//!
//! This is a bounded mutation corpus, not a replacement for a sustained
//! coverage-guided fuzzing campaign. Every case runs through the production
//! strict parsers and must return a result rather than panic.

use ciborium::value::Value as CborValue;
use majik_license::core::cbor::{
    CborDecodeOptions, CborMapKeys, CborProfile, CborV1Codec, DeterministicCborCodec,
    MJKLIC_V1_CBOR_OPTIONS,
};
use majik_license::core::limits::DEFAULT_LICENSE_LIMITS;
use majik_license::serialization::json::{StrictJsonCodecV1, StrictJsonDecodeOptions};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn cbor_options() -> CborDecodeOptions {
    CborDecodeOptions {
        limits: DEFAULT_LICENSE_LIMITS,
        profile: CborProfile::Rfc8949CoreDeterministic,
        require_deterministic: true,
        allow_tags: false,
        allow_indefinite_lengths: false,
        map_keys: CborMapKeys::TextOnly,
        reject_duplicate_map_keys: true,
        reject_trailing_data: true,
    }
}

fn next_random(state: &mut u64) -> u64 {
    // Fixed xorshift64* sequence: reproducible without a runtime RNG dependency.
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

fn assert_cbor_parser_never_panics(bytes: &[u8]) {
    let codec = CborV1Codec::new();
    let parsed = catch_unwind(AssertUnwindSafe(|| codec.decode(bytes, cbor_options())));
    assert!(
        parsed.is_ok(),
        "CBOR parser panicked for input: {bytes:02x?}"
    );

    if let Ok(value) = parsed.expect("panic was checked") {
        let encoded = codec
            .encode(&value, MJKLIC_V1_CBOR_OPTIONS)
            .expect("every accepted CBOR value remains encodable");
        assert_eq!(encoded, bytes, "accepted CBOR must already be canonical");
    }
}

fn assert_json_parser_never_panics(input: &str) {
    let codec = StrictJsonCodecV1::new();
    let parsed = catch_unwind(AssertUnwindSafe(|| {
        codec.decode(input, StrictJsonDecodeOptions::default())
    }));
    assert!(parsed.is_ok(), "JSON parser panicked for input: {input:?}");

    if let Ok(value) = parsed.expect("panic was checked") {
        let encoded = codec
            .encode(&value)
            .expect("every accepted JSON value remains encodable");
        let restored = codec
            .decode(&encoded, StrictJsonDecodeOptions::default())
            .expect("normalized JSON must decode");
        assert_eq!(restored, value, "accepted JSON must round-trip");
    }
}

#[test]
fn cbor_parser_rejects_or_canonically_round_trips_deterministic_mutations() {
    let codec = CborV1Codec::new();
    let canonical = codec
        .encode(
            &CborValue::Map(vec![
                (
                    CborValue::Text("format".to_owned()),
                    CborValue::Text("MJKLIC".to_owned()),
                ),
                (
                    CborValue::Text("payload".to_owned()),
                    CborValue::Array(vec![
                        CborValue::Integer(1.into()),
                        CborValue::Bytes(vec![0, 1, 2, 253, 254, 255]),
                        CborValue::Bool(true),
                    ]),
                ),
            ]),
            MJKLIC_V1_CBOR_OPTIONS,
        )
        .unwrap();

    // Every strict prefix, every one-bit mutation, and an appended trailing item.
    for end in 0..canonical.len() {
        assert_cbor_parser_never_panics(&canonical[..end]);
    }
    for index in 0..canonical.len() {
        for bit in [0x01, 0x04, 0x20, 0x80] {
            let mut mutation = canonical.clone();
            mutation[index] ^= bit;
            assert_cbor_parser_never_panics(&mutation);
        }
    }
    let mut trailing = canonical.clone();
    trailing.push(0x00);
    assert_cbor_parser_never_panics(&trailing);
    assert_cbor_parser_never_panics(&canonical);
}

#[test]
fn cbor_parser_handles_a_reproducible_corpus_of_arbitrary_bytes_without_panicking() {
    let mut state = 0x6d6a_6b6c_6963_7631u64;
    for _ in 0..512usize {
        let length = (next_random(&mut state) as usize) % 513;
        let mut bytes = Vec::with_capacity(length);
        for _ in 0..length {
            bytes.push(next_random(&mut state) as u8);
        }
        assert_cbor_parser_never_panics(&bytes);
    }
}

#[test]
fn strict_json_parser_handles_malformed_and_mutated_inputs_without_panicking() {
    let corpus = [
        "",
        " ",
        "{",
        "[",
        r#"{"a":1,"a":2}"#,
        r#"{"a":{"b":{"c":{"d":1}}}}"#,
        r#"{"__proto__":{"polluted":true}}"#,
        r#"{"x":9007199254740992}"#,
        r#"{"x":1.25}"#,
        r#"{"x":"\ud800"}"#,
        r#"{"x":"\q"}"#,
        r#"{"x":1} trailing"#,
        r#"{"x":[1,2,]}"#,
        r#"{"x":-0}"#,
    ];
    for input in corpus {
        assert_json_parser_never_panics(input);
    }

    let valid = r#"{"format":"MJKLIC","version":1,"items":[1,2,3],"label":"safe"}"#;
    for end in 0..valid.len() {
        if valid.is_char_boundary(end) {
            assert_json_parser_never_panics(&valid[..end]);
        }
    }
    for index in 0..valid.len() {
        let mut bytes = valid.as_bytes().to_vec();
        bytes[index] ^= 0x20;
        if let Ok(mutation) = String::from_utf8(bytes) {
            assert_json_parser_never_panics(&mutation);
        }
    }
}

#[test]
fn strict_json_parser_handles_a_reproducible_corpus_of_arbitrary_text_without_panicking() {
    let codec = StrictJsonCodecV1::new();
    let mut state = 0x4a53_4f4e_4d4a_4b31u64;

    for _ in 0..512 {
        let length = (next_random(&mut state) as usize) % 513;
        let mut input = String::with_capacity(length);
        for _ in 0..length {
            let byte = 0x20 + (next_random(&mut state) % 0x5f) as u8;
            input.push(char::from(byte));
        }
        let parsed = catch_unwind(AssertUnwindSafe(|| {
            codec.decode(&input, StrictJsonDecodeOptions::default())
        }));
        assert!(parsed.is_ok(), "JSON parser panicked for input: {input:?}");
    }
}

#[test]
fn parsers_reject_documents_larger_than_the_protocol_hard_ceiling() {
    let codec = CborV1Codec::new();
    let oversized_cbor = vec![0u8; DEFAULT_LICENSE_LIMITS.max_document_bytes() + 1];
    let cbor_result = catch_unwind(AssertUnwindSafe(|| {
        codec.decode(&oversized_cbor, cbor_options())
    }));
    assert!(
        cbor_result.is_ok(),
        "CBOR parser panicked on oversized input"
    );
    assert!(
        cbor_result.unwrap().is_err(),
        "oversized CBOR must be rejected"
    );

    let json_codec = StrictJsonCodecV1::new();
    let oversized_json = format!(
        "{{\"value\":\"{}\"}}",
        "x".repeat(DEFAULT_LICENSE_LIMITS.max_document_bytes())
    );
    let json_result = catch_unwind(AssertUnwindSafe(|| {
        json_codec.decode(&oversized_json, StrictJsonDecodeOptions::default())
    }));
    assert!(
        json_result.is_ok(),
        "JSON parser panicked on oversized input"
    );
    assert!(
        json_result.unwrap().is_err(),
        "oversized JSON must be rejected"
    );
}
