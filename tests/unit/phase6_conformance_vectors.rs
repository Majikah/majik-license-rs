use ciborium::value::Value as CborValue;
use majik_license::core::cbor::{
    CborV1Codec, DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS,
};
use serde::Deserialize;
use serde_json::Value as JsonValue;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorSet {
    vector_set: String,
    version: u8,
    cbor_vectors: Vec<CborVector>,
}

#[derive(Deserialize)]
struct CborVector {
    id: String,
    value: JsonValue,
    hex: String,
}

fn json_to_cbor(value: &JsonValue) -> CborValue {
    match value {
        JsonValue::Null => CborValue::Null,
        JsonValue::Bool(value) => CborValue::Bool(*value),
        JsonValue::Number(value) => {
            if let Some(value) = value.as_i64() {
                CborValue::Integer(value.into())
            } else {
                CborValue::Integer(value.as_u64().unwrap().into())
            }
        }
        JsonValue::String(value) => CborValue::Text(value.clone()),
        JsonValue::Array(values) => {
            CborValue::Array(values.iter().map(json_to_cbor).collect())
        }
        JsonValue::Object(values) => CborValue::Map(
            values
                .iter()
                .map(|(key, value)| {
                    (CborValue::Text(key.clone()), json_to_cbor(value))
                })
                .collect(),
        ),
    }
}

#[test]
fn rust_cbor_matches_the_published_language_neutral_mjklic_v1_vectors() {
    let vectors: VectorSet =
        serde_json::from_str(include_str!("../vectors/phase6-v1-conformance-vectors.json"))
            .unwrap();
    assert_eq!(vectors.vector_set, "MJKLIC-V1-CONFORMANCE");
    assert_eq!(vectors.version, 1);

    let codec = CborV1Codec::new();
    let mut seen = std::collections::HashSet::new();
    for vector in vectors.cbor_vectors {
        assert!(seen.insert(vector.id.clone()), "duplicate vector ID {}", vector.id);
        let value = json_to_cbor(&vector.value);
        let encoded = codec.encode(&value, MJKLIC_V1_CBOR_OPTIONS).unwrap();
        assert_eq!(hex::encode(&encoded), vector.hex, "vector {}", vector.id);
    }
}
