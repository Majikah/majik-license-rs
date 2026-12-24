//! Bounded RFC 8949 core-deterministic CBOR encoding and strict preflight scanning.

mod codec;

pub use codec::{
    assert_deterministic_cbor, CborDecodeOptions, CborEncodeOptions, CborMapKeyOrder,
    CborMapKeys, CborProfile, CborV1Codec, CborValue, DeterministicCborCodec,
    MJKLIC_V1_CBOR_OPTIONS,
};
