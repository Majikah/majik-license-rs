//! Majik Signature V2 records, policy, detached signatures, and envelope seals.

mod sdk_data;
mod types;
mod v2;

pub(crate) use sdk_data::{json_to_external_cbor_value, JsonCborValueError};

pub use sdk_data::{
    to_cbor_value, to_majik_signature_envelope_v2_data, to_majik_signature_record_json_object,
    ExternalCborValue,
};
pub use types::{
    MajikSignatureAdapter, MajikSignatureDetachedSignRequest, MajikSignatureDetachedVerifyRequest,
    MajikSignatureSealResult, MajikSignatureSignRequest, MajikSignatureVerifyRequest,
    ResolveSignatureAlgorithmsRequest, ResolvedSignatureAlgorithms,
};
pub use v2::MajikSignatureV2Adapter;
