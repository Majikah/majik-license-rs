//! Factory codec dependencies, format selection, and construction options.
use crate::core::cbor::{CborV1Codec, DeterministicCborCodec};
use crate::core::limits::LicenseLimitsOverrides;
use crate::serialization::json::{StrictJsonCodec, StrictJsonCodecV1};
use std::sync::Arc;

/// Strict JSON and deterministic-CBOR codecs shared by the factory and root facade.
#[derive(Clone)]
pub struct LicenseDocumentCodecs {
    pub cbor: Arc<dyn DeterministicCborCodec>,
    pub json: Arc<dyn StrictJsonCodec>,
}

impl LicenseDocumentCodecs {
    pub fn new(
        cbor: Arc<dyn DeterministicCborCodec>,
        json: Arc<dyn StrictJsonCodec>,
    ) -> Self {
        Self { cbor, json }
    }
}

impl Default for LicenseDocumentCodecs {
    fn default() -> Self {
        Self {
            cbor: Arc::new(CborV1Codec::new()),
            json: Arc::new(StrictJsonCodecV1::new()),
        }
    }
}

/// Explicit representation selector for byte-oriented document parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerializationFormat {
    Cbor,
    Mjklic,
}

/// Application-level limits used while constructing a factory.
#[derive(Debug, Clone, Copy, Default)]
pub struct FactoryOptions {
    pub limits: Option<LicenseLimitsOverrides>,
}
