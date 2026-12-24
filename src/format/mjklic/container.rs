//! MJKLIC V1 one-item deterministic-CBOR container.
//!
//! A .mjklic file is a single top-level deterministic CBOR document map. There
//! is no ZIP, prefix, magic header, or trailing data frame.

use crate::core::cbor::{
    CborDecodeOptions, CborV1Codec, DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS,
};
use crate::core::errors::MajikLicenseCodecError;
use crate::core::limits::{
    resolve_license_limits, LicenseLimits, LicenseLimitsOverrides, LicenseLimitsError,
    DEFAULT_LICENSE_LIMITS,
};
use crate::core::types::document::MjklicDocumentV1;
use crate::core::validation::validate_license_document_v1;
use crate::protocol::v1::wire::MajikLicenseV1WireMapper;

/// Format identifier stored in every MJKLIC document.
pub const MJKLIC_FORMAT: &str = "MJKLIC";
/// Recommended extension for serialized license documents.
pub const MJKLIC_EXTENSION: &str = ".mjklic";
/// Proposed MJKLIC media type identifier; registration status is not implied.
pub const MJKLIC_MEDIA_TYPE: &str = "application/vnd.majikah.mjklic";
/// Normative binary encoding profile used by MJKLIC V1.
pub const MJKLIC_BINARY_ENCODING: &str = "rfc8949-core-deterministic-cbor";
/// Majik Signature envelope version required by MJKLIC V1.
pub const MJKLIC_SIGNATURE_ENVELOPE_VERSION: u8 = 2;
/// Current supported MJKLIC protocol version.
pub const MJKLIC_PROTOCOL_VERSION: u8 = 1;
/// Current supported signed-payload schema version.
pub const MJKLIC_PAYLOAD_SCHEMA_VERSION: u8 = 1;
/// Current supported outer container version.
pub const MJKLIC_CONTAINER_VERSION: u8 = 1;

/// Supported MJKLIC binary format labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MjklicBinaryFormat {
    Cbor,
    Mjklic,
}

/// Validated V1 document container backed by the strict deterministic CBOR codec.
#[derive(Debug, Clone, Copy)]
pub struct MjklicContainerCodec {
    cbor: CborV1Codec,
    mapper: MajikLicenseV1WireMapper,
    limits: LicenseLimits,
    overrides: LicenseLimitsOverrides,
}

impl Default for MjklicContainerCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl MjklicContainerCodec {
    /// Construct a container codec with protocol-default limits.
    pub const fn new() -> Self {
        Self {
            cbor: CborV1Codec::new(),
            mapper: MajikLicenseV1WireMapper::new(),
            limits: DEFAULT_LICENSE_LIMITS,
            overrides: LicenseLimitsOverrides {
                max_document_bytes: None,
                max_payload_bytes: None,
                max_subjects: None,
                max_signature_proofs: None,
                max_entitlements_per_collection: None,
                max_metadata_string_bytes: None,
                max_nesting_depth: None,
                max_extensions: None,
                max_nodes: None,
            },
        }
    }

    /// Construct a container codec with application limits bounded by protocol ceilings.
    pub fn with_limits(
        overrides: Option<&LicenseLimitsOverrides>,
    ) -> Result<Self, MajikLicenseCodecError> {
        let overrides = overrides.copied().unwrap_or_default();
        let limits = resolve_license_limits(Some(&overrides)).map_err(map_limits_error)?;
        Ok(Self {
            cbor: CborV1Codec::with_limits(limits),
            mapper: MajikLicenseV1WireMapper::new(),
            limits,
            overrides,
        })
    }

    /// Encode a structurally valid document into one deterministic-CBOR data item.
    pub fn encode(
        &self,
        document: &MjklicDocumentV1,
    ) -> Result<Vec<u8>, MajikLicenseCodecError> {
        let json = serde_json::to_value(document).map_err(|error| {
            crate::core::errors::MajikLicenseInputError::new(format!(
                "MJKLIC document serialization failed: {error}"
            ))
        })?;
        let normalized = validate_license_document_v1(&json, Some(&self.overrides))
            .map_err(|error| {
                crate::core::errors::MajikLicenseInputError::new(format!(
                    "MJKLIC document failed structural validation: {error}"
                ))
            })?;
        let wire = self.mapper.document_to_wire(&normalized)?;
        self.cbor.encode(&wire, MJKLIC_V1_CBOR_OPTIONS)
    }

    /// Decode exactly one deterministic-CBOR data item and validate its V1 document.
    pub fn decode(
        &self,
        bytes: &[u8],
    ) -> Result<MjklicDocumentV1, MajikLicenseCodecError> {
        let wire = self.cbor.decode(
            bytes,
            CborDecodeOptions {
                limits: self.limits,
                profile: crate::core::cbor::CborProfile::Rfc8949CoreDeterministic,
                require_deterministic: true,
                allow_tags: false,
                allow_indefinite_lengths: false,
                map_keys: crate::core::cbor::CborMapKeys::TextOnly,
                reject_duplicate_map_keys: true,
                reject_trailing_data: true,
            },
        )?;
        self.mapper
            .document_from_wire_with_limits(wire, Some(&self.overrides))
    }

    pub const fn limits(&self) -> LicenseLimits {
        self.limits
    }
}

fn map_limits_error(error: LicenseLimitsError) -> MajikLicenseCodecError {
    match error {
        LicenseLimitsError::Input(error) => MajikLicenseCodecError::Input(error),
        LicenseLimitsError::Limit(error) => MajikLicenseCodecError::Limit(error),
    }
}
