//! Outer MJKLIC V1 document and document-input contracts.

use serde::{Deserialize, Serialize};

use crate::core::types::license_metadata::LicenseMetadata;
use crate::core::types::payload::LicensePayloadV1;
use crate::core::types::proofs::LicenseProofBundleV1;

/// Lifecycle state derived from the presence of the detached finalization attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LicenseLifecycleState {
    /// The `Pending` case of this protocol type.
    Pending,
    /// The `Finalized` case of this protocol type.
    Finalized,
}

/// Outer MJKLIC V1 document containing signed payload claims, cryptographic proofs,
/// and optional unsigned display metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MjklicDocumentV1 {
    /// Document or proof format discriminator.
    pub format: String,
    /// MJKLIC protocol version used to select lifecycle and verification rules.
    pub protocol_version: u8,
    /// Version of the encoded document container.
    pub container_version: u8,
    /// Issuer-authenticated license claims.
    pub payload: LicensePayloadV1,
    /// Signature records, envelope seal information, and finalization attestation.
    pub proofs: LicenseProofBundleV1,
    /// Unsigned replaceable presentation data, excluded from every authenticated scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<LicenseMetadata>,
}

/// Supported in-memory inputs accepted by document parsing entry points.
/// Parsing still requires the selected strict codec and protocol dispatcher.
#[derive(Debug, Clone, PartialEq)]
pub enum LicenseDocumentInput {
    /// Box the document so the byte and text variants do not inherit its large inline size.
    Document(Box<MjklicDocumentV1>),
    Bytes(Vec<u8>),
    JsonText(String),
    Json(serde_json::Value),
}
