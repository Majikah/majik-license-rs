//! Public key descriptors and issuer-authenticated subject key bindings.

use serde::{Deserialize, Serialize};

use crate::core::types::common::{Base64Url, IsoDateTime, KeyFingerprint, KeyId};

/// The public-key representation currently used in JSON-facing MJKLIC V1 descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublicKeyEncoding {
    #[serde(rename = "base64url")]
    Base64Url,
}

/// Public key bytes only. Secret/private key material has no representation in this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyDescriptor {
    pub key_id: KeyId,
    pub algorithm_id: String,
    pub encoding: PublicKeyEncoding,
    pub public_key: Base64Url,
}

/// Issuer-authenticated public-key set linked to a license subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectKeyBinding {
    pub fingerprint: KeyFingerprint,
    pub keys: Vec<PublicKeyDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrolled_at: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrollment_proof_id: Option<String>,
}

/// Signer identity and the complete public-key descriptor set expected for verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignerDescriptor {
    pub signer_id: String,
    pub keys: Vec<PublicKeyDescriptor>,
}
