//! Public key descriptors and issuer-authenticated subject key bindings.

use serde::{Deserialize, Serialize};

use crate::core::types::common::{Base64Url, IsoDateTime, KeyFingerprint, KeyId};

/// The public-key representation currently used in JSON-facing MJKLIC V1 descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublicKeyEncoding {
    #[serde(rename = "base64url")]
    /// The `Base64Url` case of this policy or result type.
    Base64Url,
}

/// Public key bytes only. Secret/private key material has no representation in this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyDescriptor {
    /// Identifier resolved by the host cryptographic provider.
    pub key_id: KeyId,
    /// Stable cryptographic algorithm identifier.
    pub algorithm_id: String,
    /// Value for `encoding` as defined by this MJKLIC V1 type.
    pub encoding: PublicKeyEncoding,
    /// Public key bytes in canonical protocol encoding.
    pub public_key: Base64Url,
}

/// Issuer-authenticated public-key set linked to a license subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectKeyBinding {
    /// Value for `fingerprint` as defined by this MJKLIC V1 type.
    pub fingerprint: KeyFingerprint,
    /// Complete public-key descriptor set resolved from independent trust.
    pub keys: Vec<PublicKeyDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `enrolled_at` as defined by this MJKLIC V1 type.
    pub enrolled_at: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `enrollment_proof_id` as defined by this MJKLIC V1 type.
    pub enrollment_proof_id: Option<String>,
}

/// Signer identity and the complete public-key descriptor set expected for verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignerDescriptor {
    /// Stable signer identity bound to the signing keys.
    pub signer_id: String,
    /// Complete public-key descriptor set resolved from independent trust.
    pub keys: Vec<PublicKeyDescriptor>,
}
