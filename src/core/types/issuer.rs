//! Issuer identity and independently trusted issuer-key records.

use serde::{Deserialize, Serialize};

use crate::core::types::common::{IsoDateTime, IssuerId, KeyId};
use crate::core::types::key::PublicKeyDescriptor;

/// Authenticated issuer identity carried by the license payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuerDescriptor {
    /// Publisher identity resolved against independent trust.
    pub issuer_id: IssuerId,
    /// Identifier resolved by the host cryptographic provider.
    pub key_id: KeyId,
    /// Stable signer identity bound to the signing keys.
    pub signer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `display_name` as defined by this MJKLIC V1 type.
    pub display_name: Option<String>,
}

/// Status of one independently trusted issuer signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustedIssuerKeyStatus {
    /// This key or authority is currently trusted.
    Active,
    /// This key is retired and may only validate eligible historical records.
    Retired,
    /// This key is revoked and must not be accepted.
    Revoked,
}

/// Independently trusted issuer key record used by verifier trust resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedIssuerKey {
    /// Publisher identity resolved against independent trust.
    pub issuer_id: IssuerId,
    /// Identifier resolved by the host cryptographic provider.
    pub key_id: KeyId,
    /// Stable signer identity bound to the signing keys.
    pub signer_id: String,
    /// Complete public-key descriptor set resolved from independent trust.
    pub keys: Vec<PublicKeyDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Earliest time the trust record may be used.
    pub not_before: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional time after which this record must no longer be accepted.
    pub expires_at: Option<IsoDateTime>,
    /// Current status returned by an independent trust or state provider.
    pub status: TrustedIssuerKeyStatus,
}

/// Set of independently trusted keys belonging to one issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedIssuer {
    /// Publisher identity resolved against independent trust.
    pub issuer_id: IssuerId,
    /// Complete public-key descriptor set resolved from independent trust.
    pub keys: Vec<TrustedIssuerKey>,
}

/// Host-owned trust lookup. The license document is never a source of issuer trust.
pub trait IssuerTrustProvider: Send + Sync {
    /// Implement this operation with authenticated host identity and the provider's established trust boundary.
    fn resolve(
        &self,
        issuer_id: &str,
        key_id: &str,
    ) -> Result<Option<TrustedIssuerKey>, Box<dyn std::error::Error + Send + Sync + 'static>>;
}
