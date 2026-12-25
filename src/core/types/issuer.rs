//! Issuer identity and independently trusted issuer-key records.

use serde::{Deserialize, Serialize};

use crate::core::types::common::{IsoDateTime, IssuerId, KeyId};
use crate::core::types::key::PublicKeyDescriptor;

/// Authenticated issuer identity carried by the license payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuerDescriptor {
    pub issuer_id: IssuerId,
    pub key_id: KeyId,
    pub signer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// Status of one independently trusted issuer signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustedIssuerKeyStatus {
    Active,
    Retired,
    Revoked,
}

/// Independently trusted issuer key record used by verifier trust resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedIssuerKey {
    pub issuer_id: IssuerId,
    pub key_id: KeyId,
    pub signer_id: String,
    pub keys: Vec<PublicKeyDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<IsoDateTime>,
    pub status: TrustedIssuerKeyStatus,
}

/// Set of independently trusted keys belonging to one issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedIssuer {
    pub issuer_id: IssuerId,
    pub keys: Vec<TrustedIssuerKey>,
}

/// Host-owned trust lookup. The license document is never a source of issuer trust.
pub trait IssuerTrustProvider: Send + Sync {
    fn resolve(
        &self,
        issuer_id: &str,
        key_id: &str,
    ) -> Result<Option<TrustedIssuerKey>, Box<dyn std::error::Error + Send + Sync + 'static>>;
}
