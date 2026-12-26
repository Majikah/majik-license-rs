//! Revocation references, trusted status records, and signed license relationships.

use serde::{Deserialize, Serialize};

use crate::core::types::common::{IsoDateTime, IssuerId, LicenseId};

pub const DEFAULT_REVOCATION_STATUS_MAX_AGE_SECONDS: u64 = 300;
pub const MAX_REVOCATION_STATUS_MAX_AGE_SECONDS: u64 = 86_400;

/// Signed reference to an independently hosted revocation status record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationReference {
    pub revocation_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_url: Option<String>,
}

/// Current status returned by an independently configured revocation provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RevocationStatusValue {
    Good,
    Revoked,
    Unknown,
}

/// Provider status for a license; identity, freshness, expiry, and context must still be checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationStatus {
    pub revocation_id: String,
    pub license_id: LicenseId,
    pub issuer_id: IssuerId,
    pub status: RevocationStatusValue,
    pub checked_at: IsoDateTime,
    pub expires_at: IsoDateTime,
}

/// Signed relationship metadata for explicit license amendments and revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum LicenseRelationship {
    Supersedes {
        license_id: LicenseId,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Revokes {
        license_id: LicenseId,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

/// Trusted context for evaluating revocation freshness and binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationCheckContext {
    pub license_id: LicenseId,
    pub issuer_id: IssuerId,
    pub now: IsoDateTime,
    pub maximum_status_age_seconds: u64,
}

/// Host-owned trusted revocation lookup. Implementations should obtain status from
/// an independently authenticated source; the verifier still validates every
/// returned identity and timestamp before accepting a "good" result.
pub trait RevocationProvider: Send + Sync {
    fn check(
        &self,
        reference: &RevocationReference,
        context: &RevocationCheckContext,
    ) -> Result<RevocationStatus, Box<dyn std::error::Error + Send + Sync + 'static>>;
}
