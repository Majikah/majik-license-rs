//! Revocation references, trusted status records, and signed license relationships.

use serde::{Deserialize, Serialize};

use crate::core::types::common::{IsoDateTime, IssuerId, LicenseId};

/// Data and configuration for default_revocation_status_max_age_seconds.
pub const DEFAULT_REVOCATION_STATUS_MAX_AGE_SECONDS: u64 = 300;
/// Data and configuration for max_revocation_status_max_age_seconds.
pub const MAX_REVOCATION_STATUS_MAX_AGE_SECONDS: u64 = 86_400;

/// Signed reference to an independently hosted revocation status record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationReference {
    /// Stable ID used by the independent revocation provider.
    pub revocation_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional status location hint; it is not a trust anchor.
    pub status_url: Option<String>,
}

/// Current status returned by an independently configured revocation provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RevocationStatusValue {
    /// The license is not revoked at the time of this status check.
    Good,
    /// The license has been revoked.
    Revoked,
    /// The provider cannot determine the license's current revocation status.
    Unknown,
}

/// Provider status for a license; identity, freshness, expiry, and context must still be checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationStatus {
    /// Stable ID used by the independent revocation provider.
    pub revocation_id: String,
    /// Unique license identifier.
    pub license_id: LicenseId,
    /// Publisher identity resolved against independent trust.
    pub issuer_id: IssuerId,
    /// Current status from an independent host trust or state provider.
    pub status: RevocationStatusValue,
    /// Trusted time at which the provider checked the status.
    pub checked_at: IsoDateTime,
    /// Optional time after which this record must no longer be accepted.
    pub expires_at: IsoDateTime,
}

/// Signed relationship metadata for explicit license amendments and revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
/// Available cases in this MJKLIC protocol type.
pub enum LicenseRelationship {
    /// The `Supersedes` case of this protocol type.
    Supersedes {
        license_id: LicenseId,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// The `Revokes` case of this protocol type.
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
    /// Unique license identifier.
    pub license_id: LicenseId,
    /// Publisher identity resolved against independent trust.
    pub issuer_id: IssuerId,
    /// Trusted current UTC time supplied by the host.
    pub now: IsoDateTime,
    /// Maximum age allowed for the returned status.
    pub maximum_status_age_seconds: u64,
}

/// Host-owned trusted revocation lookup. Implementations should obtain status from
/// an independently authenticated source; the verifier still validates every
/// returned identity and timestamp before accepting a "good" result.
pub trait RevocationProvider: Send + Sync {
    /// Implement this operation using authenticated host context and the provider's trust boundary.
    fn check(
        &self,
        reference: &RevocationReference,
        context: &RevocationCheckContext,
    ) -> Result<RevocationStatus, Box<dyn std::error::Error + Send + Sync + 'static>>;
}
