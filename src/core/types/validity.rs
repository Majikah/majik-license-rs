//! License validity interval and trusted time context.

use serde::{Deserialize, Serialize};

use crate::core::types::common::IsoDateTime;

/// Time window for which a license grant may be used; omitted expiry means no date-based expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseValidity {
    /// Canonical timestamp at which the issuer created this record.
    pub issued_at: IsoDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Earliest time at which this record may be accepted.
    pub not_before: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional time after which this record must no longer be accepted.
    pub expires_at: Option<IsoDateTime>,
}

/// Current time and whether it came from a trusted host source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeContext {
    /// Trusted current UTC time supplied by the host.
    pub now: IsoDateTime,
    /// Whether the host time value came from a trusted time source.
    pub trusted: bool,
}
