//! License validity interval and trusted time context.

use serde::{Deserialize, Serialize};

use crate::core::types::common::IsoDateTime;

/// Time window for which a license grant may be used; omitted expiry means no date-based expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseValidity {
    pub issued_at: IsoDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<IsoDateTime>,
}

/// Current time and whether it came from a trusted host source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeContext {
    pub now: IsoDateTime,
    pub trusted: bool,
}
