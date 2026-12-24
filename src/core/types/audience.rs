//! Audience identity and trusted verification context.

use serde::{Deserialize, Serialize};

use crate::core::types::common::AudienceId;

/// Identifies an application or product that may consume a license.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudienceDescriptor {
    pub id: AudienceId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// Rule used when comparing a requested application audience with the signed audience list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AudiencePolicy {
    Exact,
    AnyListed,
}

/// Trusted application audience supplied to verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudienceContext {
    pub expected_audience: AudienceId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<AudiencePolicy>,
}
