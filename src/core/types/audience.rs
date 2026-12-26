//! Audience identity and trusted verification context.

use serde::{Deserialize, Serialize};

use crate::core::types::common::AudienceId;

/// Identifies an application or product that may consume a license.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudienceDescriptor {
    /// Value for `id` as defined by this protocol type.
    pub id: AudienceId,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional human-readable label; it does not establish trust.
    pub display_name: Option<String>,
}

/// Rule used when comparing a requested application audience with the signed audience list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AudiencePolicy {
    /// The requested audience must exactly match the configured application identifier.
    Exact,
    /// Any one of the signed application audience identifiers may match.
    AnyListed,
}

/// Trusted application audience supplied to verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudienceContext {
    /// Exact application audience from trusted host configuration.
    pub expected_audience: AudienceId,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional audience matching policy.
    pub policy: Option<AudiencePolicy>,
}
