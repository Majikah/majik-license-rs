//! Entitlement grants, scopes, and runtime requirements.

use serde::{Deserialize, Serialize};

use crate::core::types::common::{EntitlementName, JsonValue, SubjectId};

/// Defines whether an entitlement applies to the entire license or one named subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
/// Available entitlement scope cases in the MJKLIC SDK.
pub enum EntitlementScope {
    /// The `License` case of this result or policy type.
    License,
    /// The `Subject` case of this result or policy type.
    Subject { subject_id: SubjectId },
}

/// One feature or usage right granted by the issuer, optionally with value, quantity, and unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntitlementGrant {
    /// Value for `name` as defined by the MJKLIC V1 type.
    pub name: EntitlementName,
    /// Defines whether a value applies to the whole license or one named subject.
    pub scope: EntitlementScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `value` as defined by the MJKLIC V1 type.
    pub value: Option<JsonValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional numeric allowance attached to the grant.
    pub quantity: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional label describing the quantity.
    pub unit: Option<String>,
}

/// Feature requirement that a runtime check must find for the requested subject.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntitlementRequirement {
    /// Value for `name` as defined by the MJKLIC V1 type.
    pub name: EntitlementName,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Subject ID resolved from authenticated account context.
    pub subject_id: Option<SubjectId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `minimum_quantity` as defined by the MJKLIC V1 type.
    pub minimum_quantity: Option<f64>,
}
