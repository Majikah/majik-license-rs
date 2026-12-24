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
pub enum EntitlementScope {
    License,
    Subject { subject_id: SubjectId },
}

/// One feature or usage right granted by the issuer, optionally with value, quantity, and unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntitlementGrant {
    pub name: EntitlementName,
    pub scope: EntitlementScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<JsonValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quantity: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

/// Feature requirement that a runtime check must find for the requested subject.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntitlementRequirement {
    pub name: EntitlementName,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<SubjectId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_quantity: Option<f64>,
}
