//! Issuer-signed extensions and trusted critical-extension evaluation context.

use serde::{Deserialize, Serialize};

use crate::core::types::common::{IsoDateTime, IssuerId, JsonValue, LicenseId};

/// One namespaced issuer-signed extension.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseExtension {
    pub namespace: String,
    pub critical: bool,
    pub value: JsonValue,
}

/// Verifier-derived context supplied only after the license has authenticated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CriticalExtensionEvaluationContext {
    pub license_id: LicenseId,
    pub issuer_id: IssuerId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    pub now: IsoDateTime,
}

/// A trusted host evaluator's policy outcome for one critical extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CriticalExtensionEvaluationResult {
    pub valid: bool,
    /// Stable safe reason code; raw extension data must not be included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
}
