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

/// Trusted host policy boundary for critical extension semantics.
///
/// Capability discovery is not sufficient by itself: the verifier also calls
/// evaluate() for the exact signed extension and accepts it only when the
/// returned result is well-formed and valid.
pub trait CriticalExtensionEvaluator: Send + Sync {
    fn supports(
        &self,
        namespace: &str,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync + 'static>>;

    fn evaluate(
        &self,
        extension: &LicenseExtension,
        context: &CriticalExtensionEvaluationContext,
    ) -> Result<CriticalExtensionEvaluationResult, Box<dyn std::error::Error + Send + Sync + 'static>>;
}
