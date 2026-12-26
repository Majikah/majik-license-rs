//! Issuer-signed extensions and trusted critical-extension evaluation context.

use serde::{Deserialize, Serialize};

use crate::core::types::common::{IsoDateTime, IssuerId, JsonValue, LicenseId};

/// One namespaced issuer-signed extension.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseExtension {
    /// Namespace identifying the owner and meaning of this extension.
    pub namespace: String,
    /// When true, verification must fail unless a trusted evaluator understands the extension.
    pub critical: bool,
    /// Value interpreted according to the surrounding type and protocol schema.
    pub value: JsonValue,
}

/// Verifier-derived context supplied only after the license has authenticated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CriticalExtensionEvaluationContext {
    /// Unique license identifier.
    pub license_id: LicenseId,
    /// Publisher identity resolved against independent trust.
    pub issuer_id: IssuerId,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Exact application audience selected by trusted host configuration.
    pub audience: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Subject identifier resolved from authenticated account context.
    pub subject_id: Option<String>,
    /// Trusted current UTC time supplied by the host.
    pub now: IsoDateTime,
}

/// A trusted host evaluator's policy outcome for one critical extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CriticalExtensionEvaluationResult {
    /// Whether the configured validation or evaluation checks passed.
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
    /// Implement this operation using authenticated host context and the provider's trust boundary.
    fn supports(
        &self,
        namespace: &str,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync + 'static>>;

    /// Implement this operation using authenticated host context and the provider's trust boundary.
    fn evaluate(
        &self,
        extension: &LicenseExtension,
        context: &CriticalExtensionEvaluationContext,
    ) -> Result<CriticalExtensionEvaluationResult, Box<dyn std::error::Error + Send + Sync + 'static>>;
}
