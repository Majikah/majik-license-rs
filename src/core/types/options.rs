//! Trusted verification context and detached evidence inputs.

use serde::{Deserialize, Serialize};

use crate::core::types::activation::ActivationReceiptV1;
use crate::core::types::device::DeviceProofV1;
use crate::core::types::subject_proof::SubjectSessionProofV1;

/// Context supplied by the host for one verification operation.
///
/// Values such as subject identity, audience, device fingerprint, region, and
/// device count must come from authenticated application context. They are not
/// established by the license document or by a client-supplied proof alone.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Exact application audience selected by trusted host configuration.
    pub audience: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Subject identifier resolved from authenticated account context.
    pub subject_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Trusted current UTC time supplied by the host.
    pub now: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `application_version` as defined by this MJKLIC V1 type.
    pub application_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `region` as defined by this MJKLIC V1 type.
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `device_count` as defined by this MJKLIC V1 type.
    pub device_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Fingerprint of the registered device public-key binding.
    pub device_key_fingerprint: Option<String>,
    #[serde(default)]
    /// Value for `require_revocation_check` as defined by this MJKLIC V1 type.
    pub require_revocation_check: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `maximum_revocation_status_age_seconds` as defined by this MJKLIC V1 type.
    pub maximum_revocation_status_age_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Detached activation receipt supplied for verification.
    pub activation_receipt: Option<ActivationReceiptV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Fresh proof of control of the enrolled subject key, when required.
    pub subject_session_proof: Option<SubjectSessionProofV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Fresh proof of control of the registered device key, when required.
    pub device_proof: Option<DeviceProofV1>,
}
