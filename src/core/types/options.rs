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
    pub audience: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_key_fingerprint: Option<String>,
    #[serde(default)]
    pub require_revocation_check: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_revocation_status_age_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activation_receipt: Option<ActivationReceiptV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_session_proof: Option<SubjectSessionProofV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_proof: Option<DeviceProofV1>,
}
