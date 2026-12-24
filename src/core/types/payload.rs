//! Issuer-authenticated MJKLIC V1 payload claims.

use serde::{Deserialize, Serialize};

use crate::core::types::acceptance::{RecipientAcceptancePolicy, SubjectProofPolicy};
use crate::core::types::activation::LicenseActivationPolicyV1;
use crate::core::types::common::LicenseId;
use crate::core::types::constraints::LicenseConstraint;
use crate::core::types::device::DeviceBindingPolicy;
use crate::core::types::entitlement::EntitlementGrant;
use crate::core::types::extensions::LicenseExtension;
use crate::core::types::issuer::IssuerDescriptor;
use crate::core::types::revocation::{LicenseRelationship, RevocationReference};
use crate::core::types::subject::LicenseSubject;
use crate::core::types::validity::LicenseValidity;

/// Issuer-authenticated V1 claims describing the grant, subjects, entitlements, validity, and signed policies.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicensePayloadV1 {
    pub schema: String,
    pub schema_version: u8,
    pub license_id: LicenseId,
    pub issuer: IssuerDescriptor,
    pub audience: Vec<String>,
    pub subjects: Vec<LicenseSubject>,
    pub entitlements: Vec<EntitlementGrant>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constraints: Option<Vec<LicenseConstraint>>,
    pub validity: LicenseValidity,
    pub acceptance_policy: RecipientAcceptancePolicy,
    /// Explicit issuer-controlled activation gate; required in MJKLIC V1.
    pub activation_policy: LicenseActivationPolicyV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_proof_policy: Option<SubjectProofPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_binding_policy: Option<DeviceBindingPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation: Option<RevocationReference>,
    /// Each relationship is issuer-signed; amendments never mutate a prior finalized license.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationships: Option<Vec<LicenseRelationship>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Vec<LicenseExtension>>,
}
