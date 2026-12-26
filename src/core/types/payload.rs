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
    /// Value for `schema` as defined by the MJKLIC V1 type.
    pub schema: String,
    /// Value for `schema_version` as defined by the MJKLIC V1 type.
    pub schema_version: u8,
    /// Unique license identifier.
    pub license_id: LicenseId,
    /// Value for `issuer` as defined by the MJKLIC V1 type.
    pub issuer: IssuerDescriptor,
    /// Exact application audience selected by trusted host configuration.
    pub audience: Vec<String>,
    /// Value for `subjects` as defined by the MJKLIC V1 type.
    pub subjects: Vec<LicenseSubject>,
    /// Feature rights granted by the issuer.
    pub entitlements: Vec<EntitlementGrant>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `constraints` as defined by the MJKLIC V1 type.
    pub constraints: Option<Vec<LicenseConstraint>>,
    /// Signed issuance, not-before, and optional expiry window.
    pub validity: LicenseValidity,
    /// Signed rule specifying the required recipient signatures.
    pub acceptance_policy: RecipientAcceptancePolicy,
    /// Explicit issuer-controlled activation gate; required in MJKLIC V1.
    pub activation_policy: LicenseActivationPolicyV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `subject_proof_policy` as defined by the MJKLIC V1 type.
    pub subject_proof_policy: Option<SubjectProofPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `device_binding_policy` as defined by the MJKLIC V1 type.
    pub device_binding_policy: Option<DeviceBindingPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `revocation` as defined by the MJKLIC V1 type.
    pub revocation: Option<RevocationReference>,
    /// Each relationship is issuer-signed; amendments never mutate a prior finalized license.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationships: Option<Vec<LicenseRelationship>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `extensions` as defined by the MJKLIC V1 type.
    pub extensions: Option<Vec<LicenseExtension>>,
}
