//! License subject identity, key binding, and host-provided identity context.

use serde::{Deserialize, Serialize};

use crate::core::types::common::{JsonObject, SubjectId};
use crate::core::types::entitlement::EntitlementGrant;
use crate::core::types::key::SubjectKeyBinding;

/// Application-defined identifier for a subject identity, such as an account reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectIdentityDescriptor {
    #[serde(rename = "type")]
    /// Value for `type_name` as defined by the MJKLIC V1 type.
    pub type_name: String,
    /// Value for `value` as defined by the MJKLIC V1 type.
    pub value: String,
}

/// One person, account, or organization member receiving license rights.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseSubject {
    /// Subject ID resolved from authenticated account context.
    pub subject_id: SubjectId,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `identity` as defined by the MJKLIC V1 type.
    pub identity: Option<SubjectIdentityDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `key_bindings` as defined by the MJKLIC V1 type.
    pub key_bindings: Option<Vec<SubjectKeyBinding>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `acceptance_key_binding_fingerprint` as defined by the MJKLIC V1 type.
    pub acceptance_key_binding_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Feature rights granted by the issuer.
    pub entitlements: Option<Vec<EntitlementGrant>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Display-only information; never use it to authorize an operation.
    pub metadata: Option<JsonObject>,
}

/// Authenticated subject identity supplied by the host during license checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectContext {
    /// Subject ID resolved from authenticated account context.
    pub subject_id: SubjectId,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `identity` as defined by the MJKLIC V1 type.
    pub identity: Option<SubjectIdentityDescriptor>,
}
