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
    pub type_name: String,
    pub value: String,
}

/// One person, account, or organization member receiving license rights.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseSubject {
    pub subject_id: SubjectId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<SubjectIdentityDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_bindings: Option<Vec<SubjectKeyBinding>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acceptance_key_binding_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entitlements: Option<Vec<EntitlementGrant>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<JsonObject>,
}

/// Authenticated subject identity supplied by the host during license checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectContext {
    pub subject_id: SubjectId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<SubjectIdentityDescriptor>,
}
