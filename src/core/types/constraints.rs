//! Issuer-signed usage constraints and trusted host evaluation context.

use serde::{Deserialize, Serialize};

use crate::core::types::common::{JsonValue, SubjectId};

/// Issuer-signed usage condition such as a device limit, version range, or region allowlist.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum LicenseConstraint {
    MaxDevices {
        maximum: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        subject_id: Option<SubjectId>,
    },
    MinimumVersion {
        version: String,
    },
    MaximumVersion {
        version: String,
    },
    RegionAllowlist {
        regions: Vec<String>,
    },
    Custom {
        namespace: String,
        value: JsonValue,
    },
}

/// Trusted host context used when evaluating signed license constraints.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ConstraintContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<SubjectId>,
}
