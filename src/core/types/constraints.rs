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
/// Available cases in this MJKLIC protocol type.
pub enum LicenseConstraint {
    /// The `MaxDevices` case of this protocol type.
    MaxDevices {
        maximum: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        subject_id: Option<SubjectId>,
    },
    /// The `MinimumVersion` case of this protocol type.
    MinimumVersion {
        version: String,
    },
    /// The `MaximumVersion` case of this protocol type.
    MaximumVersion {
        version: String,
    },
    /// The `RegionAllowlist` case of this protocol type.
    RegionAllowlist {
        regions: Vec<String>,
    },
    /// The `Custom` case of this protocol type.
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
    /// Application version supplied by the trusted installation or update system.
    pub application_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Region value supplied by trusted host configuration.
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Current device count from the publisher's trusted registry.
    pub device_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Subject identifier resolved from authenticated account context.
    pub subject_id: Option<SubjectId>,
}
