//! Unsigned display-only license metadata.

use serde::{Deserialize, Serialize};

use crate::core::types::common::JsonObject;

/// Display information about the software product associated with a license.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseSoftwareMetadata {
    /// Human-readable name shown to the license holder.
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional stable product or application identifier.
    pub identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Version identifier for the product or protocol object.
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Software publisher or vendor name.
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional human-readable description.
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional public product URL.
    pub website_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional public logo URL.
    pub logo_url: Option<String>,
}

/// Display information and support links for the publisher, not an issuer trust record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseIssuerMetadata {
    /// Human-readable name shown to the license holder.
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional public product URL.
    pub website_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional customer-support URL.
    pub support_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional privacy-policy URL.
    pub privacy_policy_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional terms-of-service URL.
    pub terms_of_service_url: Option<String>,
}

/// Display information about the application build or channel associated with the license.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseApplicationMetadata {
    /// Human-readable name shown to the license holder.
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional stable product or application identifier.
    pub identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Version identifier for the product or protocol object.
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `build` in this MJKLIC SDK type.
    pub build: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `channel` in this MJKLIC SDK type.
    pub channel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional public product URL.
    pub website_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `icon_url` in this MJKLIC SDK type.
    pub icon_url: Option<String>,
}

/// Optional display information about the operating system or runtime environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicensePlatformMetadata {
    /// Human-readable name shown to the license holder.
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Version identifier for the product or protocol object.
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `architecture` in this MJKLIC SDK type.
    pub architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `runtime` in this MJKLIC SDK type.
    pub runtime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `runtime_version` in this MJKLIC SDK type.
    pub runtime_version: Option<String>,
}

/// JSON value permitted in the document's unsigned display metadata.
pub type LicenseMetadataValue = serde_json::Value;

/// JSON object used for application-defined flattened display fields.
pub type LicenseMetadataJSON = JsonObject;

/// Unsigned, display-only information stored on the outer MJKLIC document.
///
/// Rust exposes application-defined metadata as a flattened JSON object. Unlike
/// the TypeScript generic type, required custom keys are not expressed in the
/// Rust type system; callers must apply the metadata validator before use.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseMetadata {
    /// Value for `software` in this MJKLIC SDK type.
    pub software: LicenseSoftwareMetadata,
    /// Value for `issuer` in this MJKLIC SDK type.
    pub issuer: LicenseIssuerMetadata,
    /// Value for `application` in this MJKLIC SDK type.
    pub application: LicenseApplicationMetadata,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `platform` in this MJKLIC SDK type.
    pub platform: Option<LicensePlatformMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional human-readable description.
    pub description: Option<String>,
    #[serde(flatten)]
    /// Value for `custom_fields` in this MJKLIC SDK type.
    pub custom_fields: JsonObject,
}
