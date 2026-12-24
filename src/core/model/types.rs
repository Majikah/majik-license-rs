//! Protocol-neutral contracts for immutable version-specific document models.

use crate::core::schema::SchemaVersionDescriptor;
use serde::{Deserialize, Serialize};

/// Logical lifecycle labels shared by SDK workflows. These labels are not
/// evidence of cryptographic verification or runtime usability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LicenseWorkflowState {
    Draft,
    Pending,
    ReadyToFinalize,
    Finalized,
    VerifiedUsable,
}

/// Shared contract implemented by version-specific immutable license models.
pub trait LicenseDocumentModel {
    type Document;
    type Payload;

    fn protocol_descriptor(&self) -> SchemaVersionDescriptor;
    fn document(&self) -> &Self::Document;
    fn payload(&self) -> &Self::Payload;
}


/// Object-safe immutable model contract shared by protocol generations.
pub trait VersionedLicenseDocumentModel: Send + Sync {
    fn protocol_descriptor(&self) -> SchemaVersionDescriptor;
    fn to_json_value(&self) -> Result<serde_json::Value, serde_json::Error>;
    fn as_any(&self) -> &dyn std::any::Any;
}
