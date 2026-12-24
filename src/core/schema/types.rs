//! Protocol-neutral schema version descriptors and validation contracts.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The protocol, payload schema, and container version tuple for one schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaVersionDescriptor {
    pub protocol_version: u64,
    pub payload_schema_version: u64,
    pub container_version: u64,
}

/// Schema contract that validates untrusted JSON input into a typed value.
pub trait VersionedSchema<T> {
    type Error;

    /// Version identifier exposed by this schema implementation.
    fn version(&self) -> u64;

    /// Validate an untrusted JSON value and return the schema's typed representation.
    fn validate(&self, input: &Value) -> Result<T, Self::Error>;
}
