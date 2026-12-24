//! Shared protocol-neutral aliases and JSON value types.
//!
//! Identifier aliases intentionally remain strings, matching the TypeScript
//! source contracts. They do not validate caller input or imply trust.

use serde::{Deserialize, Serialize};

/// JSON scalar value (string, number, boolean, or null).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonPrimitive {
    String(String),
    Number(serde_json::Number),
    Boolean(bool),
    Null,
}

/// Recursively nested JSON-compatible value supported by the SDK.
pub type JsonValue = serde_json::Value;

/// JSON object containing only supported JSON values.
pub type JsonObject = serde_json::Map<String, JsonValue>;

/// Canonical ISO 8601 date-time text used by protocol-facing contracts.
pub type IsoDateTime = String;

/// URL-safe Base64 text used for binary values represented in JSON documents.
pub type Base64Url = String;

/// Stable identifier for one license grant.
pub type LicenseId = String;
/// Stable identifier for a license publisher or issuing authority.
pub type IssuerId = String;
/// Identifier for one recipient in the publisher's authenticated identity system.
pub type SubjectId = String;
/// Stable identifier for an application, product, or service allowed to use a license.
pub type AudienceId = String;
/// Stable name for a capability or right granted by a license.
pub type EntitlementName = String;
/// Publisher-assigned identifier for a public signing key.
pub type KeyId = String;
/// Fingerprint identifying a public-key set or subject/device key binding.
pub type KeyFingerprint = String;

/// Version number selecting the license protocol's processing and security rules.
pub type ProtocolVersion = u32;
/// Version number selecting the signed payload data structure.
pub type PayloadSchemaVersion = u32;
/// Version number selecting the outer license-file representation.
pub type ContainerVersion = u32;

// TypeScript's MaybePromise and DeepReadonly are intentionally not reproduced
// as aliases: Rust async traits express asynchronous host boundaries, while
// ownership and borrowing provide the corresponding no-shared-mutation model.
