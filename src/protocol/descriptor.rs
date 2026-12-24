//! Strict extraction of declared MJKLIC protocol version tuples.
use crate::core::errors::{MajikLicenseInputError, MajikLicenseSchemaError};
use crate::core::schema::SchemaVersionDescriptor;
use crate::protocol::error::ProtocolError;
use ciborium::value::Value as CborValue;
use serde_json::Value;

const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Explicit protocol, payload-schema, and container version tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProtocolVersionDescriptor {
    pub protocol_version: u64,
    pub payload_schema_version: u64,
    pub container_version: u64,
}
impl ProtocolVersionDescriptor {
    pub const V1: Self = Self {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
    };

    pub const fn schema_descriptor(self) -> SchemaVersionDescriptor {
        SchemaVersionDescriptor {
            protocol_version: self.protocol_version,
            payload_schema_version: self.payload_schema_version,
            container_version: self.container_version,
        }
    }

    /// Read only the declared version tuple from an already decoded JSON document.
    /// Extra document properties are not trusted as version metadata.
    pub fn from_document(input: &Value) -> Result<Self, ProtocolError> {
        let document = input
            .as_object()
            .ok_or_else(|| MajikLicenseInputError::new("document must be a plain object"))?;
        if document.get("format").and_then(Value::as_str) != Some("MJKLIC") {
            return Err(MajikLicenseSchemaError::new("Document format must be MJKLIC").into());
        }
        let payload = document
            .get("payload")
            .and_then(Value::as_object)
            .ok_or_else(|| MajikLicenseInputError::new("document.payload must be an object"))?;
        Ok(Self {
            protocol_version: json_version(
                document.get("protocolVersion"),
                "document.protocolVersion",
            )?,
            payload_schema_version: json_version(
                payload.get("schemaVersion"),
                "document.payload.schemaVersion",
            )?,
            container_version: json_version(
                document.get("containerVersion"),
                "document.containerVersion",
            )?,
        })
    }

    /// Read version fields directly from CBOR before protocol-specific byte mapping.
    pub fn from_cbor_document(input: &CborValue) -> Result<Self, ProtocolError> {
        let format = cbor_field(input, "format")?;
        if !matches!(format, CborValue::Text(value) if value == "MJKLIC") {
            return Err(MajikLicenseSchemaError::new("Document format must be MJKLIC").into());
        }
        let payload = cbor_field(input, "payload")?;
        Ok(Self {
            protocol_version: cbor_version(
                cbor_field(input, "protocolVersion")?,
                "document.protocolVersion",
            )?,
            payload_schema_version: cbor_version(
                cbor_field(payload, "schemaVersion")?,
                "document.payload.schemaVersion",
            )?,
            container_version: cbor_version(
                cbor_field(input, "containerVersion")?,
                "document.containerVersion",
            )?,
        })
    }

    pub fn validate(self) -> Result<Self, ProtocolError> {
        for (field, value) in [
            ("protocolVersion", self.protocol_version),
            ("payloadSchemaVersion", self.payload_schema_version),
            ("containerVersion", self.container_version),
        ] {
            if value == 0 || value > MAX_SAFE_INTEGER {
                return Err(MajikLicenseInputError::new(format!(
                    "{field} must be a positive safe-integer version"
                ))
                .into());
            }
        }
        Ok(self)
    }
}
fn json_version(value: Option<&Value>, field: &str) -> Result<u64, ProtocolError> {
    let number = value.and_then(Value::as_number).ok_or_else(|| {
        MajikLicenseInputError::new(format!("{field} must be a positive safe-integer version"))
    })?;
    let version = number
        .as_u64()
        .or_else(|| {
            number
                .as_f64()
                .filter(|n| {
                    n.is_finite() && n.fract() == 0.0 && *n > 0.0 && *n <= MAX_SAFE_INTEGER as f64
                })
                .map(|n| n as u64)
        })
        .ok_or_else(|| {
            MajikLicenseInputError::new(format!("{field} must be a positive safe-integer version"))
        })?;
    if version == 0 || version > MAX_SAFE_INTEGER {
        return Err(MajikLicenseInputError::new(format!(
            "{field} must be a positive safe-integer version"
        ))
        .into());
    }
    Ok(version)
}
fn cbor_field<'a>(value: &'a CborValue, name: &str) -> Result<&'a CborValue, ProtocolError> {
    let CborValue::Map(entries) = value else {
        return Err(
            MajikLicenseInputError::new("CBOR document fields must be stored in maps").into(),
        );
    };
    entries
        .iter()
        .find_map(|(key, value)| match key {
            CborValue::Text(key) if key == name => Some(value),
            _ => None,
        })
        .ok_or_else(|| MajikLicenseInputError::new(format!("document.{name} is required")).into())
}
fn cbor_version(value: &CborValue, field: &str) -> Result<u64, ProtocolError> {
    let CborValue::Integer(integer) = value else {
        return Err(
            MajikLicenseInputError::new(format!("{field} must be an integer version")).into(),
        );
    };
    let version = u64::try_from(i128::from(*integer)).map_err(|_| {
        MajikLicenseInputError::new(format!("{field} must be a positive safe-integer version"))
    })?;
    if version == 0 || version > MAX_SAFE_INTEGER {
        return Err(MajikLicenseInputError::new(format!(
            "{field} must be a positive safe-integer version"
        ))
        .into());
    }
    Ok(version)
}
