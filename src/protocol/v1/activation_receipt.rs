//! Canonical CBOR wire encoding for detached MJKLIC V1 activation statements.
//!
//! Only schema-declared recipient public-key values are converted from
//! canonical Base64url text to CBOR byte strings. No arbitrary string is
//! heuristically decoded.

use crate::adapters::majik_signature::{to_cbor_value, ExternalCborValue};
use crate::core::cbor::{DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS};
use crate::core::errors::MajikLicenseInputError;
use crate::core::limits::LicenseLimits;
use crate::core::types::activation::{
    ActivationReceiptStatementV1, ActivationRecipientKeyProofStatementV1,
};
use crate::issuer::LifecycleResult;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::Value;

fn external(value: &Value, path: &str) -> LifecycleResult<ExternalCborValue> {
    match value {
        Value::Null => Ok(ExternalCborValue::Null),
        Value::Bool(value) => Ok(ExternalCborValue::Bool(*value)),
        Value::String(value) => {
            if path.starts_with("activationReceipt.recipientKeyBinding.keys[")
                && path.ends_with(".publicKey")
            {
                let bytes = URL_SAFE_NO_PAD.decode(value.as_bytes()).map_err(|_| {
                    MajikLicenseInputError::new(
                        "Activation recipient public key is not canonical Base64url",
                    )
                })?;
                if URL_SAFE_NO_PAD.encode(&bytes) != *value {
                    return Err(MajikLicenseInputError::new(
                        "Activation recipient public key is not canonical unpadded Base64url",
                    )
                    .into());
                }
                return Ok(ExternalCborValue::Bytes(bytes));
            }
            Ok(ExternalCborValue::Text(value.clone()))
        }
        Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                Ok(ExternalCborValue::Integer(value))
            } else if let Some(value) = number.as_u64() {
                Ok(ExternalCborValue::Integer(i64::try_from(value).map_err(
                    |_| {
                        MajikLicenseInputError::new(
                            "Activation statement integer exceeds the supported range",
                        )
                    },
                )?))
            } else {
                Err(
                    MajikLicenseInputError::new("Activation statements permit safe integers only")
                        .into(),
                )
            }
        }
        Value::Array(values) => values
            .iter()
            .enumerate()
            .map(|(index, item)| external(item, &format!("{path}[{index}]")))
            .collect::<LifecycleResult<Vec<_>>>()
            .map(ExternalCborValue::Array),
        Value::Object(values) => values
            .iter()
            .map(|(key, item)| {
                let child = if path == "activationReceipt" && key == "recipientKeyBinding" {
                    "activationReceipt.recipientKeyBinding".to_owned()
                } else if path == "activationReceipt.recipientKeyBinding" && key == "keys" {
                    "activationReceipt.recipientKeyBinding.keys".to_owned()
                } else {
                    format!("{path}.{key}")
                };
                Ok((
                    ExternalCborValue::Text(key.clone()),
                    external(item, &child)?,
                ))
            })
            .collect::<LifecycleResult<Vec<_>>>()
            .map(ExternalCborValue::Map),
    }
}

/// Convert the activation receipt statement to the normative wire value.
/// Recipient public-key descriptor values alone become CBOR byte strings.
pub fn activation_receipt_statement_to_wire(
    statement: &ActivationReceiptStatementV1,
    limits: LicenseLimits,
) -> LifecycleResult<ciborium::value::Value> {
    if statement.recipient_key_binding.keys.is_empty()
        || statement.recipient_key_binding.keys.len() > 32
        || statement.recipient_key_binding.fingerprint != statement.recipient_key_fingerprint
    {
        return Err(MajikLicenseInputError::new(
            "Activation receipt requires a matching non-empty recipient key binding",
        )
        .into());
    }
    let mut seen_algorithms =
        std::collections::HashSet::with_capacity(statement.recipient_key_binding.keys.len());
    for key in &statement.recipient_key_binding.keys {
        if key.key_id != key.algorithm_id
            || key.encoding != crate::core::types::key::PublicKeyEncoding::Base64Url
            || !seen_algorithms.insert(key.algorithm_id.as_str())
        {
            return Err(MajikLicenseInputError::new(
                "Activation receipt recipient key descriptors must be unique and canonical",
            )
            .into());
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(key.public_key.as_bytes())
            .map_err(|_| {
                MajikLicenseInputError::new(
                    "Activation receipt public key is not canonical Base64url",
                )
            })?;
        if URL_SAFE_NO_PAD.encode(&decoded) != key.public_key {
            return Err(MajikLicenseInputError::new(
                "Activation receipt public key is not canonical unpadded Base64url",
            )
            .into());
        }
    }
    // Preserve descriptor array order: the TypeScript wire mapper converts
    // public-key values but deliberately does not sort this signed array.
    let json = serde_json::to_value(statement).map_err(|error| {
        MajikLicenseInputError::new(format!(
            "Unable to serialize activation receipt statement: {error}"
        ))
    })?;
    let external = external(&json, "activationReceipt")?;
    to_cbor_value(&external, limits).map_err(Into::into)
}

/// Encode a detached activation receipt statement using deterministic MJKLIC V1 CBOR.
pub fn encode_activation_receipt_statement_v1(
    statement: &ActivationReceiptStatementV1,
    cbor: &dyn DeterministicCborCodec,
    limits: LicenseLimits,
) -> LifecycleResult<Vec<u8>> {
    if statement.protocol_version != 1
        || statement.payload_schema_version != 1
        || statement.container_version != 1
        || statement.purpose != "activate-license"
    {
        return Err(MajikLicenseInputError::new(
            "Activation receipt statement has an unsupported version or purpose",
        )
        .into());
    }
    let wire = activation_receipt_statement_to_wire(statement, limits)?;
    let bytes = cbor.encode(&wire, MJKLIC_V1_CBOR_OPTIONS)?;
    if bytes.is_empty() || bytes.len() > limits.max_payload_bytes() {
        return Err(crate::core::errors::MajikLicenseLimitError::new(
            "Canonical activation receipt statement exceeds the configured payload-size limit",
        )
        .into());
    }
    Ok(bytes)
}

/// Encode a first-time recipient-key enrollment statement with a byte-string nonce.
pub fn encode_activation_recipient_key_proof_statement_v1(
    statement: &ActivationRecipientKeyProofStatementV1,
    cbor: &dyn DeterministicCborCodec,
    limits: LicenseLimits,
) -> LifecycleResult<Vec<u8>> {
    if statement.protocol_version != 1
        || statement.payload_schema_version != 1
        || statement.container_version != 1
        || statement.purpose != "enroll-recipient-key-at-activation"
        || statement.nonce.len() != 32
    {
        return Err(MajikLicenseInputError::new(
            "Activation enrollment statement has an unsupported version, purpose, or nonce",
        )
        .into());
    }
    let json = serde_json::to_value(statement).map_err(|error| {
        MajikLicenseInputError::new(format!(
            "Unable to serialize activation enrollment statement: {error}"
        ))
    })?;
    let mut external = external(&json, "activationEnrollment")?;
    let ExternalCborValue::Map(fields) = &mut external else {
        return Err(MajikLicenseInputError::new(
            "Activation enrollment statement must encode as a map",
        )
        .into());
    };
    let nonce = fields
        .iter_mut()
        .find_map(|(key, value)| match key {
            ExternalCborValue::Text(name) if name == "nonce" => Some(value),
            _ => None,
        })
        .ok_or_else(|| MajikLicenseInputError::new("Activation enrollment nonce is missing"))?;
    *nonce = ExternalCborValue::Bytes(statement.nonce.clone());
    let wire = to_cbor_value(&external, limits)?;
    let bytes = cbor.encode(&wire, MJKLIC_V1_CBOR_OPTIONS)?;
    if bytes.is_empty() || bytes.len() > limits.max_payload_bytes() {
        return Err(crate::core::errors::MajikLicenseLimitError::new(
            "Canonical activation enrollment statement exceeds the configured payload-size limit",
        )
        .into());
    }
    Ok(bytes)
}
