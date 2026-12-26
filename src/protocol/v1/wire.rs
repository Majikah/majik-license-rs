//! MJKLIC V1 JSON-model to deterministic-CBOR wire mapping.
//!
//! Only schema-declared public-key and Majik Signature byte fields are changed
//! to CBOR byte strings. Arbitrary metadata strings are never heuristically decoded.

use crate::core::cbor::CborValue;
use crate::core::errors::{MajikLicenseCodecError, MajikLicenseInputError, MajikLicenseParseError};
use crate::core::limits::{LicenseLimits, MAX_SAFE_INTEGER};
use crate::core::types::document::MjklicDocumentV1;
use crate::core::types::proofs::{LicenseDigest, MajikLicenseFinalizationStatementV1};
use crate::core::validation::document::validate_license_document_v1_with_limits;
use crate::core::validation::validate_license_document_v1;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ciborium::value::Value;
use majik_signature::core::hash::{MajikHash, MajikHashCBOR, MajikHashJSON};
use majik_signature::protocol::v2::types::MultiSigEnvelopeV2JSON;
use majik_signature::{MajikSignatureEnvelopeV2, MajikSignatureRecordV2, MajikSignatureV2JSON};
use serde_json::{Map, Number, Value as JsonValue};

fn codec_input(message: impl Into<String>) -> MajikLicenseCodecError {
    MajikLicenseInputError::new(message).into()
}

fn codec_parse(message: impl Into<String>) -> MajikLicenseCodecError {
    MajikLicenseParseError::new(message).into()
}

fn decode_library_cbor(bytes: &[u8], field: &str) -> Result<Value, MajikLicenseCodecError> {
    let mut remaining = bytes;
    let value = ciborium::de::from_reader(&mut remaining)
        .map_err(|error| codec_input(format!("{field} CBOR conversion failed: {error}")))?;
    if !remaining.is_empty() {
        return Err(codec_input(format!(
            "{field} CBOR conversion produced trailing data"
        )));
    }
    Ok(value)
}

fn encode_library_cbor(value: &Value, field: &str) -> Result<Vec<u8>, MajikLicenseCodecError> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes)
        .map_err(|error| codec_input(format!("{field} CBOR conversion failed: {error}")))?;
    Ok(bytes)
}

fn signature_record_to_wire(input: &JsonValue) -> Result<CborValue, MajikLicenseCodecError> {
    let record: MajikSignatureV2JSON = serde_json::from_value(input.clone())
        .map_err(|error| codec_input(format!("Invalid Majik Signature V2 record: {error}")))?;
    let record = MajikSignatureRecordV2::from_json(record)
        .map_err(|error| codec_input(format!("Invalid Majik Signature V2 record: {error}")))?;
    decode_library_cbor(
        &record.to_cbor().map_err(|error| {
            codec_input(format!(
                "Majik Signature V2 record encoding failed: {error}"
            ))
        })?,
        "Majik Signature V2 record",
    )
}

fn signature_record_from_wire(input: &CborValue) -> Result<JsonValue, MajikLicenseCodecError> {
    let bytes = encode_library_cbor(input, "Majik Signature V2 record")?;
    let record = MajikSignatureRecordV2::from_cbor(&bytes).map_err(|error| {
        codec_parse(format!(
            "Invalid Majik Signature V2 record in CBOR: {error}"
        ))
    })?;
    serde_json::to_value(record.to_json()).map_err(|error| {
        codec_parse(format!(
            "Majik Signature V2 record normalization failed: {error}"
        ))
    })
}

fn signature_envelope_to_wire(input: &JsonValue) -> Result<CborValue, MajikLicenseCodecError> {
    let envelope_json: MultiSigEnvelopeV2JSON = serde_json::from_value(input.clone())
        .map_err(|error| codec_input(format!("Invalid Majik Signature V2 envelope: {error}")))?;
    let envelope = MajikSignatureEnvelopeV2::from_json(envelope_json)
        .map_err(|error| codec_input(format!("Invalid Majik Signature V2 envelope: {error}")))?;
    let bytes = envelope.to_cbor().map_err(|error| {
        codec_input(format!(
            "Majik Signature V2 envelope encoding failed: {error}"
        ))
    })?;
    decode_library_cbor(&bytes, "Majik Signature V2 envelope")
}

fn signature_envelope_from_wire(input: &CborValue) -> Result<JsonValue, MajikLicenseCodecError> {
    let bytes = encode_library_cbor(input, "Majik Signature V2 envelope")?;
    let envelope = MajikSignatureEnvelopeV2::from_cbor(&bytes).map_err(|error| {
        codec_parse(format!(
            "Invalid Majik Signature V2 envelope in CBOR: {error}"
        ))
    })?;
    serde_json::to_value(envelope.to_json()).map_err(|error| {
        codec_parse(format!(
            "Majik Signature V2 envelope normalization failed: {error}"
        ))
    })
}

fn digest_algorithm_to_signature(algorithm: &str) -> String {
    if algorithm.starts_with("hash:") {
        algorithm.to_owned()
    } else {
        format!("hash:{algorithm}")
    }
}

fn digest_to_wire(input: &JsonValue, field: &str) -> Result<CborValue, MajikLicenseCodecError> {
    let digest: LicenseDigest = serde_json::from_value(input.clone())
        .map_err(|error| codec_input(format!("{field} is malformed: {error}")))?;
    let hash = MajikHash::from_json(&MajikHashJSON {
        alg: digest_algorithm_to_signature(&digest.algorithm),
        hash: digest.value,
    })
    .map_err(|error| codec_input(format!("{field} is invalid: {error}")))?;
    let hash = hash.to_cbor();
    Ok(Value::Map(vec![
        (Value::Text("alg".to_owned()), Value::Text(hash.alg)),
        (Value::Text("hash".to_owned()), Value::Bytes(hash.hash)),
    ]))
}

fn cbor_map_field_mut<'a>(
    value: &'a mut CborValue,
    key: &str,
    field: &str,
) -> Result<&'a mut CborValue, MajikLicenseCodecError> {
    let Value::Map(entries) = value else {
        return Err(codec_input(format!("{field} must be a CBOR map")));
    };
    entries
        .iter_mut()
        .find_map(|(candidate, item)| match candidate {
            Value::Text(name) if name == key => Some(item),
            _ => None,
        })
        .ok_or_else(|| codec_input(format!("{field}.{key} is required")))
}

fn cbor_map_field<'a>(
    value: &'a CborValue,
    key: &str,
    field: &str,
) -> Result<&'a CborValue, MajikLicenseCodecError> {
    let Value::Map(entries) = value else {
        return Err(codec_parse(format!("{field} must be a CBOR map")));
    };
    entries
        .iter()
        .find_map(|(candidate, item)| match candidate {
            Value::Text(name) if name == key => Some(item),
            _ => None,
        })
        .ok_or_else(|| codec_parse(format!("{field}.{key} is required")))
}

fn digest_from_wire(input: &CborValue, field: &str) -> Result<JsonValue, MajikLicenseCodecError> {
    let algorithm = match cbor_map_field(input, "alg", field)? {
        Value::Text(value) => value.clone(),
        _ => return Err(codec_parse(format!("{field}.alg must be CBOR text"))),
    };
    let hash = match cbor_map_field(input, "hash", field)? {
        Value::Bytes(value) => value.clone(),
        _ => {
            return Err(codec_parse(format!(
                "{field}.hash must be a CBOR byte string"
            )))
        }
    };
    let parsed = MajikHash::from_cbor(&MajikHashCBOR {
        alg: algorithm,
        hash,
    })
    .map_err(|error| codec_parse(format!("{field} is an invalid MajikHash: {error}")))?;
    let normalized = parsed.to_json();
    let algorithm = normalized
        .alg
        .strip_prefix("hash:")
        .unwrap_or(&normalized.alg);
    serde_json::to_value(LicenseDigest {
        algorithm: algorithm.to_owned(),
        value: normalized.hash,
    })
    .map_err(|error| codec_parse(format!("{field} normalization failed: {error}")))
}

fn json_to_cbor(
    input: &JsonValue,
    field: &str,
    depth: usize,
) -> Result<CborValue, MajikLicenseCodecError> {
    if depth > 16 {
        return Err(codec_input(format!(
            "{field} exceeds the maximum CBOR nesting depth"
        )));
    }
    match input {
        JsonValue::Null => Ok(Value::Null),
        JsonValue::Bool(value) => Ok(Value::Bool(*value)),
        JsonValue::String(value) => Ok(Value::Text(value.clone())),
        JsonValue::Number(value) => {
            if let Some(value) = value.as_i64() {
                Ok(Value::Integer(value.into()))
            } else if let Some(value) = value.as_u64() {
                Ok(Value::Integer(value.into()))
            } else if let Some(value) = value.as_f64() {
                // Domain models represent optional entitlement quantities as f64.
                // Integral, JavaScript-safe values must still use CBOR integers,
                // never floating-point wire values.
                if !value.is_finite()
                    || value.fract() != 0.0
                    || value.abs() > MAX_SAFE_INTEGER as f64
                {
                    return Err(codec_input(format!("{field} must be a safe integer")));
                }
                if value < 0.0 {
                    Ok(Value::Integer((value as i64).into()))
                } else {
                    Ok(Value::Integer((value as u64).into()))
                }
            } else {
                Err(codec_input(format!("{field} must be a safe integer")))
            }
        }
        JsonValue::Array(values) => values
            .iter()
            .enumerate()
            .map(|(index, value)| json_to_cbor(value, &format!("{field}[{index}]"), depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        JsonValue::Object(values) => {
            let mut entries = Vec::with_capacity(values.len());
            for (key, value) in values {
                entries.push((
                    Value::Text(key.clone()),
                    json_to_cbor(value, &format!("{field}.{key}"), depth + 1)?,
                ));
            }
            Ok(Value::Map(entries))
        }
    }
}

fn cbor_to_json(
    input: &CborValue,
    field: &str,
    depth: usize,
) -> Result<JsonValue, MajikLicenseCodecError> {
    if depth > 16 {
        return Err(codec_parse(format!(
            "{field} exceeds the maximum CBOR nesting depth"
        )));
    }
    match input {
        Value::Null => Ok(JsonValue::Null),
        Value::Bool(value) => Ok(JsonValue::Bool(*value)),
        Value::Integer(value) => {
            let value = i128::from(*value);
            if let Ok(value) = i64::try_from(value) {
                Ok(JsonValue::Number(Number::from(value)))
            } else if let Ok(value) = u64::try_from(value) {
                Ok(JsonValue::Number(Number::from(value)))
            } else {
                Err(codec_parse(format!(
                    "{field} contains an unsupported CBOR integer"
                )))
            }
        }
        Value::Text(value) => Ok(JsonValue::String(value.clone())),
        Value::Array(values) => values
            .iter()
            .enumerate()
            .map(|(index, value)| cbor_to_json(value, &format!("{field}[{index}]"), depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(JsonValue::Array),
        Value::Map(entries) => {
            let mut result = Map::new();
            for (key, value) in entries {
                let Value::Text(key) = key else {
                    return Err(codec_parse(format!("{field} contains a non-text map key")));
                };
                if result.contains_key(key) {
                    return Err(codec_parse(format!("{field} contains a duplicate map key")));
                }
                result.insert(
                    key.clone(),
                    cbor_to_json(value, &format!("{field}.{key}"), depth + 1)?,
                );
            }
            Ok(JsonValue::Object(result))
        }
        Value::Bytes(_) => Err(codec_parse(format!(
            "{field} contains an undeclared CBOR byte string"
        ))),
        Value::Float(_) | Value::Tag(_, _) => Err(codec_parse(format!(
            "{field} contains an unsupported CBOR value"
        ))),
        _ => Err(codec_parse(format!(
            "{field} contains a CBOR value unsupported by the MJKLIC profile"
        ))),
    }
}

fn public_key_to_cbor(value: &mut CborValue, field: &str) -> Result<(), MajikLicenseCodecError> {
    let Value::Text(encoded) = value else {
        return Err(codec_input(format!("{field} must be base64url text")));
    };
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|error| codec_input(format!("{field} is invalid base64url: {error}")))?;
    if URL_SAFE_NO_PAD.encode(&decoded) != *encoded {
        return Err(codec_input(format!(
            "{field} must use canonical unpadded base64url"
        )));
    }
    *value = Value::Bytes(decoded);
    Ok(())
}

fn public_key_from_cbor(value: &mut CborValue, field: &str) -> Result<(), MajikLicenseCodecError> {
    let Value::Bytes(bytes) = value else {
        return Err(codec_parse(format!("{field} must be a CBOR byte string")));
    };
    *value = Value::Text(URL_SAFE_NO_PAD.encode(bytes));
    Ok(())
}

fn map_subject_key_bindings(
    document: &mut CborValue,
    decode: bool,
) -> Result<(), MajikLicenseCodecError> {
    let payload = cbor_map_field_mut(document, "payload", "document")?;
    let subjects = cbor_map_field_mut(payload, "subjects", "document.payload")?;
    let Value::Array(subjects) = subjects else {
        return Err(codec_parse(
            "document.payload.subjects must be a CBOR array",
        ));
    };
    for (subject_index, subject) in subjects.iter_mut().enumerate() {
        let bindings = match subject {
            Value::Map(entries) => entries.iter_mut().find_map(|(key, value)| match key {
                Value::Text(name) if name == "keyBindings" => Some(value),
                _ => None,
            }),
            _ => None,
        };
        let Some(bindings) = bindings else {
            continue;
        };
        let Value::Array(bindings) = bindings else {
            return Err(codec_parse("subject.keyBindings must be a CBOR array"));
        };
        for (binding_index, binding) in bindings.iter_mut().enumerate() {
            let keys = cbor_map_field_mut(binding, "keys", "subject.keyBindings")?;
            let Value::Array(keys) = keys else {
                return Err(codec_parse("subject.keyBindings.keys must be a CBOR array"));
            };
            for (key_index, key) in keys.iter_mut().enumerate() {
                let public_key = cbor_map_field_mut(key, "publicKey", "subject.keyBindings.keys")?;
                let field = format!(
                    "payload.subjects[{subject_index}].keyBindings[{binding_index}].keys[{key_index}].publicKey"
                );
                if decode {
                    public_key_from_cbor(public_key, &field)?;
                } else {
                    public_key_to_cbor(public_key, &field)?;
                }
            }
        }
    }
    Ok(())
}

/// Version-specific MJKLIC V1 wire mapper.
#[derive(Debug, Clone, Copy, Default)]
pub struct MajikLicenseV1WireMapper;

impl MajikLicenseV1WireMapper {
    pub const fn new() -> Self {
        Self
    }

    /// Convert a validated document into the CBOR-native MJKLIC V1 wire value.
    pub fn document_to_wire(
        &self,
        document: &MjklicDocumentV1,
    ) -> Result<CborValue, MajikLicenseCodecError> {
        let json = serde_json::to_value(document)
            .map_err(|error| codec_input(format!("Document serialization failed: {error}")))?;
        let mut wire = json_to_cbor(&json, "document", 0)?;

        map_subject_key_bindings(&mut wire, false)?;

        let envelope_json = json
            .get("proofs")
            .and_then(JsonValue::as_object)
            .and_then(|proofs| proofs.get("signatureEnvelope"))
            .ok_or_else(|| codec_input("document.proofs.signatureEnvelope is required"))?;
        let envelope_wire = signature_envelope_to_wire(envelope_json)?;
        let proofs_wire = cbor_map_field_mut(&mut wire, "proofs", "document")?;
        *cbor_map_field_mut(proofs_wire, "signatureEnvelope", "document.proofs")? = envelope_wire;

        if let Some(attestation_json) = json
            .get("proofs")
            .and_then(JsonValue::as_object)
            .and_then(|proofs| proofs.get("finalizationAttestation"))
        {
            let statement_json = attestation_json
                .get("statement")
                .ok_or_else(|| codec_input("finalizationAttestation.statement is required"))?;
            let statement_wire = cbor_map_field_mut(
                cbor_map_field_mut(
                    cbor_map_field_mut(&mut wire, "proofs", "document")?,
                    "finalizationAttestation",
                    "document.proofs",
                )?,
                "statement",
                "finalizationAttestation",
            )?;
            for name in ["payloadDigest", "sealedEnvelopeDigest", "sealHash"] {
                let digest = statement_json.get(name).ok_or_else(|| {
                    codec_input(format!("finalization statement {name} is required"))
                })?;
                *cbor_map_field_mut(statement_wire, name, "finalization statement")? =
                    digest_to_wire(digest, name)?;
            }
            let issuer_signature = attestation_json.get("issuerSignature").ok_or_else(|| {
                codec_input("finalizationAttestation.issuerSignature is required")
            })?;
            let issuer_signature_wire = signature_record_to_wire(issuer_signature)?;
            let attestation_wire = cbor_map_field_mut(
                cbor_map_field_mut(&mut wire, "proofs", "document")?,
                "finalizationAttestation",
                "document.proofs",
            )?;
            *cbor_map_field_mut(
                attestation_wire,
                "issuerSignature",
                "finalizationAttestation",
            )? = issuer_signature_wire;
        }

        Ok(wire)
    }

    /// Convert a decoded V1 CBOR wire value to the normalized validated document model.
    pub fn document_from_wire(
        &self,
        input: CborValue,
    ) -> Result<MjklicDocumentV1, MajikLicenseCodecError> {
        self.document_from_wire_with_limits(input, None)
    }

    /// Decode a wire value while applying the supplied application limits.
    pub fn document_from_wire_with_limits(
        &self,
        mut input: CborValue,
        overrides: Option<&crate::core::limits::LicenseLimitsOverrides>,
    ) -> Result<MjklicDocumentV1, MajikLicenseCodecError> {
        map_subject_key_bindings(&mut input, true)?;

        let proofs = cbor_map_field_mut(&mut input, "proofs", "document")?;
        let envelope_wire = cbor_map_field(proofs, "signatureEnvelope", "document.proofs")?.clone();
        let envelope_json = signature_envelope_from_wire(&envelope_wire)?;
        *cbor_map_field_mut(proofs, "signatureEnvelope", "document.proofs")? =
            json_to_cbor(&envelope_json, "signatureEnvelope", 0)?;

        let has_attestation = match proofs {
            Value::Map(entries) => entries.iter().any(
                |(key, _)| matches!(key, Value::Text(name) if name == "finalizationAttestation"),
            ),
            _ => false,
        };
        if has_attestation {
            let attestation =
                cbor_map_field_mut(proofs, "finalizationAttestation", "document.proofs")?;
            let statement =
                cbor_map_field_mut(attestation, "statement", "finalizationAttestation")?;
            for name in ["payloadDigest", "sealedEnvelopeDigest", "sealHash"] {
                let digest_wire =
                    cbor_map_field(statement, name, "finalization statement")?.clone();
                let digest_json = digest_from_wire(&digest_wire, name)?;
                *cbor_map_field_mut(statement, name, "finalization statement")? =
                    json_to_cbor(&digest_json, name, 0)?;
            }
            let signature_wire =
                cbor_map_field(attestation, "issuerSignature", "finalizationAttestation")?.clone();
            let signature_json = signature_record_from_wire(&signature_wire)?;
            *cbor_map_field_mut(attestation, "issuerSignature", "finalizationAttestation")? =
                json_to_cbor(&signature_json, "issuerSignature", 0)?;
        }

        let json = cbor_to_json(&input, "document", 0)?;
        validate_license_document_v1(&json, overrides).map_err(|error| {
            codec_parse(format!(
                "Decoded MJKLIC V1 document failed validation: {error}"
            ))
        })
    }

    /// Convert a validated V1 payload to its CBOR-native representation,
    /// mapping only schema-declared subject public-key fields to byte strings.
    pub fn payload_to_wire(
        &self,
        payload: &crate::core::types::payload::LicensePayloadV1,
    ) -> Result<CborValue, MajikLicenseCodecError> {
        let payload_json = serde_json::to_value(payload)
            .map_err(|error| codec_input(format!("Payload serialization failed: {error}")))?;
        let wrapper_json =
            JsonValue::Object(Map::from_iter([("payload".to_owned(), payload_json)]));
        let mut wrapper = json_to_cbor(&wrapper_json, "payload", 0)?;
        map_subject_key_bindings(&mut wrapper, false)?;
        let wire_payload = cbor_map_field(&wrapper, "payload", "document")?.clone();
        Ok(wire_payload)
    }

    /// Convert the canonical V1 finalization statement into its CBOR-native wire value.
    ///
    /// Only the three schema-declared digest fields are mapped to MajikHash
    /// byte strings. Their JSON hex representation is never guessed from strings.
    pub fn finalization_statement_to_wire(
        &self,
        statement: &MajikLicenseFinalizationStatementV1,
    ) -> Result<CborValue, MajikLicenseCodecError> {
        let json = serde_json::to_value(statement).map_err(|error| {
            codec_input(format!(
                "Finalization statement serialization failed: {error}"
            ))
        })?;
        let mut wire = json_to_cbor(&json, "finalizationStatement", 0)?;
        for name in ["payloadDigest", "sealedEnvelopeDigest", "sealHash"] {
            let digest = json
                .get(name)
                .ok_or_else(|| codec_input(format!("finalizationStatement.{name} is required")))?;
            *cbor_map_field_mut(&mut wire, name, "finalizationStatement")? =
                digest_to_wire(digest, &format!("finalizationStatement.{name}"))?;
        }
        Ok(wire)
    }

    /// Decode a V1 document with an already-resolved application limit set.
    pub fn document_from_wire_with_resolved_limits(
        &self,
        input: CborValue,
        limits: LicenseLimits,
    ) -> Result<MjklicDocumentV1, MajikLicenseCodecError> {
        let normalized = self.document_from_wire_with_limits(input, None)?;
        let json = serde_json::to_value(normalized)
            .map_err(|error| codec_parse(format!("Document normalization failed: {error}")))?;
        validate_license_document_v1_with_limits(&json, &limits).map_err(|error| {
            codec_parse(format!(
                "Decoded MJKLIC V1 document failed configured-limit validation: {error}"
            ))
        })
    }
}
