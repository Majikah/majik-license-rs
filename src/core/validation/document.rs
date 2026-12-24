//! Structural validator for the outer MJKLIC V1 document and proof bundle.

use crate::core::limits::{resolve_license_limits, LicenseLimits, LicenseLimitsOverrides};
use crate::core::types::document::MjklicDocumentV1;
use crate::core::types::proofs::{
    FinalizationAttestationV1, LicenseProofBundleV1, MajikSignatureEnvelopeV2Data,
};
use crate::core::validation::error::{
    invalid_input, limit_error, CoreValidationError,
};
use crate::core::validation::guards::{
    assert_dense_array, assert_exact_keys, assert_plain_record, clone_bounded_json_object,
    require_canonical_timestamp, require_string,
};
use crate::core::validation::metadata::validate_license_metadata_with_limits;
use crate::core::validation::payload::validate_license_payload_v1_with_limits;
use serde_json::{Map, Value};

#[derive(Default)]
struct ScanBudget {
    nodes_remaining: usize,
    bytes_remaining: usize,
}

fn normalized_key(key: &str) -> String {
    key.replace('-', "").replace('_', "").to_ascii_lowercase()
}

fn contains_in_order(value: &str, first: &str, second: &str) -> bool {
    value
        .find(first)
        .is_some_and(|start| value[start + first.len()..].contains(second))
}

fn is_secret_field(key: &str) -> bool {
    let normalized = normalized_key(key);
    contains_in_order(&normalized, "private", "key")
        || contains_in_order(&normalized, "key", "private")
        || contains_in_order(&normalized, "secret", "key")
        || contains_in_order(&normalized, "secret", "material")
        || contains_in_order(&normalized, "private", "material")
        || normalized.contains("mnemonic")
        || normalized.contains("passphrase")
        || normalized.contains("password")
        || normalized.contains("recovery")
        || normalized.contains("seedphrase")
        || normalized.contains("seedbytes")
        || (normalized.contains("symmetric") && normalized.contains("secret"))
        || (normalized.contains("derived") && normalized.contains("secret"))
        || matches!(
            normalized.as_str(),
            "secret" | "credential" | "token" | "accesstoken"
        )
}

fn consume_bytes(
    value: &str,
    path: &str,
    budget: &mut ScanBudget,
) -> Result<(), CoreValidationError> {
    let _ = path;
    if value.len() > budget.bytes_remaining {
        return Err(limit_error(
            "License document exceeds the aggregate input byte limit",
        ));
    }
    budget.bytes_remaining -= value.len();
    Ok(())
}

fn scan_secret_material(
    value: &Value,
    limits: &LicenseLimits,
    budget: &mut ScanBudget,
    path: &str,
    depth: usize,
) -> Result<(), CoreValidationError> {
    if depth > limits.max_nesting_depth() {
        return Err(limit_error(
            "License document exceeds the maximum nesting depth",
        ));
    }
    if budget.nodes_remaining == 0 {
        return Err(limit_error(
            "License document exceeds the aggregate node limit",
        ));
    }
    budget.nodes_remaining -= 1;

    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        Value::String(text) => consume_bytes(text, path, budget),
        Value::Array(items) => {
            if items.len() > limits.max_nodes() {
                return Err(limit_error("License document array exceeds the node limit"));
            }
            for (index, item) in items.iter().enumerate() {
                scan_secret_material(
                    item,
                    limits,
                    budget,
                    &format!("{path}[{index}]"),
                    depth + 1,
                )?;
            }
            Ok(())
        }
        Value::Object(entries) => {
            if entries.len() > limits.max_nodes() {
                return Err(limit_error("License document object exceeds the node limit"));
            }
            for (key, item) in entries {
                consume_bytes(key, path, budget)?;
                if is_secret_field(key) {
                    return Err(invalid_input(
                        "License documents must never contain private keys, recovery material, credentials, or secrets",
                    ));
                }
                scan_secret_material(
                    item,
                    limits,
                    budget,
                    &format!("{path}.{key}"),
                    depth + 1,
                )?;
            }
            Ok(())
        }
    }
}

fn object<'a>(
    value: &'a Value,
    field: &str,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>, CoreValidationError> {
    let record = assert_plain_record(value, field)?;
    assert_exact_keys(record, allowed, field)?;
    Ok(record)
}

fn required<'a>(
    record: &'a Map<String, Value>,
    key: &str,
    field: &str,
) -> Result<&'a Value, CoreValidationError> {
    record
        .get(key)
        .ok_or_else(|| invalid_input(format!("{field}.{key} is required")))
}

fn bounded_string(
    value: &Value,
    field: &str,
    maximum: usize,
) -> Result<String, CoreValidationError> {
    Ok(require_string(value, field, maximum)?.to_owned())
}

fn safe_version(value: &Value, field: &str) -> Result<u64, CoreValidationError> {
    let Some(number) = value.as_number() else {
        return Err(invalid_input(format!("{field} must be a supported version")));
    };
    number
        .as_u64()
        .or_else(|| {
            number
                .as_f64()
                .filter(|value| {
                    value.is_finite()
                        && value.fract() == 0.0
                        && *value >= 0.0
                        && *value <= 9_007_199_254_740_991_f64
                })
                .map(|value| value as u64)
        })
        .ok_or_else(|| invalid_input(format!("{field} must be a supported version")))
}

fn validate_digest(value: &Value, field: &str) -> Result<(), CoreValidationError> {
    let digest = object(value, field, &["algorithm", "value"])?;
    bounded_string(
        required(digest, "algorithm", field)?,
        &format!("{field}.algorithm"),
        128,
    )?;
    bounded_string(
        required(digest, "value", field)?,
        &format!("{field}.value"),
        512,
    )?;
    Ok(())
}

fn validate_finalization_attestation(
    value: &Value,
    limits: &LicenseLimits,
) -> Result<FinalizationAttestationV1, CoreValidationError> {
    let attestation = object(
        value,
        "proofs.finalizationAttestation",
        &["statement", "issuerSignature"],
    )?;
    let statement_value = required(attestation, "statement", "finalizationAttestation")?;
    let statement = object(
        statement_value,
        "finalization.statement",
        &[
            "protocolVersion",
            "payloadSchemaVersion",
            "containerVersion",
            "licenseId",
            "issuerId",
            "payloadDigest",
            "sealedEnvelopeDigest",
            "sealHash",
            "sealTimestamp",
            "sealedBy",
            "requiredAlgorithms",
            "finalizedAt",
        ],
    )?;

    for key in [
        "protocolVersion",
        "payloadSchemaVersion",
        "containerVersion",
    ] {
        if safe_version(
            required(statement, key, "finalization.statement")?,
            &format!("finalization.statement.{key}"),
        )? != 1
        {
            return Err(invalid_input(
                "Unsupported finalization statement version",
            ));
        }
    }

    for key in ["payloadDigest", "sealedEnvelopeDigest", "sealHash"] {
        validate_digest(
            required(statement, key, "finalization.statement")?,
            &format!("finalization.statement.{key}"),
        )?;
    }

    bounded_string(
        required(statement, "licenseId", "finalization.statement")?,
        "finalization.statement.licenseId",
        256,
    )?;
    bounded_string(
        required(statement, "issuerId", "finalization.statement")?,
        "finalization.statement.issuerId",
        256,
    )?;
    bounded_string(
        required(statement, "sealedBy", "finalization.statement")?,
        "finalization.statement.sealedBy",
        256,
    )?;
    require_canonical_timestamp(
        required(statement, "sealTimestamp", "finalization.statement")?,
        "finalization.statement.sealTimestamp",
    )?;
    require_canonical_timestamp(
        required(statement, "finalizedAt", "finalization.statement")?,
        "finalization.statement.finalizedAt",
    )?;

    let algorithms = assert_dense_array(
        required(statement, "requiredAlgorithms", "finalization.statement")?,
        "finalization.statement.requiredAlgorithms",
        64,
        1,
    )?;
    let mut seen = std::collections::HashSet::new();
    for (index, algorithm) in algorithms.iter().enumerate() {
        let algorithm = bounded_string(
            algorithm,
            &format!("finalization.statement.requiredAlgorithms[{index}]"),
            128,
        )?;
        if !seen.insert(algorithm) {
            return Err(invalid_input(
                "Finalization requiredAlgorithms must be unique",
            ));
        }
    }

    let signature_value = required(attestation, "issuerSignature", "finalizationAttestation")?;
    let signature = clone_bounded_json_object(
        signature_value,
        limits.max_nesting_depth(),
        "finalization.issuerSignature",
        limits.max_metadata_string_bytes(),
    )?;
    if signature.is_empty() {
        return Err(invalid_input(
            "Finalization issuer signature must not be empty",
        ));
    }

    serde_json::from_value(value.clone())
        .map_err(|error| invalid_input(format!("Invalid finalization attestation: {error}")))
}

/// Validate an outer document, including its payload, detached proof bundle,
/// and optional unsigned display metadata. Signature and trust checks remain
/// verifier responsibilities.
pub fn validate_license_document_v1(
    input: &Value,
    overrides: Option<&LicenseLimitsOverrides>,
) -> Result<MjklicDocumentV1, CoreValidationError> {
    let limits = resolve_license_limits(overrides)?;
    validate_license_document_v1_with_limits(input, &limits)
}

pub(crate) fn validate_license_document_v1_with_limits(
    input: &Value,
    limits: &LicenseLimits,
) -> Result<MjklicDocumentV1, CoreValidationError> {
    let mut budget = ScanBudget {
        nodes_remaining: limits.max_nodes(),
        bytes_remaining: limits.max_document_bytes(),
    };
    scan_secret_material(input, limits, &mut budget, "document", 0)?;

    let document = object(
        input,
        "document",
        &[
            "format",
            "protocolVersion",
            "containerVersion",
            "payload",
            "proofs",
            "metadata",
        ],
    )?;
    if document.get("format").and_then(Value::as_str) != Some("MJKLIC") {
        return Err(crate::core::errors::MajikLicenseSchemaError::new(
            "Document format must be MJKLIC",
        )
        .into());
    }
    if safe_version(
        required(document, "protocolVersion", "document")?,
        "document.protocolVersion",
    )? != 1
    {
        return Err(
            crate::core::errors::MajikLicenseUnsupportedVersionError::new(
                "Unsupported MJKLIC protocol version",
            )
            .into(),
        );
    }
    if safe_version(
        required(document, "containerVersion", "document")?,
        "document.containerVersion",
    )? != 1
    {
        return Err(
            crate::core::errors::MajikLicenseUnsupportedVersionError::new(
                "Unsupported MJKLIC container version",
            )
            .into(),
        );
    }

    let payload = validate_license_payload_v1_with_limits(
        required(document, "payload", "document")?,
        limits,
    )?;
    let metadata = document
        .get("metadata")
        .map(|value| validate_license_metadata_with_limits(value, limits))
        .transpose()?;

    let proofs = object(
        required(document, "proofs", "document")?,
        "proofs",
        &["signatureEnvelope", "finalizationAttestation"],
    )?;
    let envelope_value = required(proofs, "signatureEnvelope", "proofs")?;
    let mut envelope = clone_bounded_json_object(
        envelope_value,
        limits.max_nesting_depth(),
        "proofs.signatureEnvelope",
        limits.max_metadata_string_bytes(),
    )?;
    if safe_version(
        envelope
            .get("version")
            .ok_or_else(|| invalid_input("proofs.signatureEnvelope.version is required"))?,
        "proofs.signatureEnvelope.version",
    )? != 2
    {
        return Err(
            crate::core::errors::MajikLicenseUnsupportedVersionError::new(
                "MJKLIC V1 requires a Majik Signature V2 envelope",
            )
            .into(),
        );
    }

    let signatures = envelope
        .get("signatures")
        .ok_or_else(|| invalid_input("proofs.signatureEnvelope.signatures is required"))?;
    assert_dense_array(
        signatures,
        "proofs.signatureEnvelope.signatures",
        limits.max_signature_proofs(),
        1,
    )?;

    let mut additional_fields = envelope.clone();
    additional_fields.remove("version");
    let signature_envelope = MajikSignatureEnvelopeV2Data {
        version: 2,
        additional_fields,
    };

    let finalization_attestation = proofs
        .get("finalizationAttestation")
        .map(|value| validate_finalization_attestation(value, limits))
        .transpose()?;

    if let Some(attestation) = &finalization_attestation {
        if attestation.statement.license_id != payload.license_id
            || attestation.statement.issuer_id != payload.issuer.issuer_id
        {
            return Err(invalid_input(
                "Finalization attestation does not match the license payload",
            ));
        }
    }

    Ok(MjklicDocumentV1 {
        format: "MJKLIC".to_owned(),
        protocol_version: 1,
        container_version: 1,
        payload,
        proofs: LicenseProofBundleV1 {
            signature_envelope,
            finalization_attestation,
        },
        metadata,
    })
}
