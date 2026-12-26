//! Safe default operations that do not require host keys or issuer trust.

use crate::cli_core::io::{read_bounded, read_utf8};
use crate::cli_core::types::{
    AcceptCliOptions, CliError, CliResult, CollectCliOptions, DraftValidateCliOptions,
    EntitlementsCliOptions, FinalizeCliOptions, InspectCliOptions, IssueCliOptions,
    MajikLicenseCliHandlers, VerifyCliOptions,
};
use crate::core::limits::DEFAULT_LICENSE_LIMITS;
use crate::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use crate::serialization::json::{StrictJsonCodecV1, StrictJsonDecodeOptions};
use serde_json::{json, Value};

pub(crate) fn default_factory() -> Result<MajikLicenseFactory, CliError> {
    MajikLicenseFactory::new(LicenseDocumentCodecs::default())
        .map_err(|error| CliError::from_display("CLI_CONFIGURATION_INVALID", error))
}

pub(crate) fn decode_strict_json_with_error_code(
    path: &std::path::Path,
    error_code: &'static str,
) -> Result<Value, CliError> {
    let text = read_utf8(path)?;
    StrictJsonCodecV1::new()
        .decode(
            &text,
            StrictJsonDecodeOptions::required(DEFAULT_LICENSE_LIMITS),
        )
        .map_err(|error| CliError::from_display(error_code, error))
}

pub(crate) fn decode_strict_json(path: &std::path::Path) -> Result<Value, CliError> {
    decode_strict_json_with_error_code(path, "CLI_JSON_INVALID")
}

pub(crate) fn provider_not_configured(command: &str) -> CliResult {
    CliResult::failure(
        command,
        "CLI_PROVIDER_NOT_CONFIGURED",
        format!(
            "{command} requires a trusted host provider. Configure MJKLIC_CLI_PROVIDER_MODULE with a provider executable that implements the versioned MJKLIC CLI provider protocol."
        ),
    )
}

pub(crate) fn verifier_not_configured(command: &str) -> CliResult {
    CliResult::failure(
        command,
        "CLI_VERIFIER_NOT_CONFIGURED",
        format!(
            "{command} requires a host verifier configured with independent issuer trust and a Majik Signature V2 verification adapter."
        ),
    )
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultCliHandlers;

impl MajikLicenseCliHandlers for DefaultCliHandlers {
    fn validate_draft(&self, options: DraftValidateCliOptions) -> Result<CliResult, CliError> {
        let factory = default_factory()?;
        let input = decode_strict_json(&options.input_path)?;
        let draft = factory
            .create_draft(&input)
            .map_err(|error| CliError::from_display("LICENSE_DRAFT_INVALID", error))?;
        let payload = draft.payload();
        let claims = serde_json::to_value(payload)
            .map_err(|error| CliError::from_display("CLI_OUTPUT_SERIALIZATION_FAILED", error))?;
        let acceptance_mode = claims
            .get("acceptancePolicy")
            .and_then(Value::as_object)
            .and_then(|value| value.get("mode"))
            .cloned()
            .unwrap_or(Value::Null);
        let activation_mode = claims
            .get("activationPolicy")
            .and_then(Value::as_object)
            .and_then(|value| value.get("mode"))
            .cloned()
            .unwrap_or(Value::Null);
        Ok(CliResult::success(
            "draft validate",
            json!({
                "licenseId": payload.license_id,
                "issuerId": payload.issuer.issuer_id,
                "audienceCount": payload.audience.len(),
                "subjectCount": payload.subjects.len(),
                "acceptanceMode": acceptance_mode,
                "activationMode": activation_mode
            }),
            "Draft claims passed Phase 1 validation. This does not issue or authorize a license.",
        ))
    }

    fn issue(&self, _options: IssueCliOptions) -> Result<CliResult, CliError> {
        Ok(provider_not_configured("issue"))
    }

    fn accept(&self, _options: AcceptCliOptions) -> Result<CliResult, CliError> {
        Ok(provider_not_configured("accept"))
    }

    fn collect(&self, _options: CollectCliOptions) -> Result<CliResult, CliError> {
        Ok(provider_not_configured("collect"))
    }

    fn finalize(&self, _options: FinalizeCliOptions) -> Result<CliResult, CliError> {
        Ok(provider_not_configured("finalize"))
    }

    fn inspect(&self, options: InspectCliOptions) -> Result<CliResult, CliError> {
        let factory = default_factory()?;
        let bytes = read_bounded(&options.input_path)?;
        let license = factory
            .parse_cbor(&bytes)
            .map_err(|error| CliError::from_display("MJKLIC_DOCUMENT_INVALID", error))?;
        let payload = license.payload();
        Ok(CliResult::success(
            "inspect",
            json!({
                "format": "MJKLIC",
                "protocolDescriptor": {
                    "protocolVersion": 1,
                    "payloadSchemaVersion": 1,
                    "containerVersion": 1
                },
                "licenseId": payload.license_id,
                "issuerId": payload.issuer.issuer_id,
                "audience": payload.audience,
                "subjectCount": payload.subjects.len(),
                "licenseEntitlementCount": payload.entitlements.len(),
                "lifecycleState": if license.is_finalized() { "finalized" } else { "pending" },
                "verificationStatus": "unverified"
            }),
            "Document parsed structurally. Signatures and issuer trust have not been verified.",
        ))
    }

    fn verify(&self, _options: VerifyCliOptions) -> Result<CliResult, CliError> {
        Ok(verifier_not_configured("verify"))
    }

    fn entitlements(&self, _options: EntitlementsCliOptions) -> Result<CliResult, CliError> {
        Ok(verifier_not_configured("entitlements"))
    }
}
