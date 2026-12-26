//! In-process lifecycle adapters around the same host-owned SDK provider boundaries.

use crate::activation::parse_activation_receipt_v1;
use crate::adapters::majik_key::MajikKeyProvider;
use crate::cli_core::io::{ensure_output_available, read_bounded, write_binary_exclusive};
use crate::cli_core::operations::{
    decode_strict_json, decode_strict_json_with_error_code, verifier_not_configured,
};
use crate::cli_core::types::{
    AcceptCliOptions, CliError, CliResult, CollectCliOptions, DraftValidateCliOptions,
    EntitlementsCliOptions, FinalizeCliOptions, InspectCliOptions, IssueCliOptions,
    MajikLicenseCliHandlers, VerifyCliOptions,
};
use crate::core::model::MajikLicense;
use crate::core::types::activation::ActivationStatus;
use crate::core::types::issuer::IssuerDescriptor;
use crate::core::types::options::VerificationOptions;
use crate::core::types::result::{VerificationCheck, VerificationCheckStatus, VerificationResult};
use crate::factory::MajikLicenseFactory;
use crate::issuer::{IssueOptions, MajikLicenseIssuerPort, MajikLicenseLifecycleError};
use crate::recipient::{MajikLicenseRecipientPort, RecipientAcceptOptions};
use crate::verifier::{LicenseVerificationInput, MajikLicenseVerifierV1Service};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;

/// Issuer identity and local key reference passed to the host resolver.
/// The resolver must independently enforce the claimed issuer identity.
#[derive(Debug, Clone)]
pub struct CliIssuerResolverRequest {
    /// Non-secret reference to the publisher's local signing key.
    pub issuer_key_path: String,
    /// Value for `issuer` in this public SDK contract.
    pub issuer: IssuerDescriptor,
}

/// Local recipient key and independent trust references. The host resolver must
/// bind subjectId to an authenticated local account; the CLI argument is only a claim.
#[derive(Debug, Clone)]
pub struct CliRecipientResolverRequest {
    /// Non-secret reference to the recipient's local key.
    pub key_path: String,
    /// Reference to the independent issuer trust store.
    pub trust_store_path: String,
    /// Value for `issuer` in this public SDK contract.
    pub issuer: IssuerDescriptor,
    /// Authenticated recipient subject ID; host provider must verify the binding.
    pub subject_id: String,
    /// Exact application audience selected by trusted configuration.
    pub audience: String,
}

/// Data or configuration for cli recipient context.
pub struct CliRecipientContext {
    /// Value for `recipient` in this public SDK contract.
    pub recipient: Box<dyn MajikLicenseRecipientPort>,
    /// Value for `key_provider` in this public SDK contract.
    pub key_provider: Box<dyn MajikKeyProvider>,
}

#[derive(Debug, Clone)]
/// Data or configuration for cli verifier resolver request.
pub struct CliVerifierResolverRequest {
    /// Reference to the independent issuer trust store.
    pub trust_store_path: String,
}

/// Minimal adapter contract implemented by a host-configured full V1 verifier.
pub trait CliVerifier {
    /// Implement this operation using authenticated host identity and local key custody.
    fn verify_detailed(
        &self,
        license: &MajikLicense,
        options: &VerificationOptions,
    ) -> VerificationResult;
}

impl CliVerifier for MajikLicenseVerifierV1Service<'_> {
    fn verify_detailed(
        &self,
        license: &MajikLicense,
        options: &VerificationOptions,
    ) -> VerificationResult {
        MajikLicenseVerifierV1Service::verify_detailed(
            self,
            LicenseVerificationInput::License(license),
            options,
        )
    }
}

/// Host-owned key, issuer-trust, and verification integration.
/// Implementations should resolve references from secure storage and must not
/// accept passphrases or private-key bytes as CLI arguments.
pub trait LifecycleCliDependencies: Send + Sync {
    /// Implement this operation using authenticated host identity and local key custody.
    fn resolve_issuer(
        &self,
        request: &CliIssuerResolverRequest,
    ) -> Result<Box<dyn MajikLicenseIssuerPort>, CliError>;

    /// Implement this operation using authenticated host identity and local key custody.
    fn resolve_recipient(
        &self,
        request: &CliRecipientResolverRequest,
    ) -> Result<CliRecipientContext, CliError>;

    /// Implement this operation using authenticated host identity and local key custody.
    fn resolve_verifier(
        &self,
        request: &CliVerifierResolverRequest,
    ) -> Result<Box<dyn CliVerifier + '_>, CliError>;
}

/// Data or configuration for lifecycle cli handlers.
pub struct LifecycleCliHandlers {
    factory: MajikLicenseFactory,
    dependencies: Arc<dyn LifecycleCliDependencies>,
}

/// Perform this operation using validated input and the host's established trust boundary.
pub fn create_lifecycle_cli_handlers(
    factory: MajikLicenseFactory,
    dependencies: Arc<dyn LifecycleCliDependencies>,
) -> LifecycleCliHandlers {
    LifecycleCliHandlers {
        factory,
        dependencies,
    }
}

fn lifecycle_error(error: MajikLicenseLifecycleError) -> CliError {
    let code = match &error {
        MajikLicenseLifecycleError::Input(_) => "INVALID_INPUT",
        MajikLicenseLifecycleError::Limit(_) => "INPUT_LIMIT_EXCEEDED",
        MajikLicenseLifecycleError::Configuration(_) => "INVALID_CONFIGURATION",
        MajikLicenseLifecycleError::Authorization(_) => "AUTHORIZATION_DENIED",
        MajikLicenseLifecycleError::Policy(_) => "POLICY_REJECTED",
        MajikLicenseLifecycleError::Trust(_) => "ISSUER_NOT_TRUSTED",
        MajikLicenseLifecycleError::Validity(_) => "LICENSE_NOT_CURRENTLY_VALID",
        MajikLicenseLifecycleError::Crypto(_) => "CRYPTO_OPERATION_FAILED",
        MajikLicenseLifecycleError::Validation(_) => "LICENSE_VALIDATION_FAILED",
        MajikLicenseLifecycleError::Protocol(_) => "PROTOCOL_ERROR",
        MajikLicenseLifecycleError::Adapter(_) => "CRYPTO_ADAPTER_FAILED",
        MajikLicenseLifecycleError::Codec(_) => "CODEC_ERROR",
    };
    CliError::new(code, error.to_string())
}

fn read_license(factory: &MajikLicenseFactory, path: &Path) -> Result<MajikLicense, CliError> {
    let bytes = read_bounded(path)?;
    factory
        .parse_cbor(&bytes)
        .map_err(|error| CliError::from_display("MJKLIC_DOCUMENT_INVALID", error))
}

fn read_draft(
    factory: &MajikLicenseFactory,
    path: &Path,
) -> Result<crate::core::model::MajikLicenseDraft, CliError> {
    let input = decode_strict_json(path)?;
    factory
        .create_draft(&input)
        .map_err(|error| CliError::from_display("LICENSE_DRAFT_INVALID", error))
}

fn read_activation_receipt(
    path: &Path,
) -> Result<crate::core::types::activation::ActivationReceiptV1, CliError> {
    let value = decode_strict_json_with_error_code(path, "ACTIVATION_RECEIPT_INVALID")?;
    parse_activation_receipt_v1(&value)
        .map_err(|error| CliError::from_display("ACTIVATION_RECEIPT_INVALID", error))
}

fn verification_options(options: &VerifyCliOptions) -> Result<VerificationOptions, CliError> {
    let activation_receipt = options
        .activation_receipt_path
        .as_deref()
        .map(read_activation_receipt)
        .transpose()?;
    Ok(VerificationOptions {
        audience: options.audience.clone(),
        subject_id: options.subject_id.clone(),
        activation_receipt,
        ..VerificationOptions::default()
    })
}

fn write_license(
    factory: &MajikLicenseFactory,
    command: &str,
    license: &MajikLicense,
    output_path: &Path,
) -> Result<CliResult, CliError> {
    let bytes = factory
        .to_cbor(license)
        .map_err(|error| CliError::from_display("MJKLIC_SERIALIZATION_FAILED", error))?;
    write_binary_exclusive(output_path, &bytes)?;
    Ok(CliResult::success(
        command,
        json!({
            "format": "MJKLIC",
            "licenseId": license.payload().license_id,
            "lifecycleState": if license.is_finalized() { "finalized" } else { "pending" },
            "outputPath": output_path.to_string_lossy()
        }),
        format!("{command} completed; the license document was written."),
    ))
}

fn check_status(status: VerificationCheckStatus) -> &'static str {
    match status {
        VerificationCheckStatus::Passed => "passed",
        VerificationCheckStatus::Failed => "failed",
        VerificationCheckStatus::NotApplicable => "not-applicable",
    }
}

fn verification_json(result: &VerificationResult) -> Value {
    let checks = &result.checks;
    let issues = result
        .issues
        .iter()
        .map(|issue| {
            json!({
                "code": issue.code,
                "message": issue.message,
                "check": issue.check.as_str(),
                "context": Value::Null
            })
        })
        .collect::<Vec<_>>();
    json!({
        "valid": result.valid,
        "finalized": result.finalized,
        "activationStatus": result.activation_status.as_str(),
        "usable": result.usable,
        "checks": {
            "structure": check_status(checks.structure),
            "version": check_status(checks.version),
            "issuerTrust": check_status(checks.issuer_trust),
            "issuerSignature": check_status(checks.issuer_signature),
            "algorithmPolicy": check_status(checks.algorithm_policy),
            "recipientAcceptance": check_status(checks.recipient_acceptance),
            "validity": check_status(checks.validity),
            "audience": check_status(checks.audience),
            "subject": check_status(checks.subject),
            "constraints": check_status(checks.constraints),
            "seal": check_status(checks.seal),
            "finalizationAttestation": check_status(checks.finalization_attestation),
            "activation": check_status(checks.activation),
            "revocation": check_status(checks.revocation),
            "device": check_status(checks.device),
            "extensions": check_status(checks.extensions)
        },
        "issues": issues
    })
}

fn verify_with_dependencies(
    factory: &MajikLicenseFactory,
    dependencies: &dyn LifecycleCliDependencies,
    options: &VerifyCliOptions,
) -> Result<(MajikLicense, VerificationResult), CliError> {
    let license = read_license(factory, &options.input_path)?;
    // Parse detached activation evidence before resolving or invoking the verifier.
    let verification = verification_options(options)?;
    let verifier = dependencies.resolve_verifier(&CliVerifierResolverRequest {
        trust_store_path: options.trust_store_path.clone(),
    })?;
    let result = verifier.verify_detailed(&license, &verification);
    Ok((license, result))
}

fn verification_failure(command: &str, result: &VerificationResult) -> CliResult {
    let issue = result
        .issues
        .iter()
        .find(|issue| issue.check != VerificationCheck::Activation)
        .or_else(|| result.issues.first());
    CliResult::failure(
        command,
        issue
            .map(|value| value.code.as_str())
            .unwrap_or("LICENSE_INVALID"),
        issue
            .map(|value| value.message.as_str())
            .unwrap_or("License verification failed."),
    )
}

fn verify(
    factory: &MajikLicenseFactory,
    dependencies: &dyn LifecycleCliDependencies,
    options: &VerifyCliOptions,
) -> Result<CliResult, CliError> {
    let (license, result) = verify_with_dependencies(factory, dependencies, options)?;
    if !result.valid {
        return Ok(verification_failure("verify", &result));
    }
    let message = if result.usable {
        "License cryptography, trust, validity, and applicable runtime gates passed."
    } else {
        "License is cryptographically valid but is not currently usable; inspect activation and runtime checks."
    };
    Ok(CliResult::success(
        "verify",
        json!({
            "licenseId": license.payload().license_id,
            "issuerId": license.payload().issuer.issuer_id,
            "verification": verification_json(&result)
        }),
        message,
    ))
}

fn entitlements(
    factory: &MajikLicenseFactory,
    dependencies: &dyn LifecycleCliDependencies,
    options: &EntitlementsCliOptions,
) -> Result<CliResult, CliError> {
    let (license, result) = verify_with_dependencies(factory, dependencies, options)?;
    if !result.valid || !result.finalized || !result.usable {
        let activation_issue = result
            .issues
            .iter()
            .find(|issue| issue.check == VerificationCheck::Activation);
        let issue = result
            .issues
            .iter()
            .find(|issue| issue.check != VerificationCheck::Activation);
        let (code, message) = match result.activation_status {
            ActivationStatus::Required => (
                "ACTIVATION_REQUIRED",
                activation_issue
                    .map(|value| value.message.as_str())
                    .unwrap_or("Activation is required before entitlements can be displayed."),
            ),
            ActivationStatus::Invalid => (
                "ACTIVATION_INVALID",
                activation_issue
                    .map(|value| value.message.as_str())
                    .unwrap_or("Activation evidence is invalid."),
            ),
            _ => (
                issue.map(|value| value.code.as_str()).unwrap_or("LICENSE_NOT_USABLE"),
                issue
                    .map(|value| value.message.as_str())
                    .unwrap_or("Entitlements are unavailable until every verification and runtime gate passes."),
            ),
        };
        return Ok(CliResult::failure("entitlements", code, message));
    }

    let grants = license.entitlements(options.subject_id.as_deref());
    let grants = serde_json::to_value(grants)
        .map_err(|error| CliError::from_display("CLI_OUTPUT_SERIALIZATION_FAILED", error))?;
    Ok(CliResult::success(
        "entitlements",
        json!({
            "licenseId": license.payload().license_id,
            "issuerId": license.payload().issuer.issuer_id,
            "subjectId": options.subject_id,
            "entitlements": grants
        }),
        "Effective entitlements are shown only after successful verification and all applicable runtime gates.",
    ))
}

impl MajikLicenseCliHandlers for LifecycleCliHandlers {
    fn validate_draft(&self, options: DraftValidateCliOptions) -> Result<CliResult, CliError> {
        crate::cli_core::operations::DefaultCliHandlers.validate_draft(options)
    }

    fn issue(&self, options: IssueCliOptions) -> Result<CliResult, CliError> {
        ensure_output_available(options.output_path.as_path())?;
        let draft = read_draft(&self.factory, &options.draft_path)?;
        let issuer = self
            .dependencies
            .resolve_issuer(&CliIssuerResolverRequest {
                issuer_key_path: options.issuer_key_path,
                issuer: draft.payload().issuer.clone(),
            })?;
        let license = issuer
            .issue(&draft, &IssueOptions::default())
            .map_err(lifecycle_error)?;
        write_license(&self.factory, "issue", &license, &options.output_path)
    }

    fn accept(&self, options: AcceptCliOptions) -> Result<CliResult, CliError> {
        ensure_output_available(options.output_path.as_path())?;
        let pending = read_license(&self.factory, &options.pending_path)?;
        let request = CliRecipientResolverRequest {
            key_path: options.key_path,
            trust_store_path: options.trust_store_path,
            issuer: pending.payload().issuer.clone(),
            subject_id: options.subject_id.clone(),
            audience: options.audience.clone(),
        };
        let context = self.dependencies.resolve_recipient(&request)?;
        let accepted = context
            .recipient
            .accept(
                &pending,
                &RecipientAcceptOptions {
                    subject_id: options.subject_id,
                    audience: options.audience,
                    accepted_at: None,
                },
                context.key_provider.as_ref(),
            )
            .map_err(lifecycle_error)?;
        write_license(&self.factory, "accept", &accepted, &options.output_path)
    }

    fn collect(&self, options: CollectCliOptions) -> Result<CliResult, CliError> {
        ensure_output_available(options.output_path.as_path())?;
        let current_pending = read_license(&self.factory, &options.current_pending_path)?;
        let response = read_license(&self.factory, &options.recipient_response_path)?;
        let issuer = self
            .dependencies
            .resolve_issuer(&CliIssuerResolverRequest {
                issuer_key_path: options.issuer_key_path,
                issuer: current_pending.payload().issuer.clone(),
            })?;
        let collected = issuer
            .collect_acceptance(&current_pending, &response)
            .map_err(lifecycle_error)?;
        write_license(&self.factory, "collect", &collected, &options.output_path)
    }

    fn finalize(&self, options: FinalizeCliOptions) -> Result<CliResult, CliError> {
        ensure_output_available(options.output_path.as_path())?;
        let pending = read_license(&self.factory, &options.pending_path)?;
        let issuer = self
            .dependencies
            .resolve_issuer(&CliIssuerResolverRequest {
                issuer_key_path: options.issuer_key_path,
                issuer: pending.payload().issuer.clone(),
            })?;
        let finalized = issuer.finalize(&pending).map_err(lifecycle_error)?;
        write_license(&self.factory, "finalize", &finalized, &options.output_path)
    }

    fn inspect(&self, options: InspectCliOptions) -> Result<CliResult, CliError> {
        crate::cli_core::operations::DefaultCliHandlers.inspect(options)
    }

    fn verify(&self, options: VerifyCliOptions) -> Result<CliResult, CliError> {
        match verify(&self.factory, self.dependencies.as_ref(), &options) {
            Err(error) if error.code == "CLI_VERIFIER_NOT_CONFIGURED" => {
                Ok(verifier_not_configured("verify"))
            }
            result => result,
        }
    }

    fn entitlements(&self, options: EntitlementsCliOptions) -> Result<CliResult, CliError> {
        match entitlements(&self.factory, self.dependencies.as_ref(), &options) {
            Err(error) if error.code == "CLI_VERIFIER_NOT_CONFIGURED" => {
                Ok(verifier_not_configured("entitlements"))
            }
            result => result,
        }
    }
}
