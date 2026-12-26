//! Runtime authorization, verified entitlement lookup, and protected callbacks.

use crate::core::errors::{
    MajikLicenseAuthorizationError, MajikLicenseInputError, MajikLicensePolicyError,
    MajikLicenseVerificationError,
};
use crate::core::model::MajikLicense;
use crate::core::types::entitlement::{EntitlementRequirement, EntitlementScope};
use crate::core::types::options::VerificationOptions;
use crate::core::types::result::VerificationResult;
use crate::verifier::{LicenseVerificationInput, MajikLicenseVerifierV1Service};

/// Application runtime that never exposes entitlements before full verification.
pub struct MajikLicenseRuntime<'license, 'service, 'dependencies> {
    license: &'license MajikLicense,
    verifier: &'service MajikLicenseVerifierV1Service<'dependencies>,
    options: VerificationOptions,
}

impl<'license, 'service, 'dependencies> MajikLicenseRuntime<'license, 'service, 'dependencies> {
    /// Bind one validated model to a full verifier and default host context.
    ///
    /// The verifier's providers and options remain host-owned. Applications
    /// should pass a current trusted time, audience, subject, and device
    /// context on every authorization-sensitive call.
    pub fn new(
        license: &'license MajikLicense,
        verifier: &'service MajikLicenseVerifierV1Service<'dependencies>,
        options: VerificationOptions,
    ) -> Self {
        Self {
            license,
            verifier,
            options,
        }
    }

    /// Perform license and return a typed result or error.
    pub fn license(&self) -> &'license MajikLicense {
        self.license
    }

    /// Re-run full verification with the runtime's configured host context.
    pub fn verify_detailed(&self) -> VerificationResult {
        self.verify_detailed_with(&VerificationOptions::default())
    }

    /// Re-run full verification with per-call values overriding configured values.
    pub fn verify_detailed_with(&self, per_call: &VerificationOptions) -> VerificationResult {
        let options = merge_options(&self.options, per_call);
        self.verifier
            .verify_detailed(LicenseVerificationInput::License(self.license), &options)
    }

    /// Check verify against the configured protocol rules and trust context.
    pub fn verify(&self) -> bool {
        self.verify_detailed().valid
    }

    /// Check verify or throw against the configured protocol rules and trust context.
    pub fn verify_or_throw(&self) -> Result<(), MajikLicenseVerificationError> {
        let result = self.verify_detailed();
        if result.valid {
            Ok(())
        } else {
            Err(MajikLicenseVerificationError::new(result))
        }
    }

    /// Report an entitlement only after issuer authenticity, finalization,
    /// current validity, required proof, revocation, and activation gates pass.
    pub fn has_entitlement(&self, requirement: &EntitlementRequirement) -> bool {
        self.has_entitlement_with(requirement, &VerificationOptions::default())
    }

    /// Perform has entitlement with and return a typed result or error.
    pub fn has_entitlement_with(
        &self,
        requirement: &EntitlementRequirement,
        per_call: &VerificationOptions,
    ) -> bool {
        if validate_requirement(requirement).is_err() {
            return false;
        }
        let effective = merge_options(&self.options, per_call);
        let result = self
            .verifier
            .verify_detailed(LicenseVerificationInput::License(self.license), &effective);
        if !result.valid || !result.finalized || !result.usable {
            return false;
        }
        self.has_entitlement_after_verification(requirement, &effective)
    }

    /// Assert both cryptographic usability and the requested signed grant.
    pub fn assert_entitlement(
        &self,
        requirement: &EntitlementRequirement,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.assert_entitlement_with(requirement, &VerificationOptions::default())
    }

    /// Check assert entitlement with against the configured protocol rules and trust context.
    pub fn assert_entitlement_with(
        &self,
        requirement: &EntitlementRequirement,
        per_call: &VerificationOptions,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        validate_requirement(requirement)
            .map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)?;
        let effective = merge_options(&self.options, per_call);
        let result = self
            .verifier
            .verify_detailed(LicenseVerificationInput::License(self.license), &effective);
        if !result.valid || !result.finalized {
            return Err(Box::new(MajikLicenseVerificationError::new(result)));
        }
        if !result.usable {
            let message = match result.activation_status {
                crate::core::types::activation::ActivationStatus::Required => {
                    "License is verified but activation is required before entitlement use"
                }
                crate::core::types::activation::ActivationStatus::Invalid => {
                    "License activation evidence is invalid"
                }
                _ => "License is not currently usable",
            };
            return Err(Box::new(MajikLicenseAuthorizationError::new(message)));
        }
        if !self.has_entitlement_after_verification(requirement, &effective) {
            return Err(Box::new(MajikLicensePolicyError::new(
                "The verified license does not grant the requested entitlement",
            )));
        }
        Ok(())
    }

    /// Run a protected operation only after re-verifying and asserting its grant.
    ///
    /// The closure is invoked exactly once after authorization succeeds. It can
    /// capture application arguments and returns its value unchanged.
    pub fn protect<T, F>(
        &self,
        requirement: &EntitlementRequirement,
        operation: F,
    ) -> Result<T, Box<dyn std::error::Error + Send + Sync>>
    where
        F: FnOnce() -> T,
    {
        self.protect_with(requirement, &VerificationOptions::default(), operation)
    }

    /// Perform protect with and return a typed result or error.
    pub fn protect_with<T, F>(
        &self,
        requirement: &EntitlementRequirement,
        per_call: &VerificationOptions,
        operation: F,
    ) -> Result<T, Box<dyn std::error::Error + Send + Sync>>
    where
        F: FnOnce() -> T,
    {
        self.assert_entitlement_with(requirement, per_call)?;
        Ok(operation())
    }

    fn has_entitlement_after_verification(
        &self,
        requirement: &EntitlementRequirement,
        per_call: &VerificationOptions,
    ) -> bool {
        let subject_id = per_call.subject_id.as_deref();
        if requirement
            .subject_id
            .as_deref()
            .is_some_and(|requested_subject| {
                subject_id != Some(requested_subject)
                    || !self
                        .license
                        .payload()
                        .subjects
                        .iter()
                        .any(|subject| subject.subject_id == requested_subject)
            })
        {
            return false;
        }
        let minimum = requirement.minimum_quantity.unwrap_or(0.0);
        self.license.entitlements(subject_id).iter().any(|grant| {
            if grant.name != requirement.name {
                return false;
            }
            match &grant.scope {
                EntitlementScope::License => {}
                EntitlementScope::Subject {
                    subject_id: grant_subject,
                } => {
                    if subject_id != Some(grant_subject.as_str()) {
                        return false;
                    }
                }
            }
            grant.quantity.unwrap_or(0.0) >= minimum
        })
    }
}

fn validate_requirement(
    requirement: &EntitlementRequirement,
) -> Result<(), MajikLicenseInputError> {
    if requirement.name.trim().is_empty() || requirement.name.len() > 256 {
        return Err(MajikLicenseInputError::new(
            "Entitlement requirement name must be a non-empty bounded string",
        ));
    }
    if requirement
        .subject_id
        .as_deref()
        .is_some_and(|subject_id| subject_id.trim().is_empty() || subject_id.len() > 256)
    {
        return Err(MajikLicenseInputError::new(
            "Entitlement requirement subjectId must be a non-empty bounded string",
        ));
    }
    if requirement.minimum_quantity.is_some_and(|quantity| {
        !quantity.is_finite()
            || quantity.fract() != 0.0
            || quantity < 0.0
            || quantity > 9_007_199_254_740_991.0
    }) {
        return Err(MajikLicenseInputError::new(
            "minimumQuantity must be a non-negative safe integer",
        ));
    }
    Ok(())
}

fn merge_options(
    defaults: &VerificationOptions,
    per_call: &VerificationOptions,
) -> VerificationOptions {
    VerificationOptions {
        audience: per_call
            .audience
            .clone()
            .or_else(|| defaults.audience.clone()),
        subject_id: per_call
            .subject_id
            .clone()
            .or_else(|| defaults.subject_id.clone()),
        now: per_call.now.clone().or_else(|| defaults.now.clone()),
        application_version: per_call
            .application_version
            .clone()
            .or_else(|| defaults.application_version.clone()),
        region: per_call.region.clone().or_else(|| defaults.region.clone()),
        device_count: per_call.device_count.or(defaults.device_count),
        device_key_fingerprint: per_call
            .device_key_fingerprint
            .clone()
            .or_else(|| defaults.device_key_fingerprint.clone()),
        require_revocation_check: per_call.require_revocation_check
            || defaults.require_revocation_check,
        maximum_revocation_status_age_seconds: per_call
            .maximum_revocation_status_age_seconds
            .or(defaults.maximum_revocation_status_age_seconds),
        activation_receipt: per_call
            .activation_receipt
            .clone()
            .or_else(|| defaults.activation_receipt.clone()),
        subject_session_proof: per_call
            .subject_session_proof
            .clone()
            .or_else(|| defaults.subject_session_proof.clone()),
        device_proof: per_call
            .device_proof
            .clone()
            .or_else(|| defaults.device_proof.clone()),
    }
}
