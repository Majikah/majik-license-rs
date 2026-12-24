//! Structured verification outcomes and their individual checks.

use crate::core::errors::SafeErrorContext;
use crate::core::types::activation::ActivationStatus;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerificationCheck {
    Structure, Version, IssuerTrust, IssuerSignature, AlgorithmPolicy, RecipientAcceptance,
    Validity, Audience, Subject, Constraints, Seal, FinalizationAttestation, Activation,
    Revocation, Device, Extensions,
}

impl VerificationCheck {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Structure => "structure",
            Self::Version => "version",
            Self::IssuerTrust => "issuer-trust",
            Self::IssuerSignature => "issuer-signature",
            Self::AlgorithmPolicy => "algorithm-policy",
            Self::RecipientAcceptance => "recipient-acceptance",
            Self::Validity => "validity",
            Self::Audience => "audience",
            Self::Subject => "subject",
            Self::Constraints => "constraints",
            Self::Seal => "seal",
            Self::FinalizationAttestation => "finalization-attestation",
            Self::Activation => "activation",
            Self::Revocation => "revocation",
            Self::Device => "device",
            Self::Extensions => "extensions",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationCheckStatus {
    Passed,
    Failed,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VerificationIssue {
    pub code: String,
    pub message: String,
    pub check: VerificationCheck,
    pub context: Option<SafeErrorContext>,
}

/// Detailed outcome separates authenticity, finalization, activation, and current usability.
#[derive(Debug, Clone, PartialEq)]
pub struct VerificationResult {
    pub valid: bool,
    pub finalized: bool,
    pub activation_status: ActivationStatus,
    pub usable: bool,
    pub checks: BTreeMap<VerificationCheck, VerificationCheckStatus>,
    pub issues: Vec<VerificationIssue>,
}
