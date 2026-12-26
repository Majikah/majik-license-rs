//! Public command inputs, structured results, and handler contracts.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

/// Stable, machine-readable result returned by every CLI operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CliResult {
    pub ok: bool,
    pub command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl CliResult {
    pub fn success(
        command: impl Into<String>,
        data: Value,
        message: impl Into<String>,
    ) -> Self {
        Self {
            ok: true,
            command: command.into(),
            data: Some(data),
            code: None,
            message: Some(message.into()),
        }
    }

    pub fn failure(
        command: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            ok: false,
            command: command.into(),
            data: None,
            code: Some(code.into()),
            message: Some(message.into()),
        }
    }
}

/// A sanitized operation error. Provider causes and secret context are not copied into results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub code: String,
    pub message: String,
}

impl CliError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn from_display(code: &str, error: impl std::fmt::Display) -> Self {
        Self::new(code, error.to_string())
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DraftValidateCliOptions {
    pub input_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssueCliOptions {
    pub draft_path: PathBuf,
    pub issuer_key_path: String,
    pub output_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcceptCliOptions {
    pub pending_path: PathBuf,
    pub subject_id: String,
    pub audience: String,
    pub key_path: String,
    pub trust_store_path: String,
    pub output_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollectCliOptions {
    pub current_pending_path: PathBuf,
    pub recipient_response_path: PathBuf,
    pub issuer_key_path: String,
    pub output_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FinalizeCliOptions {
    pub pending_path: PathBuf,
    pub issuer_key_path: String,
    pub output_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InspectCliOptions {
    pub input_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyCliOptions {
    pub input_path: PathBuf,
    pub trust_store_path: String,
    pub audience: Option<String>,
    pub subject_id: Option<String>,
    pub activation_receipt_path: Option<PathBuf>,
}

pub type EntitlementsCliOptions = VerifyCliOptions;

/// Provider-neutral operation surface. Implementations can be in-process SDK handlers
/// or a process adapter created by the CLI provider loader.
pub trait MajikLicenseCliHandlers {
    fn validate_draft(&self, options: DraftValidateCliOptions) -> Result<CliResult, CliError>;
    fn issue(&self, options: IssueCliOptions) -> Result<CliResult, CliError>;
    fn accept(&self, options: AcceptCliOptions) -> Result<CliResult, CliError>;
    fn collect(&self, options: CollectCliOptions) -> Result<CliResult, CliError>;
    fn finalize(&self, options: FinalizeCliOptions) -> Result<CliResult, CliError>;
    fn inspect(&self, options: InspectCliOptions) -> Result<CliResult, CliError>;
    fn verify(&self, options: VerifyCliOptions) -> Result<CliResult, CliError>;
    fn entitlements(&self, options: EntitlementsCliOptions) -> Result<CliResult, CliError>;
}
