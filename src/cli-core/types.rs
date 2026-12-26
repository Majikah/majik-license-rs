//! Public command inputs, structured results, and handler contracts.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

/// Stable, machine-readable result returned by every CLI operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CliResult {
    /// Whether the command completed successfully.
    pub ok: bool,
    /// Stable command name that produced this result.
    pub command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional structured command output.
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Stable machine-readable error code.
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Sanitized human-readable result message.
    pub message: Option<String>,
}

impl CliResult {
    /// Perform this operation using validated input and the host's established trust boundary.
    pub fn success(command: impl Into<String>, data: Value, message: impl Into<String>) -> Self {
        Self {
            ok: true,
            command: command.into(),
            data: Some(data),
            code: None,
            message: Some(message.into()),
        }
    }

    /// Perform this operation using validated input and the host's established trust boundary.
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
    /// Stable machine-readable error code.
    pub code: String,
    /// Sanitized human-readable result message.
    pub message: String,
}

impl CliError {
    /// Create or configure this provider or command handler.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    /// Perform this operation using validated input and the host's established trust boundary.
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
/// Data or configuration for draft validate cli options.
pub struct DraftValidateCliOptions {
    /// Path to the bounded input file.
    pub input_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// Data or configuration for issue cli options.
pub struct IssueCliOptions {
    /// Value for `draft_path` in this public SDK contract.
    pub draft_path: PathBuf,
    /// Non-secret reference to the publisher's local signing key.
    pub issuer_key_path: String,
    /// New output destination; existing files are not overwritten.
    pub output_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// Data or configuration for accept cli options.
pub struct AcceptCliOptions {
    /// Path to the latest issuer-signed pending license document.
    pub pending_path: PathBuf,
    /// Authenticated recipient subject ID; host provider must verify the binding.
    pub subject_id: String,
    /// Exact application audience selected by trusted configuration.
    pub audience: String,
    /// Non-secret reference to the recipient's local key.
    pub key_path: String,
    /// Reference to the independent issuer trust store.
    pub trust_store_path: String,
    /// New output destination; existing files are not overwritten.
    pub output_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// Data or configuration for collect cli options.
pub struct CollectCliOptions {
    /// Path to the current pending document used for collection.
    pub current_pending_path: PathBuf,
    /// Path to the recipient-signed acceptance response.
    pub recipient_response_path: PathBuf,
    /// Non-secret reference to the publisher's local signing key.
    pub issuer_key_path: String,
    /// New output destination; existing files are not overwritten.
    pub output_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// Data or configuration for finalize cli options.
pub struct FinalizeCliOptions {
    /// Path to the latest issuer-signed pending license document.
    pub pending_path: PathBuf,
    /// Non-secret reference to the publisher's local signing key.
    pub issuer_key_path: String,
    /// New output destination; existing files are not overwritten.
    pub output_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// Data or configuration for inspect cli options.
pub struct InspectCliOptions {
    /// Path to the bounded input file.
    pub input_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// Data or configuration for verify cli options.
pub struct VerifyCliOptions {
    /// Path to the bounded input file.
    pub input_path: PathBuf,
    /// Reference to the independent issuer trust store.
    pub trust_store_path: String,
    /// Exact application audience selected by trusted configuration.
    pub audience: Option<String>,
    /// Authenticated recipient subject ID; host provider must verify the binding.
    pub subject_id: Option<String>,
    /// Value for `activation_receipt_path` in this public SDK contract.
    pub activation_receipt_path: Option<PathBuf>,
}

/// Data or configuration for entitlements cli options.
pub type EntitlementsCliOptions = VerifyCliOptions;

/// Provider-neutral operation surface. Implementations can be in-process SDK handlers
/// or a process adapter created by the CLI provider loader.
pub trait MajikLicenseCliHandlers {
    /// Implement this operation using authenticated host identity and local key custody.
    fn validate_draft(&self, options: DraftValidateCliOptions) -> Result<CliResult, CliError>;
    /// Implement this operation using authenticated host identity and local key custody.
    fn issue(&self, options: IssueCliOptions) -> Result<CliResult, CliError>;
    /// Implement this operation using authenticated host identity and local key custody.
    fn accept(&self, options: AcceptCliOptions) -> Result<CliResult, CliError>;
    /// Implement this operation using authenticated host identity and local key custody.
    fn collect(&self, options: CollectCliOptions) -> Result<CliResult, CliError>;
    /// Implement this operation using authenticated host identity and local key custody.
    fn finalize(&self, options: FinalizeCliOptions) -> Result<CliResult, CliError>;
    /// Implement this operation using authenticated host identity and local key custody.
    fn inspect(&self, options: InspectCliOptions) -> Result<CliResult, CliError>;
    /// Implement this operation using authenticated host identity and local key custody.
    fn verify(&self, options: VerifyCliOptions) -> Result<CliResult, CliError>;
    /// Implement this operation using authenticated host identity and local key custody.
    fn entitlements(&self, options: EntitlementsCliOptions) -> Result<CliResult, CliError>;
}
