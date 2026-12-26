//! Versioned host-provider process protocol.
//!
//! Rust trait objects are not a stable dynamic-library ABI. The CLI therefore
//! connects to a trusted host executable over bounded JSON standard I/O. No
//! shell is involved, and only operation references/options cross the boundary.

use crate::cli_core::operations::DefaultCliHandlers;
use crate::cli_core::types::*;
use crate::serialization::json::{StrictJsonCodec, StrictJsonCodecV1, StrictJsonDecodeOptions};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::process::{Command, Stdio};

pub const PROVIDER_PROTOCOL: &str = "MJKLIC-CLI-PROVIDER";
pub const PROVIDER_PROTOCOL_VERSION: u8 = 1;
pub const PROVIDER_ARGUMENT: &str = "--mjklic-cli-provider";
pub const MAX_PROVIDER_FRAME_BYTES: usize = 1024 * 1024;

const REQUIRED_HANDLERS: &[&str] = &[
    "validateDraft",
    "issue",
    "accept",
    "collect",
    "finalize",
    "inspect",
    "verify",
    "entitlements",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderHandshake {
    pub protocol: String,
    pub version: u8,
    pub handlers: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ProviderRequest {
    protocol: &'static str,
    version: u8,
    operation: &'static str,
    options: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderResponse {
    protocol: String,
    version: u8,
    result: CliResult,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderHandshakeResponse {
    protocol: String,
    version: u8,
    handlers: Vec<String>,
}

fn protocol_error(message: impl Into<String>) -> CliError {
    CliError::new("CLI_PROVIDER_PROTOCOL_INVALID", message)
}

fn decode_json(bytes: &[u8]) -> Result<Value, CliError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| protocol_error("Provider response must be UTF-8 JSON"))?;
    StrictJsonCodecV1::new()
        .decode(text, StrictJsonDecodeOptions::default())
        .map_err(|error| protocol_error(format!("Provider response is not strict JSON: {error}")))
}

pub fn validate_provider_handshake(value: &Value) -> Result<ProviderHandshake, CliError> {
    let response: ProviderHandshakeResponse = serde_json::from_value(value.clone())
        .map_err(|_| protocol_error("Provider handshake has an invalid response shape"))?;
    if response.protocol != PROVIDER_PROTOCOL || response.version != PROVIDER_PROTOCOL_VERSION {
        return Err(protocol_error(
            "Provider protocol name or version is unsupported",
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for handler in &response.handlers {
        if !seen.insert(handler.as_str()) {
            return Err(protocol_error(
                "Provider handshake contains duplicate handler names",
            ));
        }
    }
    if REQUIRED_HANDLERS
        .iter()
        .any(|required| !seen.contains(required))
    {
        return Err(protocol_error(
            "Provider must implement validateDraft, issue, accept, collect, finalize, inspect, verify, and entitlements",
        ));
    }
    Ok(ProviderHandshake {
        protocol: response.protocol,
        version: response.version,
        handlers: response.handlers,
    })
}

fn invoke_provider(executable: &OsString, request: &ProviderRequest) -> Result<Value, CliError> {
    let encoded = serde_json::to_vec(request)
        .map_err(|error| CliError::from_display("CLI_PROVIDER_REQUEST_INVALID", error))?;
    if encoded.len() > MAX_PROVIDER_FRAME_BYTES {
        return Err(protocol_error(
            "Provider request exceeds the protocol frame limit",
        ));
    }

    let mut child = Command::new(executable)
        .arg(PROVIDER_ARGUMENT)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| CliError::from_display("CLI_PROVIDER_LOAD_FAILED", error))?;

    let write_result = (|| {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| protocol_error("Provider stdin pipe is unavailable"))?;
        stdin
            .write_all(&encoded)
            .and_then(|()| stdin.write_all(b"\n"))
            .map_err(|error| CliError::from_display("CLI_PROVIDER_REQUEST_FAILED", error))?;
        Ok::<(), CliError>(())
    })();
    if let Err(error) = write_result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| protocol_error("Provider stdout pipe is unavailable"))?;
    let mut output = Vec::new();
    stdout
        .take((MAX_PROVIDER_FRAME_BYTES + 1) as u64)
        .read_to_end(&mut output)
        .map_err(|error| CliError::from_display("CLI_PROVIDER_RESPONSE_FAILED", error))?;
    if output.len() > MAX_PROVIDER_FRAME_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Err(protocol_error(
            "Provider response exceeds the protocol frame limit",
        ));
    }
    let status = child
        .wait()
        .map_err(|error| CliError::from_display("CLI_PROVIDER_RESPONSE_FAILED", error))?;
    if !status.success() {
        return Err(CliError::new(
            "CLI_PROVIDER_FAILED",
            "Configured CLI provider exited unsuccessfully",
        ));
    }
    decode_json(&output)
}

fn request(
    executable: &OsString,
    operation: &'static str,
    options: Value,
) -> Result<CliResult, CliError> {
    let request = ProviderRequest {
        protocol: PROVIDER_PROTOCOL,
        version: PROVIDER_PROTOCOL_VERSION,
        operation,
        options,
    };
    let value = invoke_provider(executable, &request)?;
    let response: ProviderResponse = serde_json::from_value(value)
        .map_err(|_| protocol_error("Provider operation response has an invalid shape"))?;
    if response.protocol != PROVIDER_PROTOCOL || response.version != PROVIDER_PROTOCOL_VERSION {
        return Err(protocol_error(
            "Provider operation response protocol is unsupported",
        ));
    }
    Ok(response.result)
}

fn encode_options<T: Serialize>(options: &T) -> Result<Value, CliError> {
    serde_json::to_value(options)
        .map_err(|error| CliError::from_display("CLI_PROVIDER_REQUEST_INVALID", error))
}

#[derive(Debug, Clone)]
pub struct ProcessCliHandlers {
    executable: OsString,
}

impl ProcessCliHandlers {
    pub fn load(executable: impl Into<OsString>) -> Result<Self, CliError> {
        let executable = executable.into();
        if executable.is_empty() {
            return Err(CliError::new(
                "CLI_PROVIDER_LOAD_FAILED",
                "Provider executable path must not be empty",
            ));
        }
        let handler = Self { executable };
        let handshake = ProviderRequest {
            protocol: PROVIDER_PROTOCOL,
            version: PROVIDER_PROTOCOL_VERSION,
            operation: "handshake",
            options: Value::Null,
        };
        let response = invoke_provider(&handler.executable, &handshake)?;
        validate_provider_handshake(&response)?;
        Ok(handler)
    }

    fn invoke<T: Serialize>(
        &self,
        operation: &'static str,
        options: &T,
    ) -> Result<CliResult, CliError> {
        request(&self.executable, operation, encode_options(options)?)
    }
}

impl MajikLicenseCliHandlers for ProcessCliHandlers {
    fn validate_draft(&self, options: DraftValidateCliOptions) -> Result<CliResult, CliError> {
        self.invoke("validateDraft", &options)
    }
    fn issue(&self, options: IssueCliOptions) -> Result<CliResult, CliError> {
        self.invoke("issue", &options)
    }
    fn accept(&self, options: AcceptCliOptions) -> Result<CliResult, CliError> {
        self.invoke("accept", &options)
    }
    fn collect(&self, options: CollectCliOptions) -> Result<CliResult, CliError> {
        self.invoke("collect", &options)
    }
    fn finalize(&self, options: FinalizeCliOptions) -> Result<CliResult, CliError> {
        self.invoke("finalize", &options)
    }
    fn inspect(&self, options: InspectCliOptions) -> Result<CliResult, CliError> {
        self.invoke("inspect", &options)
    }
    fn verify(&self, options: VerifyCliOptions) -> Result<CliResult, CliError> {
        self.invoke("verify", &options)
    }
    fn entitlements(&self, options: EntitlementsCliOptions) -> Result<CliResult, CliError> {
        self.invoke("entitlements", &options)
    }
}

/// Resolve the provider executable from MJKLIC_CLI_PROVIDER_MODULE. The variable
/// name is retained for continuity with the TypeScript CLI; Rust providers are
/// executables speaking this versioned protocol, not ESM modules.
pub fn load_cli_handlers(
    provider_executable: Option<OsString>,
) -> Result<Box<dyn MajikLicenseCliHandlers>, CliError> {
    let configured = provider_executable
        .or_else(|| std::env::var_os("MJKLIC_CLI_PROVIDER_MODULE"))
        .filter(|value| !value.is_empty());
    match configured {
        Some(path) => Ok(Box::new(ProcessCliHandlers::load(path)?)),
        None => Ok(Box::new(DefaultCliHandlers)),
    }
}

fn parse_options<T: for<'de> Deserialize<'de>>(value: &Value) -> Result<T, CliError> {
    serde_json::from_value(value.clone())
        .map_err(|_| protocol_error("Provider request options have an invalid shape"))
}

/// Pure request dispatcher used by provider executables and protocol tests.
pub fn dispatch_provider_request(
    handlers: &dyn MajikLicenseCliHandlers,
    request: &Value,
) -> Result<Value, CliError> {
    let object = request
        .as_object()
        .ok_or_else(|| protocol_error("Provider request must be a JSON object"))?;
    if object.len() != 4
        || object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "protocol" | "version" | "operation" | "options"
            )
        })
    {
        return Err(protocol_error(
            "Provider request contains missing or unexpected fields",
        ));
    }
    if object.get("protocol").and_then(Value::as_str) != Some(PROVIDER_PROTOCOL)
        || object.get("version").and_then(Value::as_u64)
            != Some(u64::from(PROVIDER_PROTOCOL_VERSION))
    {
        return Err(protocol_error(
            "Provider request protocol name or version is unsupported",
        ));
    }
    let operation = object
        .get("operation")
        .and_then(Value::as_str)
        .ok_or_else(|| protocol_error("Provider request operation is missing"))?;

    if operation == "handshake" {
        return Ok(json!({
            "protocol": PROVIDER_PROTOCOL,
            "version": PROVIDER_PROTOCOL_VERSION,
            "handlers": REQUIRED_HANDLERS
        }));
    }

    let options = object
        .get("options")
        .ok_or_else(|| protocol_error("Provider request options are missing"))?;
    let result = match operation {
        "validateDraft" => handlers.validate_draft(parse_options(options)?),
        "issue" => handlers.issue(parse_options(options)?),
        "accept" => handlers.accept(parse_options(options)?),
        "collect" => handlers.collect(parse_options(options)?),
        "finalize" => handlers.finalize(parse_options(options)?),
        "inspect" => handlers.inspect(parse_options(options)?),
        "verify" => handlers.verify(parse_options(options)?),
        "entitlements" => handlers.entitlements(parse_options(options)?),
        _ => return Err(protocol_error("Provider request operation is unsupported")),
    };
    let result =
        result.unwrap_or_else(|error| CliResult::failure(operation, error.code, error.message));
    Ok(json!({
        "protocol": PROVIDER_PROTOCOL,
        "version": PROVIDER_PROTOCOL_VERSION,
        "result": result
    }))
}

/// Provider executable entrypoint. Read exactly one bounded JSON request from stdin
/// and write exactly one JSON response to stdout. Reserve stdout for protocol data.
pub fn serve_cli_provider_stdio(handlers: &dyn MajikLicenseCliHandlers) -> Result<(), CliError> {
    let mut input = Vec::new();
    std::io::stdin()
        .take((MAX_PROVIDER_FRAME_BYTES + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|error| CliError::from_display("CLI_PROVIDER_REQUEST_FAILED", error))?;
    if input.len() > MAX_PROVIDER_FRAME_BYTES {
        return Err(protocol_error(
            "Provider request exceeds the protocol frame limit",
        ));
    }
    let request = decode_json(&input)?;
    let response = dispatch_provider_request(handlers, &request)?;
    let encoded = serde_json::to_vec(&response)
        .map_err(|error| CliError::from_display("CLI_PROVIDER_RESPONSE_FAILED", error))?;
    if encoded.len() > MAX_PROVIDER_FRAME_BYTES {
        return Err(protocol_error(
            "Provider response exceeds the protocol frame limit",
        ));
    }
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&encoded)
        .and_then(|()| stdout.write_all(b"\n"))
        .and_then(|()| stdout.flush())
        .map_err(|error| CliError::from_display("CLI_PROVIDER_RESPONSE_FAILED", error))
}
