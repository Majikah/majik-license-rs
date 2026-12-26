//! Versioned host-provider process protocol.
//!
//! Rust trait objects are not a stable dynamic-library ABI. The CLI therefore
//! connects to a trusted host executable over bounded JSON standard I/O. No
//! shell is involved, and only operation references/options cross the boundary.

use crate::cli_core::operations::DefaultCliHandlers;
use crate::cli_core::types::*;
use crate::core::limits::LicenseLimitsOverrides;
use crate::serialization::json::{StrictJsonCodecV1, StrictJsonDecodeOptions};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

/// Data or configuration for provider_protocol.
pub const PROVIDER_PROTOCOL: &str = "MJKLIC-CLI-PROVIDER";
/// Data or configuration for provider_protocol_version.
pub const PROVIDER_PROTOCOL_VERSION: u8 = 1;
/// Data or configuration for provider_argument.
pub const PROVIDER_ARGUMENT: &str = "--mjklic-cli-provider";
/// Data or configuration for max_provider_frame_bytes.
pub const MAX_PROVIDER_FRAME_BYTES: usize = 1024 * 1024;
/// Maximum time allowed for one host-provider handshake or operation.
pub const PROVIDER_EXECUTION_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PROVIDER_STRING_BYTES: u64 = 4 * 1024;
const MAX_PROVIDER_NESTING_DEPTH: u64 = 12;
const MAX_PROVIDER_NODES: u64 = 16 * 1024;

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
/// Data or configuration for provider handshake.
pub struct ProviderHandshake {
    /// Provider protocol identifier.
    pub protocol: String,
    /// Provider protocol version.
    pub version: u8,
    /// Operations the provider advertises that it can handle.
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

fn provider_limit_overrides() -> LicenseLimitsOverrides {
    LicenseLimitsOverrides {
        max_document_bytes: Some(MAX_PROVIDER_FRAME_BYTES as u64),
        max_metadata_string_bytes: Some(MAX_PROVIDER_STRING_BYTES),
        max_nesting_depth: Some(MAX_PROVIDER_NESTING_DEPTH),
        max_nodes: Some(MAX_PROVIDER_NODES),
        ..LicenseLimitsOverrides::default()
    }
}

fn provider_codec() -> Result<StrictJsonCodecV1, CliError> {
    let overrides = provider_limit_overrides();
    StrictJsonCodecV1::with_limits(Some(&overrides))
        .map_err(|_| protocol_error("Provider JSON limits could not be initialized"))
}

fn encode_provider_json(value: &Value) -> Result<Vec<u8>, CliError> {
    let encoded = provider_codec()?
        .encode(value)
        .map_err(|_| protocol_error("Provider JSON value exceeds protocol validation limits"))?;
    // The protocol frame includes the terminating newline written to the pipe.
    if encoded.len().saturating_add(1) > MAX_PROVIDER_FRAME_BYTES {
        return Err(protocol_error(
            "Provider frame exceeds the protocol byte limit",
        ));
    }
    Ok(encoded.into_bytes())
}

fn decode_json(bytes: &[u8]) -> Result<Value, CliError> {
    if bytes.len() > MAX_PROVIDER_FRAME_BYTES {
        return Err(protocol_error(
            "Provider frame exceeds the protocol byte limit",
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| protocol_error("Provider response must be UTF-8 JSON"))?;
    let codec = provider_codec()?;
    codec
        .decode(text, StrictJsonDecodeOptions::required(codec.limits()))
        .map_err(|_| protocol_error("Provider response is not valid bounded strict JSON"))
}

#[derive(Debug)]
enum ProviderIoMessage {
    RequestWritten(io::Result<()>),
    ResponseRead(io::Result<Vec<u8>>),
}

fn terminate_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn run_bounded_provider_command(
    mut command: Command,
    request: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, CliError> {
    // The request worker appends one newline, so it is part of the frame bound.
    if request.len().saturating_add(1) > MAX_PROVIDER_FRAME_BYTES {
        return Err(protocol_error(
            "Provider request exceeds the protocol frame limit",
        ));
    }

    // Complete all fallible request/channel setup before launching the child so
    // allocation or channel setup failures cannot leave an orphan process.
    let mut request_bytes = Vec::new();
    request_bytes
        .try_reserve_exact(request.len())
        .map_err(|_| protocol_error("Provider request exceeds the available allocation budget"))?;
    request_bytes.extend_from_slice(request);
    let (sender, receiver) = mpsc::sync_channel(2);
    let request_sender = sender.clone();
    let writer_builder = thread::Builder::new().name("mjklic-provider-stdin".to_owned());
    let reader_builder = thread::Builder::new().name("mjklic-provider-stdout".to_owned());

    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| CliError::from_display("CLI_PROVIDER_LOAD_FAILED", error))?;

    let Some(mut stdin) = child.stdin.take() else {
        terminate_child(&mut child);
        return Err(protocol_error("Provider stdin pipe is unavailable"));
    };
    let Some(stdout) = child.stdout.take() else {
        terminate_child(&mut child);
        return Err(protocol_error("Provider stdout pipe is unavailable"));
    };

    let mut writer = match writer_builder.spawn(move || {
        let result = stdin
            .write_all(&request_bytes)
            .and_then(|()| stdin.write_all(b"\n"));
        let _ = request_sender.send(ProviderIoMessage::RequestWritten(result));
    }) {
        Ok(handle) => Some(handle),
        Err(error) => {
            terminate_child(&mut child);
            return Err(CliError::from_display("CLI_PROVIDER_REQUEST_FAILED", error));
        }
    };

    let mut reader = match reader_builder.spawn(move || {
        let mut output = Vec::new();
        let result = stdout
            .take((MAX_PROVIDER_FRAME_BYTES + 1) as u64)
            .read_to_end(&mut output)
            .map(|_| output);
        let _ = sender.send(ProviderIoMessage::ResponseRead(result));
    }) {
        Ok(handle) => Some(handle),
        Err(error) => {
            terminate_child(&mut child);
            drop(writer);
            return Err(CliError::from_display(
                "CLI_PROVIDER_RESPONSE_FAILED",
                error,
            ));
        }
    };

    let deadline = Instant::now() + timeout;
    let mut request_written = false;
    let mut response_bytes = None;
    let mut process_status = None;

    loop {
        loop {
            match receiver.try_recv() {
                Ok(ProviderIoMessage::RequestWritten(Ok(()))) => {
                    request_written = true;
                    if let Some(handle) = writer.take() {
                        let _ = handle.join();
                    }
                }
                Ok(ProviderIoMessage::RequestWritten(Err(error))) => {
                    terminate_child(&mut child);
                    return Err(CliError::from_display("CLI_PROVIDER_REQUEST_FAILED", error));
                }
                Ok(ProviderIoMessage::ResponseRead(Ok(bytes))) => {
                    if bytes.len() > MAX_PROVIDER_FRAME_BYTES {
                        terminate_child(&mut child);
                        return Err(protocol_error(
                            "Provider response exceeds the protocol frame limit",
                        ));
                    }
                    response_bytes = Some(bytes);
                    if let Some(handle) = reader.take() {
                        let _ = handle.join();
                    }
                }
                Ok(ProviderIoMessage::ResponseRead(Err(error))) => {
                    terminate_child(&mut child);
                    return Err(CliError::from_display(
                        "CLI_PROVIDER_RESPONSE_FAILED",
                        error,
                    ));
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) if request_written && response_bytes.is_some() => {
                    break;
                }
                Err(TryRecvError::Disconnected) => {
                    terminate_child(&mut child);
                    return Err(protocol_error(
                        "Provider process closed its communication channels unexpectedly",
                    ));
                }
            }
        }

        if process_status.is_none() {
            process_status = match child.try_wait() {
                Ok(status) => status,
                Err(error) => {
                    terminate_child(&mut child);
                    return Err(CliError::from_display(
                        "CLI_PROVIDER_RESPONSE_FAILED",
                        error,
                    ));
                }
            };
        }

        if let Some(status) = process_status.as_ref() {
            if request_written {
                if let Some(bytes) = response_bytes.take() {
                    if !status.success() {
                        return Err(CliError::new(
                            "CLI_PROVIDER_FAILED",
                            "Configured CLI provider exited unsuccessfully",
                        ));
                    }
                    return Ok(bytes);
                }
            }
        }

        if Instant::now() >= deadline {
            terminate_child(&mut child);
            return Err(CliError::new(
                "CLI_PROVIDER_TIMEOUT",
                "Configured CLI provider exceeded its execution deadline",
            ));
        }

        thread::sleep(Duration::from_millis(5));
    }
}
/// Validate this value against the protocol contract and trusted host context.
pub fn validate_provider_handshake(value: &Value) -> Result<ProviderHandshake, CliError> {
    validate_provider_value(value)?;
    let response: ProviderHandshakeResponse = serde_json::from_value(value.clone())
        .map_err(|_| protocol_error("Provider handshake has an invalid response shape"))?;
    if response.handlers.is_empty()
        || response.handlers.len() > 32
        || response.handlers.iter().any(|handler| {
            handler.is_empty()
                || handler.len() > 64
                || !handler.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
    {
        return Err(protocol_error(
            "Provider handshake handler list is outside protocol limits",
        ));
    }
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
    let value = serde_json::to_value(request)
        .map_err(|_| protocol_error("Provider request could not be serialized"))?;
    let encoded = encode_provider_json(&value)?;
    let mut command = Command::new(executable);
    command.arg(PROVIDER_ARGUMENT);
    let output = run_bounded_provider_command(command, &encoded, PROVIDER_EXECUTION_TIMEOUT)?;
    decode_json(&output)
}

fn validate_provider_value(value: &Value) -> Result<(), CliError> {
    let encoded = encode_provider_json(value)?;
    if encoded.is_empty() {
        return Err(protocol_error("Provider JSON frame must not be empty"));
    }
    Ok(())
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
    if response.result.command.len() > 128
        || response
            .result
            .code
            .as_ref()
            .is_some_and(|value| value.len() > 128)
        || response
            .result
            .message
            .as_ref()
            .is_some_and(|value| value.len() > MAX_PROVIDER_STRING_BYTES as usize)
    {
        return Err(protocol_error(
            "Provider operation result fields exceed protocol limits",
        ));
    }
    Ok(response.result)
}

fn encode_options<T: Serialize>(options: &T) -> Result<Value, CliError> {
    serde_json::to_value(options)
        .map_err(|error| CliError::from_display("CLI_PROVIDER_REQUEST_INVALID", error))
}

#[derive(Debug, Clone)]
/// Data or configuration for process cli handlers.
pub struct ProcessCliHandlers {
    executable: OsString,
}

impl ProcessCliHandlers {
    /// Load and validate the bounded input.
    pub fn load(executable: impl Into<OsString>) -> Result<Self, CliError> {
        let executable: OsString = executable.into();
        if executable.is_empty() {
            return Err(CliError::new(
                "CLI_PROVIDER_LOAD_FAILED",
                "Provider executable path must not be empty",
            ));
        }
        let executable_path = PathBuf::from(executable);
        if !executable_path.is_absolute() {
            return Err(CliError::new(
                "CLI_PROVIDER_LOAD_FAILED",
                "Provider executable path must be absolute",
            ));
        }
        let executable_path = fs::canonicalize(&executable_path).map_err(|_| {
            CliError::new(
                "CLI_PROVIDER_LOAD_FAILED",
                "Configured provider executable could not be resolved",
            )
        })?;
        let metadata = fs::metadata(&executable_path).map_err(|_| {
            CliError::new(
                "CLI_PROVIDER_LOAD_FAILED",
                "Configured provider executable metadata is unavailable",
            )
        })?;
        if !metadata.is_file() {
            return Err(CliError::new(
                "CLI_PROVIDER_LOAD_FAILED",
                "Configured provider path must identify a regular file",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o111 == 0 {
                return Err(CliError::new(
                    "CLI_PROVIDER_LOAD_FAILED",
                    "Configured provider file is not executable",
                ));
            }
        }
        let handler = Self {
            executable: executable_path.into_os_string(),
        };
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
    validate_provider_value(request)?;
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
    let response = json!({
        "protocol": PROVIDER_PROTOCOL,
        "version": PROVIDER_PROTOCOL_VERSION,
        "result": result
    });
    validate_provider_value(&response)?;
    Ok(response)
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
    let encoded = encode_provider_json(&response)?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&encoded)
        .and_then(|()| stdout.write_all(b"\n"))
        .and_then(|()| stdout.flush())
        .map_err(|error| CliError::from_display("CLI_PROVIDER_RESPONSE_FAILED", error))
}

#[cfg(test)]
mod security_tests {
    use super::{run_bounded_provider_command, ProcessCliHandlers};
    use std::ffi::OsString;
    use std::process::Command;
    use std::time::{Duration, Instant};

    #[test]
    fn rejects_relative_provider_executable_paths() {
        let error = ProcessCliHandlers::load(OsString::from("provider.exe")).unwrap_err();
        assert_eq!(error.code, "CLI_PROVIDER_LOAD_FAILED");
        assert!(error.message.contains("absolute"));
    }

    #[cfg(unix)]
    #[test]
    fn provider_runner_terminates_a_hung_child_at_the_deadline() {
        let mut command = Command::new("/bin/sleep");
        command.arg("5");
        let started = Instant::now();
        let error =
            run_bounded_provider_command(command, b"{}", Duration::from_millis(40)).unwrap_err();
        assert_eq!(error.code, "CLI_PROVIDER_TIMEOUT");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn provider_runner_rejects_oversized_requests_before_spawning() {
        let command = Command::new("this-provider-must-not-be-started");
        let oversized = vec![0u8; super::MAX_PROVIDER_FRAME_BYTES + 1];
        let error = run_bounded_provider_command(command, &oversized, Duration::from_millis(50))
            .unwrap_err();
        assert_eq!(error.code, "CLI_PROVIDER_PROTOCOL_INVALID");
    }

    #[cfg(unix)]
    #[test]
    fn provider_runner_stops_reading_and_kills_a_provider_with_oversized_output() {
        let command = Command::new("/usr/bin/yes");
        let started = Instant::now();
        let error =
            run_bounded_provider_command(command, b"{}", Duration::from_secs(5)).unwrap_err();
        assert_eq!(error.code, "CLI_PROVIDER_PROTOCOL_INVALID");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[cfg(windows)]
    #[test]
    fn provider_runner_terminates_a_hung_child_at_the_deadline() {
        let mut command = Command::new("powershell.exe");
        command.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 5",
        ]);
        let started = Instant::now();
        let error =
            run_bounded_provider_command(command, b"{}", Duration::from_millis(100)).unwrap_err();
        assert_eq!(error.code, "CLI_PROVIDER_TIMEOUT");
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}
