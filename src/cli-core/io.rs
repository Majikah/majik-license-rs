//! Bounded CLI file I/O. License outputs are never replaced.

use crate::cli_core::types::CliError;
use crate::core::limits::DEFAULT_LICENSE_LIMITS;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

/// Data or configuration for max_cli_file_bytes.
pub const MAX_CLI_FILE_BYTES: usize = DEFAULT_LICENSE_LIMITS.max_document_bytes();

/// Load and validate the bounded input.
pub fn read_bounded(path: &Path) -> Result<Vec<u8>, CliError> {
    let file =
        File::open(path).map_err(|error| CliError::from_display("CLI_FILE_READ_FAILED", error))?;
    let mut bytes = Vec::new();
    file.take((MAX_CLI_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| CliError::from_display("CLI_FILE_READ_FAILED", error))?;
    if bytes.len() > MAX_CLI_FILE_BYTES {
        return Err(CliError::new(
            "INPUT_LIMIT_EXCEEDED",
            "CLI input file exceeds the configured MJKLIC document-size limit",
        ));
    }
    Ok(bytes)
}

/// Load and validate the bounded input.
pub fn read_utf8(path: &Path) -> Result<String, CliError> {
    String::from_utf8(read_bounded(path)?).map_err(|_| {
        CliError::new(
            "CLI_INPUT_INVALID_UTF8",
            "CLI text input must be valid UTF-8",
        )
    })
}

/// Reject an already-present output path before an operation invokes a host signer.
pub fn ensure_output_available(path: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(CliError::new(
            "CLI_OUTPUT_ALREADY_EXISTS",
            "Refusing to overwrite an existing license output",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(CliError::from_display("CLI_FILE_WRITE_FAILED", error)),
    }
}

/// Create a new output with owner-only permissions on Unix. Existing paths are never replaced.
/// If writing or syncing fails, the incomplete file is removed.
pub fn write_binary_exclusive(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if bytes.is_empty() {
        return Err(CliError::new(
            "CLI_OUTPUT_EMPTY",
            "Refusing to write an empty MJKLIC document",
        ));
    }
    if bytes.len() > MAX_CLI_FILE_BYTES {
        return Err(CliError::new(
            "INPUT_LIMIT_EXCEEDED",
            "Encoded MJKLIC document exceeds the configured document-size limit",
        ));
    }

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            CliError::new(
                "CLI_OUTPUT_ALREADY_EXISTS",
                "Refusing to overwrite an existing license output",
            )
        } else {
            CliError::from_display("CLI_FILE_WRITE_FAILED", error)
        }
    })?;

    let write_result = file.write_all(bytes).and_then(|()| file.sync_all());
    let close_result = file.flush();
    if let Err(error) = write_result.and(close_result) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(CliError::from_display("CLI_FILE_WRITE_FAILED", error));
    }
    Ok(())
}
