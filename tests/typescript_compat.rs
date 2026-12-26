#![cfg(feature = "cli")]

use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use serde_json::Value;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const PENDING_DOCUMENT: &str = include_str!("compat/fixtures/pending-document.json");
const VALID_DRAFT: &str = include_str!("compat/fixtures/draft-valid.json");

fn required_path(variable: &str) -> PathBuf {
    std::env::var_os(variable)
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("{variable} must be set for the ignored compatibility test"))
}

fn typescript_repository() -> PathBuf {
    let path = required_path("MJKLIC_TYPESCRIPT_REPO");
    assert!(
        path.join("package.json").is_file(),
        "MJKLIC_TYPESCRIPT_REPO must point to the checked-out majik-license repository: {}",
        path.display()
    );
    path
}

fn typescript_cli(repository: &Path) -> PathBuf {
    let path = std::env::var_os("MJKLIC_TYPESCRIPT_CLI")
        .map(PathBuf::from)
        .unwrap_or_else(|| repository.join("dist").join("cli.js"));
    assert!(
        path.is_file(),
        "TypeScript CLI was not found at {}. Run npm ci and npm run build in the TypeScript repository, or set MJKLIC_TYPESCRIPT_CLI.",
        path.display()
    );
    path
}

fn node_binary() -> OsString {
    std::env::var_os("MJKLIC_NODE_BINARY").unwrap_or_else(|| OsString::from("node"))
}

fn execute(command: &mut Command, description: &str) -> Output {
    command
        .env_remove("MJKLIC_CLI_PROVIDER_MODULE")
        .output()
        .unwrap_or_else(|error| panic!("could not execute {description}: {error}"))
}

fn run_typescript(repository: &Path, cli: &Path, args: &[String]) -> Output {
    let mut command = Command::new(node_binary());
    command.arg(cli).args(args).current_dir(repository);
    execute(&mut command, "the TypeScript MajikLicense CLI")
}

fn run_rust(args: &[String]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mjklic"));
    command.args(args);
    execute(&mut command, "the Rust mjklic CLI")
}

fn exit_code(output: &Output) -> i32 {
    output.status.code().unwrap_or(-1)
}

fn json_result(output: &Output, description: &str) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{description} did not emit a JSON result (exit {}).\nstdout: {}\nstderr: {}\nerror: {error}",
            exit_code(output),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn assert_help_contract(output: &Output, expected: &[&str], description: &str) {
    assert_eq!(
        exit_code(output),
        0,
        "{description}: help command did not exit successfully"
    );
    let rendered = String::from_utf8_lossy(&output.stdout);
    for token in expected {
        assert!(
            rendered.contains(token),
            "{description}: help output is missing {token}"
        );
    }
}

fn compare_complete_results(typescript: &Output, rust: &Output, description: &str) {
    assert_eq!(
        exit_code(typescript),
        exit_code(rust),
        "{description}: CLI exit codes differ.\nTypeScript stderr: {}\nRust stderr: {}",
        String::from_utf8_lossy(&typescript.stderr),
        String::from_utf8_lossy(&rust.stderr)
    );
    assert_eq!(
        json_result(typescript, "TypeScript CLI"),
        json_result(rust, "Rust CLI"),
        "{description}: complete JSON result envelopes differ"
    );
}

fn compare_stable_failure_contract(typescript: &Output, rust: &Output, description: &str) {
    assert_eq!(
        exit_code(typescript),
        exit_code(rust),
        "{description}: CLI exit codes differ"
    );
    let typescript_result = json_result(typescript, "TypeScript CLI");
    let rust_result = json_result(rust, "Rust CLI");
    for field in ["ok", "command", "code"] {
        assert_eq!(
            typescript_result.get(field),
            rust_result.get(field),
            "{description}: result field {field} differs"
        );
    }
    assert_eq!(typescript_result["ok"], false);
    assert_eq!(rust_result["ok"], false);
}

fn rust_document_bytes() -> Vec<u8> {
    let document: Value = serde_json::from_str(PENDING_DOCUMENT)
        .expect("shared pending-document fixture is valid JSON");
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default())
        .expect("Rust factory configuration is valid");
    let license = factory
        .from_json(&document)
        .expect("shared pending-document fixture passes Rust validation");
    factory
        .to_cbor(&license)
        .expect("Rust SDK serializes the pending-document fixture")
}

fn compare_inspection_of(repository: &Path, cli: &Path, license_path: &Path, description: &str) {
    let args = vec![
        "inspect".to_owned(),
        license_path.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ];
    let typescript = run_typescript(repository, cli, &args);
    let rust = run_rust(&args);
    compare_complete_results(&typescript, &rust, description);
}

#[test]
#[ignore = "requires a built TypeScript checkout; see tests/compat/README.md"]
fn typescript_and_rust_cli_results_and_document_bytes_are_compatible() {
    let repository = typescript_repository();
    let cli = typescript_cli(&repository);
    assert!(
        repository.join("dist").join("index.js").is_file(),
        "TypeScript SDK build was not found; run npm ci and npm run build"
    );

    let test_directory = TempDir::new().expect("temporary compatibility directory is available");
    let directory = test_directory.path();

    let rust_draft_path = directory.join("draft-valid.json");
    fs::write(&rust_draft_path, VALID_DRAFT).expect("write valid draft fixture");
    let draft_args = vec![
        "draft".to_owned(),
        "validate".to_owned(),
        rust_draft_path.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ];
    let typescript_draft = run_typescript(&repository, &cli, &draft_args);
    let rust_draft = run_rust(&draft_args);
    compare_complete_results(&typescript_draft, &rust_draft, "draft validation");

    let ts_document_path = directory.join("typescript-pending.mjklic");
    let ts_generator = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("compat")
        .join("typescript_fixture.mjs");
    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("compat")
        .join("fixtures")
        .join("pending-document.json");
    let mut generator = Command::new(node_binary());
    generator
        .arg(ts_generator)
        .arg(&repository)
        .arg(&fixture_path)
        .arg(&ts_document_path)
        .current_dir(&repository);
    let generated = execute(&mut generator, "the TypeScript SDK fixture generator");
    assert!(
        generated.status.success(),
        "TypeScript SDK fixture generation failed.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&generated.stdout),
        String::from_utf8_lossy(&generated.stderr)
    );

    let rust_document_path = directory.join("rust-pending.mjklic");
    let rust_bytes = rust_document_bytes();
    fs::write(&rust_document_path, &rust_bytes).expect("write Rust-generated document");
    let typescript_bytes = fs::read(&ts_document_path).expect("read TypeScript-generated document");
    assert_eq!(
        typescript_bytes, rust_bytes,
        "TypeScript and Rust SDKs produced different deterministic MJKLIC V1 bytes"
    );

    compare_inspection_of(
        &repository,
        &cli,
        &ts_document_path,
        "inspect TypeScript-produced document",
    );
    compare_inspection_of(
        &repository,
        &cli,
        &rust_document_path,
        "inspect Rust-produced document",
    );

    let issue_args = vec![
        "issue".to_owned(),
        rust_draft_path.to_string_lossy().into_owned(),
        "--issuer-key".to_owned(),
        "compat-test-issuer".to_owned(),
        "--output".to_owned(),
        directory
            .join("not-created.mjklic")
            .to_string_lossy()
            .into_owned(),
        "--json".to_owned(),
    ];
    let typescript_issue = run_typescript(&repository, &cli, &issue_args);
    let rust_issue = run_rust(&issue_args);
    compare_stable_failure_contract(
        &typescript_issue,
        &rust_issue,
        "issue without a configured host provider",
    );

    let lifecycle_cases = [
        (
            "accept without a configured host provider",
            vec![
                "accept".to_owned(),
                "pending.mjklic".to_owned(),
                "--subject".to_owned(),
                "subject-001".to_owned(),
                "--audience".to_owned(),
                "com.publisher.desktop".to_owned(),
                "--key".to_owned(),
                "recipient-key".to_owned(),
                "--trust-store".to_owned(),
                "trust-store".to_owned(),
                "--output".to_owned(),
                "accepted.mjklic".to_owned(),
                "--json".to_owned(),
            ],
        ),
        (
            "collect without a configured host provider",
            vec![
                "collect".to_owned(),
                "pending.mjklic".to_owned(),
                "accepted.mjklic".to_owned(),
                "--issuer-key".to_owned(),
                "issuer-key".to_owned(),
                "--output".to_owned(),
                "collected.mjklic".to_owned(),
                "--json".to_owned(),
            ],
        ),
        (
            "finalize without a configured host provider",
            vec![
                "finalize".to_owned(),
                "collected.mjklic".to_owned(),
                "--issuer-key".to_owned(),
                "issuer-key".to_owned(),
                "--output".to_owned(),
                "final.mjklic".to_owned(),
                "--json".to_owned(),
            ],
        ),
    ];
    for (description, args) in lifecycle_cases {
        let typescript = run_typescript(&repository, &cli, &args);
        let rust = run_rust(&args);
        compare_stable_failure_contract(&typescript, &rust, description);
    }

    let verify_args = vec![
        "verify".to_owned(),
        ts_document_path.to_string_lossy().into_owned(),
        "--trust-store".to_owned(),
        "compat-test-trust-store".to_owned(),
        "--json".to_owned(),
    ];
    let typescript_verify = run_typescript(&repository, &cli, &verify_args);
    let rust_verify = run_rust(&verify_args);
    compare_stable_failure_contract(
        &typescript_verify,
        &rust_verify,
        "verify without a configured verifier",
    );

    let entitlement_args = vec![
        "entitlements".to_owned(),
        ts_document_path.to_string_lossy().into_owned(),
        "--trust-store".to_owned(),
        "compat-test-trust-store".to_owned(),
        "--json".to_owned(),
    ];
    let typescript_entitlements = run_typescript(&repository, &cli, &entitlement_args);
    let rust_entitlements = run_rust(&entitlement_args);
    compare_stable_failure_contract(
        &typescript_entitlements,
        &rust_entitlements,
        "entitlements without a configured verifier",
    );

    let invalid_accept_args = vec![
        "accept".to_owned(),
        "pending.mjklic".to_owned(),
        "--subject".to_owned(),
        "subject-001".to_owned(),
        "--key".to_owned(),
        "recipient-key".to_owned(),
        "--trust-store".to_owned(),
        "trust-store".to_owned(),
        "--output".to_owned(),
        "accepted.mjklic".to_owned(),
    ];
    let typescript_invalid = run_typescript(&repository, &cli, &invalid_accept_args);
    let rust_invalid = run_rust(&invalid_accept_args);
    assert_eq!(
        exit_code(&typescript_invalid),
        2,
        "TypeScript CLI must require --audience"
    );
    assert_eq!(
        exit_code(&rust_invalid),
        2,
        "Rust CLI must require --audience"
    );

    let root_help_args = vec!["--help".to_owned()];
    let typescript_root_help = run_typescript(&repository, &cli, &root_help_args);
    let rust_root_help = run_rust(&root_help_args);
    let root_commands = [
        "draft",
        "issue",
        "accept",
        "collect",
        "finalize",
        "inspect",
        "verify",
        "entitlements",
    ];
    assert_help_contract(
        &typescript_root_help,
        &root_commands,
        "TypeScript root help",
    );
    assert_help_contract(&rust_root_help, &root_commands, "Rust root help");

    let help_cases = [
        ("draft validate", vec!["--json"]),
        ("issue", vec!["--issuer-key", "--output", "--json"]),
        (
            "accept",
            vec![
                "--subject",
                "--audience",
                "--key",
                "--trust-store",
                "--output",
                "--json",
            ],
        ),
        ("collect", vec!["--issuer-key", "--output", "--json"]),
        ("finalize", vec!["--issuer-key", "--output", "--json"]),
        ("inspect", vec!["--json"]),
        (
            "verify",
            vec![
                "--trust-store",
                "--audience",
                "--subject",
                "--activation-receipt",
                "--json",
            ],
        ),
        (
            "entitlements",
            vec![
                "--trust-store",
                "--audience",
                "--subject",
                "--activation-receipt",
                "--json",
            ],
        ),
    ];
    for (command, expected) in help_cases {
        let args = command
            .split_whitespace()
            .chain(std::iter::once("--help"))
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let typescript = run_typescript(&repository, &cli, &args);
        let rust = run_rust(&args);
        assert_help_contract(
            &typescript,
            &expected,
            &format!("TypeScript {command} help"),
        );
        assert_help_contract(&rust, &expected, &format!("Rust {command} help"));
    }

    let version_args = vec!["--version".to_owned()];
    assert_eq!(
        exit_code(&run_typescript(&repository, &cli, &version_args)),
        0
    );
    assert_eq!(exit_code(&run_rust(&version_args)), 0);
}
