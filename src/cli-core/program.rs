//! Clap command surface, result rendering, and executable entrypoint.

use crate::cli_core::operations::DefaultCliHandlers;
use crate::cli_core::provider::{load_cli_handlers, serve_cli_provider_stdio, PROVIDER_ARGUMENT};
use crate::cli_core::types::*;
use clap::{Arg, ArgAction, Command};
use std::ffi::OsString;
use std::path::PathBuf;

fn json_flag(command: Command) -> Command {
    command.arg(
        Arg::new("json")
            .long("json")
            .help("Print a machine-readable JSON result")
            .action(ArgAction::SetTrue),
    )
}

fn required_option(name: &'static str, long: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .long(long)
        .value_name("VALUE")
        .help(help)
        .required(true)
}

fn path_arg(name: &'static str, help: &'static str) -> Arg {
    Arg::new(name).value_name("PATH").help(help).required(true)
}

/// Build the optional CLI command tree. Argument parsing never performs an SDK operation.
pub fn command() -> Command {
    let draft = Command::new("draft")
        .about("Work with unsigned license drafts")
        .subcommand_required(true)
        .subcommand(json_flag(
            Command::new("validate")
                .about("Validate draft claims without issuing or authorizing a license")
                .arg(path_arg("input", "Unsigned license draft JSON file")),
        ));

    let issue = json_flag(
        Command::new("issue")
            .about("Issue a pending or immediately finalized license")
            .arg(path_arg("draft", "Validated unsigned draft JSON file"))
            .arg(required_option(
                "issuer-key",
                "issuer-key",
                "Issuer Majik Key reference resolved by the host provider",
            ))
            .arg(
                Arg::new("output")
                    .short('o')
                    .long("output")
                    .value_name("PATH")
                    .help("New .mjklic output path")
                    .required(true),
            ),
    );

    let accept = json_flag(
        Command::new("accept")
            .about("Add the designated recipient's acceptance signature")
            .arg(path_arg("pending", "Pending .mjklic document"))
            .arg(required_option(
                "subject",
                "subject",
                "Issuer-designated subject ID",
            ))
            .arg(required_option(
                "audience",
                "audience",
                "Exact application audience",
            ))
            .arg(required_option(
                "key",
                "key",
                "Local recipient Majik Key reference",
            ))
            .arg(required_option(
                "trust-store",
                "trust-store",
                "Independent issuer trust-store reference",
            ))
            .arg(
                Arg::new("output")
                    .short('o')
                    .long("output")
                    .value_name("PATH")
                    .help("New recipient-response .mjklic output path")
                    .required(true),
            ),
    );

    let collect = json_flag(
        Command::new("collect")
            .about("Verify and collect one recipient response into the current pending document")
            .arg(path_arg(
                "current-pending",
                "Latest pending .mjklic document",
            ))
            .arg(path_arg(
                "recipient-response",
                "Recipient response .mjklic document",
            ))
            .arg(required_option(
                "issuer-key",
                "issuer-key",
                "Issuer Majik Key reference resolved by the host provider",
            ))
            .arg(
                Arg::new("output")
                    .short('o')
                    .long("output")
                    .value_name("PATH")
                    .help("New updated .mjklic output path")
                    .required(true),
            ),
    );

    let finalize = json_flag(
        Command::new("finalize")
            .about("Recheck acceptance, seal the envelope, and attest finalization")
            .arg(path_arg("pending", "Current pending .mjklic document"))
            .arg(required_option(
                "issuer-key",
                "issuer-key",
                "Issuer Majik Key reference resolved by the host provider",
            ))
            .arg(
                Arg::new("output")
                    .short('o')
                    .long("output")
                    .value_name("PATH")
                    .help("New finalized .mjklic output path")
                    .required(true),
            ),
    );

    let inspect = json_flag(
        Command::new("inspect")
            .about("Parse and display document claims without claiming cryptographic verification")
            .arg(path_arg("input", "MJKLIC deterministic-CBOR document")),
    );

    let verify = json_flag(
        Command::new("verify")
            .about("Verify a license against independently configured issuer trust")
            .arg(path_arg("input", "MJKLIC deterministic-CBOR document"))
            .arg(required_option(
                "trust-store",
                "trust-store",
                "Independent trusted issuer configuration",
            ))
            .arg(
                Arg::new("audience")
                    .long("audience")
                    .value_name("ID")
                    .help("Expected application audience"),
            )
            .arg(
                Arg::new("subject")
                    .long("subject")
                    .value_name("ID")
                    .help("Expected authenticated subject ID"),
            )
            .arg(
                Arg::new("activation-receipt")
                    .long("activation-receipt")
                    .value_name("PATH")
                    .help("Detached activation receipt JSON"),
            ),
    );

    let entitlements = json_flag(
        Command::new("entitlements")
            .about("List effective entitlements only after every verification gate passes")
            .arg(path_arg("input", "MJKLIC deterministic-CBOR document"))
            .arg(required_option(
                "trust-store",
                "trust-store",
                "Independent trusted issuer configuration",
            ))
            .arg(
                Arg::new("audience")
                    .long("audience")
                    .value_name("ID")
                    .help("Expected application audience"),
            )
            .arg(
                Arg::new("subject")
                    .long("subject")
                    .value_name("ID")
                    .help("Authenticated subject whose grants should be listed"),
            )
            .arg(
                Arg::new("activation-receipt")
                    .long("activation-receipt")
                    .value_name("PATH")
                    .help("Detached activation receipt JSON"),
            ),
    );

    Command::new("mjklic")
        .alias("majik-license")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Manage cryptographically authenticated Majik software licenses")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .after_help(
            "Quick start:\n  mjklic draft validate ./license-draft.json\n  mjklic inspect ./license.mjklic\n  mjklic verify ./license.mjklic --trust-store ./publisher-trust.json\n\nLifecycle commands require a configured host provider. Inspect is structural only; verify requires independent issuer trust. Secret key bytes and passphrases are never command-line arguments.",
        )
        .subcommand(draft)
        .subcommand(issue)
        .subcommand(accept)
        .subcommand(collect)
        .subcommand(finalize)
        .subcommand(inspect)
        .subcommand(verify)
        .subcommand(entitlements)
}

fn string_value<'a>(matches: &'a clap::ArgMatches, name: &str) -> &'a str {
    matches
        .get_one::<String>(name)
        .map(String::as_str)
        .expect("required Clap option is present after successful parsing")
}

fn path_value(matches: &clap::ArgMatches, name: &str) -> PathBuf {
    PathBuf::from(string_value(matches, name))
}

fn dispatch(
    matches: &clap::ArgMatches,
    handlers: &dyn MajikLicenseCliHandlers,
) -> Result<CliResult, CliError> {
    let (name, sub) = matches.subcommand().expect("a subcommand is required");
    match name {
        "draft" => {
            let (nested, args) = sub.subcommand().expect("draft subcommand is required");
            match nested {
                "validate" => handlers.validate_draft(DraftValidateCliOptions {
                    input_path: path_value(args, "input"),
                }),
                _ => unreachable!("Clap registered only draft validate"),
            }
        }
        "issue" => handlers.issue(IssueCliOptions {
            draft_path: path_value(sub, "draft"),
            issuer_key_path: string_value(sub, "issuer-key").to_owned(),
            output_path: path_value(sub, "output"),
        }),
        "accept" => handlers.accept(AcceptCliOptions {
            pending_path: path_value(sub, "pending"),
            subject_id: string_value(sub, "subject").to_owned(),
            audience: string_value(sub, "audience").to_owned(),
            key_path: string_value(sub, "key").to_owned(),
            trust_store_path: string_value(sub, "trust-store").to_owned(),
            output_path: path_value(sub, "output"),
        }),
        "collect" => handlers.collect(CollectCliOptions {
            current_pending_path: path_value(sub, "current-pending"),
            recipient_response_path: path_value(sub, "recipient-response"),
            issuer_key_path: string_value(sub, "issuer-key").to_owned(),
            output_path: path_value(sub, "output"),
        }),
        "finalize" => handlers.finalize(FinalizeCliOptions {
            pending_path: path_value(sub, "pending"),
            issuer_key_path: string_value(sub, "issuer-key").to_owned(),
            output_path: path_value(sub, "output"),
        }),
        "inspect" => handlers.inspect(InspectCliOptions {
            input_path: path_value(sub, "input"),
        }),
        "verify" => handlers.verify(VerifyCliOptions {
            input_path: path_value(sub, "input"),
            trust_store_path: string_value(sub, "trust-store").to_owned(),
            audience: sub.get_one::<String>("audience").cloned(),
            subject_id: sub.get_one::<String>("subject").cloned(),
            activation_receipt_path: sub
                .get_one::<String>("activation-receipt")
                .map(PathBuf::from),
        }),
        "entitlements" => handlers.entitlements(EntitlementsCliOptions {
            input_path: path_value(sub, "input"),
            trust_store_path: string_value(sub, "trust-store").to_owned(),
            audience: sub.get_one::<String>("audience").cloned(),
            subject_id: sub.get_one::<String>("subject").cloned(),
            activation_receipt_path: sub
                .get_one::<String>("activation-receipt")
                .map(PathBuf::from),
        }),
        _ => unreachable!("Clap registered only supported operations"),
    }
}

fn print_result(result: &CliResult, json_output: bool) {
    if json_output {
        match serde_json::to_string_pretty(result) {
            Ok(value) => println!("{value}"),
            Err(_) => println!(
                "{{\"ok\":false,\"command\":\"operation\",\"code\":\"CLI_OUTPUT_SERIALIZATION_FAILED\",\"message\":\"Unable to serialize CLI result\"}}"
            ),
        }
        return;
    }
    if result.ok {
        println!(
            "{}",
            result
                .message
                .as_deref()
                .unwrap_or("CLI operation completed.")
        );
        if let Some(data) = &result.data {
            match serde_json::to_string_pretty(data) {
                Ok(value) => println!("{value}"),
                Err(_) => println!("(result data could not be rendered)"),
            }
        }
    } else {
        eprintln!(
            "Error: {} [{}]",
            result.message.as_deref().unwrap_or("CLI operation failed."),
            result.code.as_deref().unwrap_or("CLI_OPERATION_FAILED")
        );
    }
}

/// Parse arguments, dispatch one operation, print the result, and return the process exit code.
/// Success is 0, an operation failure is 1, and argument/provider setup failure is 2.
pub fn run_program<I, T>(argv: I, handlers: &dyn MajikLicenseCliHandlers) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let matches = match command().try_get_matches_from(argv) {
        Ok(matches) => matches,
        Err(error) => {
            let exit_code = if error.use_stderr() { 2 } else { 0 };
            let _ = error.print();
            return exit_code;
        }
    };
    let json_output = matches
        .subcommand()
        .map(|(_, sub)| {
            if let Some((_, nested)) = sub.subcommand() {
                nested.get_flag("json")
            } else {
                sub.get_flag("json")
            }
        })
        .unwrap_or(false);

    let result = dispatch(&matches, handlers)
        .unwrap_or_else(|error| CliResult::failure("operation", error.code, error.message));
    print_result(&result, json_output);
    i32::from(!result.ok)
}

/// Production CLI entrypoint used by the optional mjklic binary.
pub fn main() -> i32 {
    if std::env::args_os()
        .skip(1)
        .any(|argument| argument == OsString::from(PROVIDER_ARGUMENT))
    {
        return match serve_cli_provider_stdio(&DefaultCliHandlers) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("Provider error: {} [{}]", error.message, error.code);
                2
            }
        };
    }
    let handlers = match load_cli_handlers(None) {
        Ok(handlers) => handlers,
        Err(error) => {
            eprintln!("Error: {} [{}]", error.message, error.code);
            return 2;
        }
    };
    run_program(std::env::args_os(), handlers.as_ref())
}
