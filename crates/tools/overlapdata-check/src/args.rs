// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Command-line parsing, help and version.

use std::path::PathBuf;
use std::process::ExitCode;

use uuid::Uuid;

/// The version a run reports, so a CI log names the checker it ran.
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

pub(crate) const HELP: &str = "overlapdata-check — report which corpus rules also match a proposed Sigma rule or a regression data sample\n\
    \n\
    Usage: overlapdata-check (--rule <FILE> | --rule-id <UUID> | --all-entries) [OPTIONS]\n\
    \n\
    Targets (exactly one):\n\
      --rule <FILE>             Proposed Sigma rule file\n\
      --rule-id <UUID>          Rule id resolved against the corpus rules\n\
      --all-entries             For every regression_data entry, list the corpus rules that match it\n\
    \n\
    Options:\n\
      --regression-data <PATH>  Regression entry (info.yml or its directory) carrying\n\
                                the proposed rule's sample; optional — without it the\n\
                                rule is still replayed against the corpus samples\n\
      --corpus <DIR>            Sigma repository root (default: ./sigma)\n\
      --format <FORMAT>         markdown (default) or json\n\
      --max-events <N>          Events replayed per regression_data entry (default: 1000)\n\
      --version, -V             Print the version and exit\n\
      --help, -h                Print this help and exit\n\
    \n\
    Notes:\n\
      The output is evidence, never a verdict: every hit carries the rule id, title,\n\
      level, logsource, coverage (events matched / events replayed) and the fields\n\
      that fired. A person decides whether an overlap is intended.\n\
      Exit 0 when the run completes, 1 on an unreadable input or an empty corpus,\n\
      2 on a usage error.";

/// Output format selected on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Markdown,
    Json,
}

/// What the run checks: one proposed rule, or every corpus regression entry.
#[derive(Debug, Clone)]
pub(crate) enum Target {
    /// A proposed rule file.
    RuleFile(PathBuf),
    /// A corpus rule resolved by id.
    RuleId(Uuid),
    /// Every regression_data entry against the whole corpus.
    AllEntries,
}

/// A parsed command line that asks for a run.
#[derive(Debug, Clone)]
pub(crate) struct Options {
    pub(crate) target: Target,
    pub(crate) regression_data: Option<PathBuf>,
    pub(crate) corpus: PathBuf,
    pub(crate) format: Format,
    pub(crate) max_events: usize,
}

/// What parsing produced: a run to perform, or an early exit (`--help`,
/// `--version`, a usage error).
pub(crate) enum Parsed {
    Run(Options),
    Exit(ExitCode),
}

/// Read the value that follows an option, refusing a missing, empty or
/// flag-like value.
fn take_value<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Option<&'a str> {
    if *i + 1 >= args.len() {
        eprintln!("Missing value for {flag}\n\n{HELP}");
        return None;
    }
    *i += 1;
    let value = args[*i].as_str();
    if value.is_empty() || value.starts_with('-') {
        eprintln!("Invalid value for {flag}: expected a non-empty value\n\n{HELP}");
        return None;
    }
    Some(value)
}

/// Parse the process argv (program name first).
pub(crate) fn parse(args: &[String]) -> Parsed {
    let mut rule: Option<PathBuf> = None;
    let mut rule_id: Option<Uuid> = None;
    let mut all_entries = false;
    let mut regression_data: Option<PathBuf> = None;
    let mut corpus = PathBuf::from("./sigma");
    let mut format = Format::Markdown;
    let mut max_events = 1000usize;

    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--rule" => {
                let Some(value) = take_value(args, &mut i, flag) else {
                    return Parsed::Exit(ExitCode::from(2));
                };
                rule = Some(PathBuf::from(value));
            }
            "--rule-id" => {
                let Some(value) = take_value(args, &mut i, flag) else {
                    return Parsed::Exit(ExitCode::from(2));
                };
                match Uuid::parse_str(value) {
                    Ok(id) => rule_id = Some(id),
                    Err(_) => {
                        eprintln!(
                            "Invalid value for --rule-id: {value} (expected a UUID)\n\n{HELP}"
                        );
                        return Parsed::Exit(ExitCode::from(2));
                    }
                }
            }
            "--all-entries" => all_entries = true,
            "--regression-data" => {
                let Some(value) = take_value(args, &mut i, flag) else {
                    return Parsed::Exit(ExitCode::from(2));
                };
                regression_data = Some(PathBuf::from(value));
            }
            "--corpus" => {
                let Some(value) = take_value(args, &mut i, flag) else {
                    return Parsed::Exit(ExitCode::from(2));
                };
                corpus = PathBuf::from(value);
            }
            "--format" => {
                let Some(value) = take_value(args, &mut i, flag) else {
                    return Parsed::Exit(ExitCode::from(2));
                };
                match value {
                    "markdown" => format = Format::Markdown,
                    "json" => format = Format::Json,
                    other => {
                        eprintln!(
                            "Invalid value for --format: {other} (expected markdown or json)\n\n{HELP}"
                        );
                        return Parsed::Exit(ExitCode::from(2));
                    }
                }
            }
            "--max-events" => {
                let Some(value) = take_value(args, &mut i, flag) else {
                    return Parsed::Exit(ExitCode::from(2));
                };
                match value.parse::<usize>() {
                    Ok(n) if n >= 1 => max_events = n,
                    _ => {
                        eprintln!(
                            "Invalid value for --max-events: {value} (expected a positive integer)\n\n{HELP}"
                        );
                        return Parsed::Exit(ExitCode::from(2));
                    }
                }
            }
            "--help" | "-h" => {
                println!("{HELP}");
                return Parsed::Exit(ExitCode::SUCCESS);
            }
            "--version" | "-V" => {
                println!("overlapdata-check {VERSION}");
                return Parsed::Exit(ExitCode::SUCCESS);
            }
            other => {
                eprintln!("Unknown argument: {other}\n\n{HELP}");
                return Parsed::Exit(ExitCode::from(2));
            }
        }
        i += 1;
    }

    let target = match (rule, rule_id, all_entries) {
        (Some(rule), None, false) => Target::RuleFile(rule),
        (None, Some(id), false) => Target::RuleId(id),
        (None, None, true) => Target::AllEntries,
        (None, None, false) => {
            eprintln!("Missing target: --rule <FILE>, --rule-id <UUID> or --all-entries\n\n{HELP}");
            return Parsed::Exit(ExitCode::from(2));
        }
        _ => {
            eprintln!("--rule, --rule-id and --all-entries are mutually exclusive\n\n{HELP}");
            return Parsed::Exit(ExitCode::from(2));
        }
    };
    if matches!(target, Target::AllEntries) && regression_data.is_some() {
        eprintln!("--all-entries does not take --regression-data\n\n{HELP}");
        return Parsed::Exit(ExitCode::from(2));
    }

    Parsed::Run(Options {
        target,
        regression_data,
        corpus,
        format,
        max_events,
    })
}
