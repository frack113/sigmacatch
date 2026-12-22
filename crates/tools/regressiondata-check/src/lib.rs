// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Cross-platform regression validation tool.
//!
//! Loads Sigma rules and regression data, replays each stored event through
//! the detection engine, and reports whether the expected rule still matches.
//! Works on both Linux and Windows — no platform-specific collectors required.
//!
//! The default output is shaped for a log or a CI: one `[i/n]` line per
//! `info.yml` entry as it completes, then a compact summary. `--json` replaces
//! the console output with one JSON payload. The tool is read-only: it reports
//! every finding, it never rewrites a rule, an `info.yml` or a sample —
//! formatting problems are failures to fix in the data, not something the run
//! repairs.
//!
//! # Example
//!
//! ```bash
//! # Validate all regression data in a SigmaHQ clone
//! regressiondata-check --path ./sigma
//!
//! # The same run as one JSON payload
//! regressiondata-check --path ./sigma --json
//!
//! # Skip invalid entries (e.g., experimental rules with no test data)
//! regressiondata-check --path ./sigma --ignore
//!
//! # In a GitHub Actions step: annotations plus a step summary
//! regressiondata-check --path . --github
//! ```

mod args;
mod entry;
mod report;
mod sample;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use rayon::prelude::*;
use serde_json::Value as JsonValue;
use sigmacatch_core::config::Config;
use sigmacatch_core::regression::logtype::SIGMA_SPEC_TYPES;
use sigmacatch_core::rule::SigmahqRules;
use sigmacatch_detection::DetectionEngine;
use sigmacatch_output_regression::SigmahqRegression;
use uuid::Uuid;

use crate::args::{HELP, VERSION};
use crate::entry::{check_entry, out_of_spec_types, validate_references};
use crate::report::{
    CheckFail, EntryResult, RunSummary, display_path, entry_status, escape_data, github_annotation,
    step_summary,
};

/// Run the checker on `args` (the process argv, program name first).
///
/// Prints the report and returns the process exit code: 1 when a check fails
/// or `--path` has no usable value, 2 on any other usage error (an unknown
/// flag, `--json` with `--github`), 0 when every check passed (or after
/// `--help` / `--version`). Errors loading the rules or the regression data
/// are returned as `Err`; the binary exits on both.
pub fn run(args: Vec<String>) -> anyhow::Result<std::process::ExitCode> {
    let mut json_output = false;
    let mut github_output = false;
    let mut ignore_invalid = false;
    let mut sigma_path = PathBuf::from("./sigma");
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_output = true,
            "--github" => github_output = true,
            "--ignore" => ignore_invalid = true,
            "--path" => {
                if i + 1 >= args.len() {
                    eprintln!("Missing value for --path\n\n{HELP}");
                    return Ok(std::process::ExitCode::from(1));
                }
                i += 1;
                let value = args[i].as_str();
                if value.is_empty() || value.starts_with('-') {
                    eprintln!("Invalid value for --path: expected a directory path\n\n{HELP}");
                    return Ok(std::process::ExitCode::from(1));
                }
                sigma_path = PathBuf::from(value);
            }
            "--help" | "-h" => {
                println!("{HELP}");
                return Ok(std::process::ExitCode::SUCCESS);
            }
            "--version" | "-V" => {
                println!("regressiondata-check {VERSION}");
                return Ok(std::process::ExitCode::SUCCESS);
            }
            other => {
                eprintln!("Unknown argument: {other}\n\n{HELP}");
                return Ok(std::process::ExitCode::from(2));
            }
        }
        i += 1;
    }
    // Annotations are workflow commands on stdout, which `--json` reserves
    // for the payload alone.
    if json_output && github_output {
        eprintln!("--json and --github cannot be combined\n\n{HELP}");
        return Ok(std::process::ExitCode::from(2));
    }

    // Correlations are loaded for replay; the checker has no capture limits
    // (it reads the whole sample at once).
    let rules = SigmahqRules::new_from_path_with_correlations(
        &sigma_path,
        sigmacatch_core::rule::CorrelationLoadConfig {
            enabled: true,
            max_timespan_secs: u64::MAX,
            event_count_max: usize::MAX,
        },
    )?;

    // A rule that fails to parse never enters the set, so its regression entry
    // would be reported as a missing rule rather than a real mismatch. Refuse
    // to validate instead, so the skip is never mistaken for coverage.
    if rules.stats().rules_parse_failed > 0 {
        anyhow::bail!(
            "{} rule file(s) failed to parse and were skipped, so their regression \
             data cannot be validated. Fix the parse errors reported above first.",
            rules.stats().rules_parse_failed
        );
    }

    let regression = SigmahqRegression::new_from_path(&sigma_path.join("regression_data"))?;
    if regression.is_empty() {
        let msg = "No regression entries found — nothing to validate";
        eprintln!("{msg}");
        // An empty corpus is a failure in every mode: a CI pointed at the
        // wrong directory must never pass.
        if json_output {
            let output = serde_json::json!({
                "version": VERSION,
                "error": msg,
                "total": 0,
                "passed": 0,
                "failed_count": 0,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&output)
                    .expect("serde_json Value serialization is infallible")
            );
        }
        if github_output {
            println!(
                "::error title=regressiondata-check::{}",
                escape_data(&format!(
                    "{msg} in {}",
                    display_path(&sigma_path.join("regression_data"))
                ))
            );
        }
        return Ok(std::process::ExitCode::from(1));
    }

    // SigmaHQ/sigma#6471 replaced the rule-side `regression_tests_path` with
    // id references: every `rules[].id` in an `info.yml` must resolve to a
    // loaded rule. The reverse direction (which rules no entry tests) is a
    // coverage audit, out of scope here — this tool validates the entries
    // that exist, it does not hunt for the ones missing.
    let references = validate_references(&rules, &regression);
    let missing_rule = references.missing_rule.len();

    // Upstream SigmaHQ ships rules with non-v4 ids; we generate v4, so this
    // only warns and never fails.
    let mut warnings: Vec<String> = Vec::new();
    for entry in regression.entries() {
        if entry.rule_id.get_version_num() != 4 {
            let msg = format!(
                "{} rule id {} is not a UUID v4 (version {})",
                entry.rule_name,
                entry.rule_id,
                entry.rule_id.get_version_num()
            );
            eprintln!("[WARN] {msg}");
            warnings.push(msg);
        }
    }

    // Report the spec gap, never fail on it: sigmacatch-only `type` values are
    // valid here even though the upstream runner skips them.
    for (declared, count) in out_of_spec_types(&regression) {
        let msg = format!(
            "{count} test(s) declare type '{declared}', a sigmacatch extension outside the \
             SigmaHQ regression spec ({}); the upstream runner skips them",
            SIGMA_SPEC_TYPES.join("/")
        );
        eprintln!("[WARN] {msg}");
        warnings.push(msg);
    }

    // A self-contained root (sigmacatch's `tests/sigma-rules`) carries the
    // `config.yaml` it was captured with: its `placeholders:` resolve the
    // `|expand` rules the way the collector did. SigmaHQ has none.
    let config_path = sigma_path.join("config.yaml");
    let placeholders = if config_path.is_file() {
        let placeholders = Config::load_placeholders(&config_path)
            .map_err(|e| anyhow::anyhow!("{}: {e}", display_path(&config_path)))?;
        if !placeholders.is_empty() {
            eprintln!(
                "[INFO] {} placeholder variable(s) from {}",
                placeholders.len(),
                display_path(&config_path)
            );
        }
        placeholders.into_inner()
    } else {
        BTreeMap::new()
    };
    let (engine, failed_rules) =
        DetectionEngine::new_lenient_with_placeholders(&rules, &placeholders)?;

    if !failed_rules.is_empty() {
        let msg = format!(
            "{} rule(s) failed to compile (lenient mode): {:?}",
            failed_rules.len(),
            failed_rules.iter().map(|(i, _)| *i).collect::<Vec<_>>()
        );
        eprintln!("[WARN] {msg}");
        warnings.push(msg);
    }

    let mut total = 0usize;
    let mut passed = 0usize;
    let mut skipped = 0usize;
    // A dangling reference counts as a failure: an entry naming no loaded rule
    // can never be attributed, which is exactly what upstream CI rejects.
    let mut failed: Vec<CheckFail> = Vec::new();
    // The `info.yml` behind each entry of `failed`, index for index.
    let mut failed_files: Vec<Option<String>> = Vec::new();
    let reference_failures = references.missing_rule.len();
    failed.extend(references.missing_rule);
    failed_files.extend(
        references
            .missing_rule_files
            .iter()
            .map(|p| Some(display_path(p))),
    );
    let mut ignored = 0usize;

    // Ids the replay can attribute a hit to. A rule named by an entry but
    // absent from the set is reported once, by `validate_references`.
    let mut loaded: HashSet<Uuid> = rules
        .iter()
        .filter_map(|rule| rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()))
        .collect();
    let correlation_ids: HashSet<Uuid> = rules
        .correlations()
        .iter()
        .filter_map(|c| c.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()))
        .collect();
    loaded.extend(correlation_ids.iter().copied());

    let n_entries = regression.len();
    // The `[i/n]` counter and the stdout lock inside `println!` make the stream
    // safe from parallel closures; entries themselves stay in index order
    // (rayon's indexed par-iter collects ordered).
    let progress = AtomicUsize::new(0);
    let results: Vec<(usize, EntryResult)> = (0..n_entries)
        .into_par_iter()
        .map(|idx| {
            let r = check_entry(
                idx,
                &regression,
                &rules,
                &engine,
                &loaded,
                &correlation_ids,
                ignore_invalid,
            );
            let n = progress.fetch_add(1, Ordering::SeqCst) + 1;
            let name = regression
                .get_entry(idx)
                .map(|e| e.rule_name.clone())
                .unwrap_or_else(|| format!("entry {idx}"));
            // `--json` replaces the console stream: the payload on stdout is
            // the only console output, so a consumer piping stdout into `jq`
            // must never see the `[i/n]` lines mixed in.
            if !json_output {
                let status = entry_status(&r);
                let line = match r.failed.first() {
                    Some(fail) => format!("[{n}/{n_entries}] {status} {name} — {}", fail.error),
                    None => format!("[{n}/{n_entries}] {status} {name}"),
                };
                println!("{line}");
            }
            (idx, r)
        })
        .collect();

    for (idx, r) in results {
        total += r.total;
        passed += r.passed;
        skipped += r.skipped;
        ignored += r.ignored;
        let file = regression.get_info_path(idx).map(display_path);
        failed_files.extend(std::iter::repeat_n(file, r.failed.len()));
        failed.extend(r.failed);
    }

    // Reference failures are checks too: they belong in `total`, so that
    // `total == passed + failed_count + skipped` holds for one payload.
    total += reference_failures;

    // `total` already counts every skipped check (`total == passed + failed +
    // skipped`), so the denominator is the evaluated checks only — adding
    // `skipped` a second time would understate the rate whenever one is.
    let evaluated = total - skipped;
    let pass_rate = if evaluated > 0 {
        (passed as f64 / evaluated as f64) * 100.0
    } else {
        0.0
    };

    if json_output {
        let failed_json: Vec<JsonValue> = failed
            .iter()
            .zip(&failed_files)
            .map(|(f, file)| {
                serde_json::json!({
                    "rule_name": f.rule_name,
                    "error": f.error,
                    "file": file,
                })
            })
            .collect();
        let output = serde_json::json!({
            "version": VERSION,
            "total": total,
            "passed": passed,
            "skipped": skipped,
            "ignored": ignored,
            "missing_rule": missing_rule,
            "failed_count": failed.len(),
            "pass_rate": pass_rate,
            "failed": failed_json,
            "warning_count": warnings.len(),
            "warnings": warnings,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&output)
                .expect("serde_json Value serialization is infallible")
        );
    } else {
        println!("\n{}", "=".repeat(60));
        println!(
            "  {} passed, {} failed, {} ignored, {} skipped — pass rate {:.1}%",
            passed,
            failed.len(),
            ignored,
            skipped,
            pass_rate
        );
        if !warnings.is_empty() {
            println!("  Warnings:        {}", warnings.len());
        }
        println!("{}", "=".repeat(60));
        if !failed.is_empty() {
            println!("\nFailed rules:");
            for f in &failed {
                println!("  FAIL {} — {}", f.rule_name, f.error);
            }
        }
    }

    if github_output {
        for (f, file) in failed.iter().zip(&failed_files) {
            println!("{}", github_annotation(f, file.as_deref()));
        }
        let summary = RunSummary {
            passed,
            failed: &failed,
            failed_files: &failed_files,
            ignored,
            skipped,
            warnings: warnings.len(),
            pass_rate,
        };
        if let Some(target) = std::env::var_os("GITHUB_STEP_SUMMARY").filter(|v| !v.is_empty()) {
            use std::io::Write;
            let written = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&target)
                .and_then(|mut f| f.write_all(step_summary(&summary).as_bytes()));
            if let Err(e) = written {
                eprintln!("[WARN] cannot write the step summary: {e}");
            }
        }
    }

    if !failed.is_empty() {
        return Ok(std::process::ExitCode::from(1));
    }

    Ok(std::process::ExitCode::SUCCESS)
}
