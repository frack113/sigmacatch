// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Cross-platform regression validation tool.
//!
//! Loads Sigma rules and regression data, replays each stored event through
//! the detection engine, and reports whether the expected rule still matches.
//! Works on both Linux and Windows — no platform-specific collectors required.
//!
//! # Example
//!
//! ```bash
//! # Validate all regression data in a SigmaHQ clone
//! regressiondata-check --path ./sigma --json
//!
//! # Normalize trailing newlines and YAML indentation
//! regressiondata-check --path ./sigma --lint
//!
//! # Skip invalid entries (e.g., experimental rules with no test data)
//! regressiondata-check --path ./sigma --ignore
//! ```

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use rayon::prelude::*;
use serde::Serialize;
use serde_json::Value as JsonValue;
use sigma_regression::indent::{canonical_indent, yaml_lines};
use sigma_regression::info::write_canonical_indent;
use sigmacatch::regression::DataFormat;
use sigmacatch::regression::SigmahqRegression;
use sigmacatch::regression::info::InfoYml;
use sigmacatch::regression::logtype::{LogType, SIGMA_SPEC_TYPES, is_sigma_spec_type};
use sigmacatch::rule::{SigmahqRules, Status};
use sigmacatch::types::{Alert, Event};
use sigmacatch_detection::DetectionEngine;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
struct CheckFail {
    rule_name: String,
    error: String,
}

const HELP: &str = "regressiondata-check — validate regression data against loaded rules\n\
    \n\
    Usage: regressiondata-check [OPTIONS]\n\
    \n\
    Options:\n\
      --json        Output results as JSON\n\
      --ignore      Skip invalid entries without counting them\n\
      --lint        Normalize JSON trailing newlines and info.yml indentation; exits 0\n\
      --ignore-validation  Report an uncovered test/stable rule as a warning instead of a failure\n\
      --ci          CI mode: stream one [i/n] line per entry, then a compact summary\n\
      --ci-jsonl <FILE>  Write a JSONL report (one object per entry + a final summary object);\n\
                    requires --ci\n\
      --path <DIR>  Root of the sigma repository (default: ./sigma)\n\
      --help, -h    Print this help and exit\n\
    \n\
    Notes:\n\
      JSON/NDJSON data and auxiliary .json files accept one document or one object per line.";

/// Counters and output of one regression entry, so entries can be evaluated in
/// parallel and still be reported in index order.
#[derive(Default)]
struct EntryResult {
    total: usize,
    passed: usize,
    skipped: usize,
    ignored: usize,
    dropped_audit_lines: usize,
    failed: Vec<CheckFail>,
    /// Console lines for this entry (text mode only).
    lines: Vec<String>,
}

/// Queue one console line on an [`EntryResult`].
macro_rules! out {
    ($r:ident, $($arg:tt)*) => {
        $r.lines.push(format!($($arg)*))
    };
}

/// One entry's result in the `--ci-jsonl` report: `kind: "entry"`, one line
/// per `info.yml`, emitted in entry order.
#[derive(Serialize)]
struct CiEntryReport {
    kind: &'static str,
    index: usize,
    info_path: String,
    rule_name: String,
    rule_id: String,
    /// `PASS`, `FAIL`, `IGNORE` or `SKIP` — the same tags the `[i/n]` lines use.
    status: &'static str,
    total: usize,
    passed: usize,
    ignored: usize,
    skipped: usize,
    /// Failure messages; absent when the entry passed or was ignored.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<String>,
}

/// The JSONL report's last line: `kind: "summary"`, the whole run's totals.
#[derive(Serialize)]
struct CiSummaryReport {
    kind: &'static str,
    total: usize,
    passed: usize,
    failed_count: usize,
    ignored: usize,
    skipped: usize,
    pass_rate: f64,
    failed: Vec<CheckFail>,
    warning_count: usize,
    warnings: Vec<String>,
}

/// The tag one entry's result carries: a failure outranks everything, then a
/// real pass, then an ignored entry, then a fully skipped one.
fn entry_status(r: &EntryResult) -> &'static str {
    if !r.failed.is_empty() {
        "FAIL"
    } else if r.passed > 0 {
        "PASS"
    } else if r.ignored > 0 {
        "IGNORE"
    } else {
        "SKIP"
    }
}

/// Validate one regression entry against the engine. Pure with respect to
/// shared state: nothing is printed, the caller reports the result.
fn check_entry(
    idx: usize,
    regression: &SigmahqRegression,
    engine: &DetectionEngine,
    loaded: &HashSet<Uuid>,
    json_output: bool,
    ignore_invalid: bool,
) -> EntryResult {
    let mut r = EntryResult::default();
    let entry = match regression.get_entry(idx) {
        Some(e) => e,
        None => {
            if ignore_invalid {
                r.ignored += 1;
                if !json_output {
                    out!(r, "[IGNORE] No entry");
                }
            } else {
                r.total += 1;
                if !json_output {
                    out!(r, "[FAIL] No entry");
                }
            }
            return r;
        }
    };

    // Validate auxiliary JSON files for every declared rule: must exist
    // (if any), be valid JSON, and end with exactly one \n.
    let mut json_err = None;
    if let Some(info) = regression.get_info(idx) {
        for m in &info.rules {
            if let Some(err) = validate_json_auxiliary(idx, &m.id, regression) {
                json_err = Some(err);
                break;
            }
        }
    }
    if let Some(json_err) = json_err {
        r.total += 1;
        r.failed.push(CheckFail {
            rule_name: entry.rule_name.clone(),
            error: json_err,
        });
        if !json_output {
            out!(r, "[FAIL] JSON — {}", entry.rule_name);
        }
        return r;
    }

    // Validate info.yml indentation matches SigmaHQ 4-space style.
    if let Some(indent_err) = validate_yaml_indentation(idx, regression) {
        r.total += 1;
        r.failed.push(CheckFail {
            rule_name: entry.rule_name.clone(),
            error: indent_err,
        });
        if !json_output {
            out!(r, "[FAIL] YAML indentation — {}", entry.rule_name);
        }
        return r;
    }

    // Detect info.yml with empty/commented test_cases section.
    if regression
        .get_info(idx)
        .is_some_and(|i| i.test_cases.is_empty())
    {
        let msg = "invalid info.yml — empty or missing test_cases";
        if ignore_invalid {
            r.ignored += 1;
            if !json_output {
                out!(r, "[IGNORE] {msg} — {}", entry.rule_name);
            }
        } else {
            r.total += 1;
            r.failed.push(CheckFail {
                rule_name: entry.rule_name.clone(),
                error: msg.to_string(),
            });
            if !json_output {
                out!(r, "[FAIL] {msg} — {}", entry.rule_name);
            }
        }
        return r;
    }

    let Some(info) = regression.get_info(idx) else {
        r.total += 1;
        r.failed.push(CheckFail {
            rule_name: entry.rule_name.clone(),
            error: "no parsed info.yml".to_string(),
        });
        if !json_output {
            out!(r, "[FAIL] no parsed info.yml — {}", entry.rule_name);
        }
        return r;
    };
    let Some(info_dir) = regression.get_info_path(idx).and_then(Path::parent) else {
        r.total += 1;
        r.failed.push(CheckFail {
            rule_name: entry.rule_name.clone(),
            error: "info.yml has no parent directory".to_string(),
        });
        if !json_output {
            out!(r, "[FAIL] info.yml has no parent directory");
        }
        return r;
    };

    // Every declared sample must resolve — not only the first one, which is
    // the only entry `RegressionEntry` carries.
    let errs = validate_declared_tests(info, info_dir);
    if !errs.is_empty() {
        let msg = errs.join("; ");
        if ignore_invalid {
            r.ignored += 1;
            if !json_output {
                out!(r, "[IGNORE] {msg} — {}", entry.rule_name);
            }
        } else {
            r.total += 1;
            r.failed.push(CheckFail {
                rule_name: entry.rule_name.clone(),
                error: msg.clone(),
            });
            if !json_output {
                out!(r, "[FAIL] {msg} — {}", entry.rule_name);
            }
        }
        return r;
    }

    // Replay every test case against every rule the document names: upstream
    // runs the cross-product, and one sample may be shared by several rules.
    for (case_idx, case) in info.test_cases.iter().enumerate() {
        let label = if case.name.is_empty() {
            format!("test[{case_idx}]")
        } else {
            format!("test[{case_idx}] {}", case.name)
        };

        // `validate_declared_tests` resolved every path above, so a failure
        // here can only be a race with the filesystem.
        let Some(data_path) = sigmacatch::regression::resolve_declared_path(info_dir, &case.path)
        else {
            r.total += 1;
            r.failed.push(CheckFail {
                rule_name: entry.rule_name.clone(),
                error: format!("{label}: path not found: {}", case.path),
            });
            if !json_output {
                out!(r, "[FAIL] {label}: path not found: {}", case.path);
            }
            continue;
        };

        let logtype = resolve_case_logtype(&case.test_type, &data_path, entry.logtype);

        // Cheap structural check before the file is read whole: EVTX header,
        // UTF-8 text, JSON prefix, and the 64 MiB bound. A broken or oversized
        // sample is rejected here instead of after `std::fs::read`.
        if let Some(problem) = structural_problem(&data_path, logtype) {
            r.total += 1;
            r.failed.push(CheckFail {
                rule_name: entry.rule_name.clone(),
                error: format!("{label}: {problem}"),
            });
            if !json_output {
                out!(r, "[FAIL] {label}: {problem}");
            }
            continue;
        }

        // A JSON sample is held to the same layout as the auxiliary export.
        if matches!(logtype, LogType::Json)
            && let Some(err) = validate_json_file(&data_path)
        {
            r.total += 1;
            r.failed.push(CheckFail {
                rule_name: entry.rule_name.clone(),
                error: format!("{label}: {err}"),
            });
            if !json_output {
                out!(r, "[FAIL] {label}: {err}");
            }
            continue;
        }

        let raw = match std::fs::read(&data_path) {
            Ok(raw) => raw,
            Err(e) => {
                r.total += 1;
                r.failed.push(CheckFail {
                    rule_name: entry.rule_name.clone(),
                    error: format!("{label}: cannot read {}: {e}", data_path.display()),
                });
                if !json_output {
                    out!(r, "[FAIL] {label}: cannot read {}", data_path.display());
                }
                continue;
            }
        };

        let (events, dropped) = match logtype {
            LogType::Evtx => match sigmacatch::evtx_reader::parse_evtx_bytes(&raw) {
                Ok(events) => (events, 0),
                Err(e) => {
                    r.total += 1;
                    r.failed.push(CheckFail {
                        rule_name: entry.rule_name.clone(),
                        error: format!("{label}: EVTX parse error: {e}"),
                    });
                    if !json_output {
                        out!(r, "[FAIL] {label}: EVTX parse error: {e}");
                    }
                    continue;
                }
            },
            LogType::Log => parse_auditd_lines(&raw),
            LogType::Json => (parse_json_events(&raw, &case.provider), 0),
            LogType::Raw => {
                r.skipped += 1;
                r.total += 1;
                if !json_output {
                    out!(r, "[SKIP] {label}: raw logtype — skipped");
                }
                continue;
            }
        };
        r.dropped_audit_lines += dropped;

        if events.is_empty() {
            let msg = format!("{label}: EMPTY — no events produced from {}", case.path);
            if ignore_invalid {
                r.ignored += 1;
                if !json_output {
                    out!(r, "[IGNORE] {msg}");
                }
            } else {
                r.total += 1;
                r.failed.push(CheckFail {
                    rule_name: entry.rule_name.clone(),
                    error: msg.clone(),
                });
                if !json_output {
                    out!(r, "[FAIL] {msg}");
                }
            }
            continue;
        }

        let alerts = engine.evaluate(&events);
        for rule in &info.rules {
            if !loaded.contains(&rule.id) {
                // `validate_references` already failed this id; replaying it
                // would report one defect twice.
                continue;
            }
            r.total += 1;
            let hits = alerts.iter().filter(|a| a.rule_id == rule.id).count();
            // An omitted `match_count` means "at least one match"; a declared
            // one must be exact — any divergence fails, as upstream does.
            let expected = case.match_count;
            if expected.map_or(hits > 0, |n| hits == n) {
                r.passed += 1;
                if !json_output {
                    out!(
                        r,
                        "[PASS] {hits} alert(s), rule {} matched — {label}",
                        rule.id
                    );
                }
                continue;
            }
            let error = if hits == 0 {
                let others = matched_ids(&alerts);
                let others = if others.is_empty() {
                    String::new()
                } else {
                    format!(" (matched: {others})")
                };
                format!(
                    "{label}: RULE NOT MATCHED — expected '{}', {} alert(s) produced{others}",
                    rule.id,
                    alerts.len()
                )
            } else {
                format!(
                    "{label}: MATCH COUNT MISMATCH — expected {} hit(s), got {hits}",
                    expected.unwrap_or(1)
                )
            };
            if !json_output {
                out!(r, "[FAIL] {error} — {}", entry.rule_name);
            }
            r.failed.push(CheckFail {
                rule_name: entry.rule_name.clone(),
                error,
            });
        }
    }

    r
}

/// Why a sample cannot be replayed, judged without reading it whole.
///
/// `DataFormat::cheap_validate` is the writer's own bound (EVTX header, UTF-8
/// text, JSON prefix, 64 MiB) and is reused here so the validator and the writer
/// agree on what a usable sample is; an unrecognised format has no check.
fn structural_problem(path: &Path, logtype: LogType) -> Option<String> {
    let format = match logtype {
        LogType::Evtx => DataFormat::Evtx,
        LogType::Log => DataFormat::Log,
        LogType::Json => DataFormat::Json,
        LogType::Raw => return None,
    };
    (!format.cheap_validate(path)).then(|| {
        format!(
            "sample failed the {format:?} structural check (EVTX header / UTF-8 text / JSON \
             prefix, at most {} MiB): {}",
            format.max_blob_size() / 1024 / 1024,
            path.display()
        )
    })
}

/// Format of one test case: its `type` when the spelling is known, else what the
/// sample's own extension implies, else the format the entry was loaded with.
///
/// `ndjson`/`jsonl` are spec spellings for JSON, but older sigmacatch wrote
/// `ndjson` over an `.evtx` path: there the file decides. A misspelled `type`
/// on a second case must likewise be read from *its* sample, not from the first
/// case's.
fn resolve_case_logtype(declared: &str, path: &Path, fallback: LogType) -> LogType {
    let from_file = path
        .extension()
        .and_then(|ext| ext.to_str())
        .and_then(LogType::from_declared);
    match declared {
        "ndjson" | "jsonl" => from_file.unwrap_or(LogType::Json),
        other => LogType::from_declared(other)
            .or(from_file)
            .unwrap_or(fallback),
    }
}

/// Comma-separated ids of the rules the batch matched, for failure reports.
fn matched_ids(alerts: &[Alert]) -> String {
    let ids: HashSet<Uuid> = alerts.iter().map(|a| a.rule_id).collect();
    let mut ids: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
    ids.sort();
    ids.join(", ")
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new("warn,regressiondata_check=info")
            }),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();

    let mut json_output = false;
    let mut ignore_invalid = false;
    let mut ignore_validation = false;
    let mut lint = false;
    let mut ci = false;
    let mut ci_jsonl: Option<PathBuf> = None;
    let mut sigma_path = PathBuf::from("./sigma");
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_output = true,
            "--ignore" => ignore_invalid = true,
            // Same flag, same meaning as the upstream runner's: its own CI
            // passes it, because a real checkout has uncovered test/stable rules.
            "--ignore-validation" => ignore_validation = true,
            "--lint" => lint = true,
            "--ci" => ci = true,
            "--ci-jsonl" => {
                if i + 1 >= args.len() {
                    eprintln!("Missing value for --ci-jsonl\n\n{HELP}");
                    std::process::exit(1);
                }
                i += 1;
                let value = args[i].as_str();
                if value.is_empty() || value.starts_with('-') {
                    eprintln!("Invalid value for --ci-jsonl: expected a file path\n\n{HELP}");
                    std::process::exit(1);
                }
                ci_jsonl = Some(PathBuf::from(value));
            }
            "--path" => {
                if i + 1 >= args.len() {
                    eprintln!("Missing value for --path\n\n{HELP}");
                    std::process::exit(1);
                }
                i += 1;
                let value = args[i].as_str();
                if value.is_empty() || value.starts_with('-') {
                    eprintln!("Invalid value for --path: expected a directory path\n\n{HELP}");
                    std::process::exit(1);
                }
                sigma_path = PathBuf::from(value);
            }
            "--help" | "-h" => {
                println!("{HELP}");
                return Ok(());
            }
            "--fix" => {
                // The old name. Succeeding silently would leave a CI step that
                // normalizes nothing; the rename is a hard error.
                eprintln!("--fix was renamed --lint — nothing was written\n\n{HELP}");
                std::process::exit(2);
            }
            other => {
                eprintln!("Unknown argument: {other}\n\n{HELP}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if ci && json_output {
        eprintln!(
            "--ci and --json are mutually exclusive: --ci already ends with a machine-readable summary\n\n{HELP}"
        );
        std::process::exit(2);
    }
    if !ci && ci_jsonl.is_some() {
        eprintln!("--ci-jsonl requires --ci\n\n{HELP}");
        std::process::exit(2);
    }
    if lint && (ci || ci_jsonl.is_some()) {
        eprintln!("--lint normalizes files and exits; it has no CI output to report\n\n{HELP}");
        std::process::exit(2);
    }

    if lint {
        let regression = SigmahqRegression::new_from_path(&sigma_path.join("regression_data"))?;
        lint_and_normalize(&regression)?;
        return Ok(());
    }

    // In CI mode the per-entry `[i/n]` lines carry the result; the detailed
    // `[PASS]`/`[FAIL]` console lines (and the reference warnings) would only
    // duplicate them in the log.
    let quiet = json_output || ci;

    let rules = SigmahqRules::new_from_path(&sigma_path)?;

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
        eprintln!("No regression entries found — nothing to validate");
        std::process::exit(1);
    }

    // SigmaHQ/sigma#6471 replaced the rule-side `regression_tests_path` with
    // id references. Two consequences are enforced here, replacing the old
    // bidirectional path validation:
    //   direction 1 — every `rules[].id` must resolve to a loaded rule;
    //   direction 2 — every rule with status `test`/`stable` must be named by
    //                 some `info.yml`.
    let references = validate_references(&rules, &regression, quiet, ignore_validation);
    let missing_rule = references.missing_rule.len();
    let untested_rule = references.untested_rule.len();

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
            if !quiet {
                eprintln!("[WARN] {msg}");
            }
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
        if !quiet {
            eprintln!("[WARN] {msg}");
        }
        warnings.push(msg);
    }

    let (engine, failed_rules) = DetectionEngine::new_lenient(&rules)?;

    if !failed_rules.is_empty() {
        let msg = format!(
            "{} rule(s) failed to compile (lenient mode): {:?}",
            failed_rules.len(),
            failed_rules.iter().map(|(i, _)| *i).collect::<Vec<_>>()
        );
        if !quiet {
            eprintln!("[WARN] {msg}");
        }
        warnings.push(msg);
    }

    let mut total = 0usize;
    let mut passed = 0usize;
    let mut skipped = 0usize;
    // Reference failures count as failures: a rule named by no test entry, or
    // an entry naming no rule, is exactly what upstream CI rejects.
    let mut failed: Vec<CheckFail> = Vec::new();
    let missing_rule_failures = references.missing_rule.len();
    let reference_failures = if ignore_validation {
        // Coverage is policy: a real checkout is expected to have uncovered
        // `test`/`stable` rules, which is why upstream's CI passes the same flag.
        // They are reported as warnings, not counted as checks.
        for untested in &references.untested_rule {
            warnings.push(untested.error.clone());
        }
        missing_rule_failures
    } else {
        missing_rule_failures + references.untested_rule.len()
    };
    failed.extend(references.missing_rule);
    if !ignore_validation {
        failed.extend(references.untested_rule);
    }
    let mut dropped_audit_lines = 0usize;
    let mut ignored = 0usize;

    // Ids the replay can attribute a hit to. A rule named by an entry but
    // absent from the set is reported once, by `validate_references`.
    let loaded: HashSet<Uuid> = rules
        .iter()
        .filter_map(|rule| rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()))
        .collect();

    let n_entries = regression.len();
    // The `[i/n]` counter and the stdout lock inside `println!` make the CI
    // stream safe from parallel closures; entries themselves stay in index
    // order (rayon's indexed par-iter collects ordered).
    let progress = AtomicUsize::new(0);
    let results: Vec<(usize, EntryResult)> = (0..n_entries)
        .into_par_iter()
        .map(|idx| {
            let r = check_entry(idx, &regression, &engine, &loaded, quiet, ignore_invalid);
            if ci {
                let n = progress.fetch_add(1, Ordering::SeqCst) + 1;
                let name = regression
                    .get_entry(idx)
                    .map(|e| e.rule_name.clone())
                    .unwrap_or_else(|| format!("entry {idx}"));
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

    let mut entry_reports: Vec<CiEntryReport> = Vec::new();
    for (idx, r) in results {
        if !quiet {
            for line in &r.lines {
                println!("{line}");
            }
        }
        total += r.total;
        passed += r.passed;
        skipped += r.skipped;
        ignored += r.ignored;
        dropped_audit_lines += r.dropped_audit_lines;
        if ci {
            let entry = regression.get_entry(idx);
            entry_reports.push(CiEntryReport {
                kind: "entry",
                index: idx,
                info_path: regression
                    .get_info_path(idx)
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                rule_name: entry.map(|e| e.rule_name.clone()).unwrap_or_default(),
                rule_id: entry.map(|e| e.rule_id.to_string()).unwrap_or_default(),
                status: entry_status(&r),
                total: r.total,
                passed: r.passed,
                ignored: r.ignored,
                skipped: r.skipped,
                errors: r.failed.iter().map(|f| f.error.clone()).collect(),
            });
        }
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

    // The JSONL report is written before the console summary: a failed write
    // must not leave a half-written file behind a green-looking run.
    if let Some(path) = &ci_jsonl {
        let mut report = String::new();
        for entry in &entry_reports {
            report.push_str(
                &serde_json::to_string(entry).expect("CiEntryReport serialization is infallible"),
            );
            report.push('\n');
        }
        let summary = CiSummaryReport {
            kind: "summary",
            total,
            passed,
            failed_count: failed.len(),
            ignored,
            skipped,
            pass_rate,
            failed: failed.clone(),
            warning_count: warnings.len(),
            warnings: warnings.clone(),
        };
        report.push_str(
            &serde_json::to_string(&summary).expect("CiSummaryReport serialization is infallible"),
        );
        report.push('\n');
        std::fs::write(path, report).map_err(|e| {
            anyhow::anyhow!("cannot write the JSONL report to {}: {e}", path.display())
        })?;
    }

    if json_output {
        let output = serde_json::json!({
            "total": total,
            "passed": passed,
            "skipped": skipped,
            "ignored": ignored,
            "missing_rule": missing_rule,
            "untested_rule": untested_rule,
            "failed_count": failed.len(),
            "pass_rate": pass_rate,
            "failed": failed,
            "warning_count": warnings.len(),
            "warnings": warnings,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&output)
                .expect("serde_json Value serialization is infallible")
        );
    } else if ci {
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
        if let Some(path) = &ci_jsonl {
            println!("\nJSONL report: {}", path.display());
        }
    } else {
        println!("\n{}", "=".repeat(60));
        println!("  VALIDATION SUMMARY");
        println!("{}", "=".repeat(60));
        println!("  Total checks:    {}", total);
        println!("  Passed:          {}", passed);
        println!("  Failed:          {}", failed.len());
        if missing_rule > 0 {
            println!("  Missing rules:   {}", missing_rule);
        }
        if untested_rule > 0 {
            println!("  Untested rules:  {}", untested_rule);
        }
        if ignored > 0 {
            println!("  Ignored:         {}", ignored);
        }
        if skipped > 0 {
            println!("  Skipped:         {}", skipped);
        }
        if dropped_audit_lines > 0 {
            println!("  Dropped lines:   {}", dropped_audit_lines);
        }
        if !warnings.is_empty() {
            println!("  Warnings:        {}", warnings.len());
        }
        println!("  Pass rate:       {:.1}%", pass_rate);
        println!("{}", "=".repeat(60));
        if !failed.is_empty() {
            println!("\nFailed rules:");
            for f in &failed {
                println!("  FAIL {} — {}", f.rule_name, f.error);
            }
        }
    }

    if !failed.is_empty() {
        std::process::exit(1);
    }

    Ok(())
}

/// Reference failures between rules and regression entries.
struct ReferenceValidation {
    /// `rules[].id` values no loaded rule answers to.
    missing_rule: Vec<CheckFail>,
    /// `test`/`stable` rules no `info.yml` names.
    untested_rule: Vec<CheckFail>,
}

/// Validate the id references that replaced the rule-side
/// `regression_tests_path` in SigmaHQ/sigma#6471.
///
/// An `info.yml` names the rule(s) it tests by `id`; the reverse direction is
/// the coverage requirement — a rule with status `test` or `stable` must be
/// named by some `info.yml`, which is what upstream CI enforces. Both failures
/// are hard: a broken reference is a broken guarantee, not a data-quality
/// warning.
fn validate_references(
    rules: &SigmahqRules,
    regression: &SigmahqRegression,
    json_output: bool,
    ignore_validation: bool,
) -> ReferenceValidation {
    let mut missing_rule = Vec::new();
    let mut referenced: HashSet<Uuid> = HashSet::new();

    for (info_path, info, _entry) in regression.iter_entries() {
        for rule_ref in &info.rules {
            referenced.insert(rule_ref.id);
            if rules.get(&rule_ref.id).is_some() {
                continue;
            }
            let error = format!(
                "rule {} referenced by {} is not in the loaded rule set",
                rule_ref.id,
                info_path.display()
            );
            if !json_output {
                eprintln!("[FAIL] {error}");
            }
            missing_rule.push(CheckFail {
                rule_name: rule_ref.id.to_string(),
                error,
            });
        }
    }

    let mut untested_rule = Vec::new();
    for rule in rules.iter() {
        let status = match rule.status {
            Some(Status::Test) => "test",
            Some(Status::Stable) => "stable",
            _ => continue,
        };
        let Some(id) = rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()) else {
            // A rule without a usable id cannot be referenced by id at all;
            // report it once instead of silently treating it as covered.
            let error = format!(
                "rule '{}' has status {status} but no id a test entry could reference",
                rule.title
            );
            if !json_output {
                eprintln!("[FAIL] {error}");
            }
            untested_rule.push(CheckFail {
                rule_name: rule.title.clone(),
                error,
            });
            continue;
        };
        if referenced.contains(&id) {
            continue;
        }
        let error = format!("rule {id} (status {status}) has no test entry naming it");
        if !json_output {
            let tag = if ignore_validation { "WARN" } else { "FAIL" };
            eprintln!("[{tag}] {error}");
        }
        untested_rule.push(CheckFail {
            rule_name: rule.title.clone(),
            error,
        });
    }

    ReferenceValidation {
        missing_rule,
        untested_rule,
    }
}

/// Count the declared `type` values that the SigmaHQ regression spec does not
/// accept, keyed by type.
///
/// sigmacatch records line-oriented Linux data as `log` and unprocessed Cisco
/// output as `raw`. Both are sigmacatch extensions: such entries validate and
/// replay here, but the upstream runner skips them as an unknown test type.
/// Grouping by type keeps a Linux run — hundreds of `log` entries — down to
/// one warning line instead of burying the real failures.
fn out_of_spec_types(regression: &SigmahqRegression) -> BTreeMap<&str, usize> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (_info_path, info, _entry) in regression.iter_entries() {
        for t in &info.test_cases {
            if !is_sigma_spec_type(&t.test_type) {
                *counts.entry(t.test_type.as_str()).or_default() += 1;
            }
        }
    }
    counts
}

/// Validate every declared test entry, not just the first one.
///
/// `RegressionEntry` only carries the first entry, so the upstream
/// `type: json` + `pipelines` second entry was parsed and then never looked
/// at: a `path` that does not resolve, a data file that never landed, or a
/// pipeline that is missing all passed unnoticed here, while the upstream
/// runner fails the test. Report them with an explicit message instead of
/// letting `sigma convert` fail later with an unrelated error.
///
/// Paths resolve relative to the `info.yml` directory, then to each of its
/// ancestors — the upstream runner's `get_absolute_path` walk, which is what
/// makes a sigma-root-relative `regression_data/pipelines/x.yml` work from a
/// rule directory.
fn validate_declared_tests(info: &InfoYml, info_dir: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    for (i, test) in info.test_cases.iter().enumerate() {
        let data = sigmacatch::regression::resolve_declared_path(info_dir, &test.path);
        match data {
            None => errors.push(format!("test[{i}] path not found: {}", test.path)),
            Some(ref data) if std::fs::metadata(data).is_ok_and(|m| m.len() == 0) => {
                errors.push(format!("test[{i}] data file is empty: {}", test.path));
            }
            Some(_) => {}
        }
        // A test case's `pipelines` override the document-level fallback.
        let fallback = test
            .pipelines
            .is_none()
            .then_some(&info.pipelines)
            .filter(|p| !p.is_empty());
        for (kind, files) in [
            ("pipelines", test.pipelines.as_ref().or(fallback)),
            ("filters", test.filters.as_ref()),
        ] {
            for (j, file) in files.into_iter().flatten().enumerate() {
                if sigmacatch::regression::resolve_declared_path(info_dir, file).is_none() {
                    errors.push(format!("test[{i}] {kind}[{j}] not found: {file}"));
                }
            }
        }
    }
    errors
}

fn parse_auditd_lines(raw: &[u8]) -> (Vec<Event>, usize) {
    sigmacatch_core::audit_reader::parse_auditd_lines(raw)
}

fn parse_json_events(raw: &[u8], provider: &str) -> Vec<Event> {
    // Accept one pretty-printed document and NDJSON: the stream deserializer
    // walks concatenated JSON values without depending on line boundaries.
    let values: Vec<JsonValue> = match serde_json::Deserializer::from_slice(raw)
        .into_iter::<JsonValue>()
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(values) => values,
        Err(_) => return Vec::new(),
    };
    values
        .into_iter()
        .map(|value| {
            let raw_bytes = serde_json::to_vec(&value).unwrap_or_default();
            // The declared provider wins; without one, classify the document
            // by its own System section. A bare `Event` key is not a
            // Windows/Linux discriminator: winevt JSON exports and the
            // Sysmon-for-Linux tail share that wrapper, and only the provider
            // name tells them apart.
            let doc_provider = value
                .pointer("/Event/System/Provider/#attributes/Name")
                .or_else(|| value.pointer("/Event/System/Provider/Name"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let declared: &str = if provider.is_empty() {
                &doc_provider
            } else {
                provider
            };
            let is_auditd = value.get("stamp").is_some() && value.get("fields").is_some();
            let mut event = Event::new(value.clone(), value, raw_bytes);
            if matches!(declared, "Linux-Sysmon" | "sigmacatch-ebpf") {
                event.inject_logsource_fields_for("linux", None);
            } else if declared == "auditd" || is_auditd {
                event.inject_logsource_fields_for("linux", Some("auditd"));
            } else {
                event.inject_logsource_fields();
            }
            event
        })
        .collect()
}

fn validate_json_auxiliary(
    idx: usize,
    rule_id: &Uuid,
    regression: &SigmahqRegression,
) -> Option<String> {
    let info_path = regression.get_info_path(idx)?;
    let json_path = info_path.parent()?.join(format!("{rule_id}.json"));
    if !json_path.exists() {
        return None;
    }
    validate_json_file(&json_path)
}

/// A JSON document on disk, checked the way the writer emits it: valid JSON
/// (one document or one object per line) and exactly one trailing newline.
///
/// Shared by the optional `<rule_id>.json` export and by a sample whose own
/// `type` is JSON, so a JSON data file named anything is held to the same layout
/// as the auxiliary export.
fn validate_json_file(json_path: &Path) -> Option<String> {
    let bytes = match std::fs::read(json_path) {
        Ok(b) => b,
        Err(e) => return Some(format!("cannot read {}: {e}", json_path.display())),
    };
    if bytes.is_empty() {
        return Some(format!("empty file: {}", json_path.display()));
    }
    if bytes.last() != Some(&b'\n') {
        return Some(format!(
            "missing trailing newline in {}",
            json_path.display()
        ));
    }
    if bytes.len() >= 2 && bytes[bytes.len() - 2] == b'\n' {
        return Some(format!(
            "multiple trailing newlines in {}",
            json_path.display()
        ));
    }
    // Accepts both a single JSON object and NDJSON (multiple objects).
    // `into_iter` yields one `Result` per value in the stream.
    let mut iter = serde_json::Deserializer::from_slice(&bytes).into_iter::<serde_json::Value>();
    match iter.next() {
        None => return Some(format!("empty JSON in {}", json_path.display())),
        Some(Err(e)) => return Some(format!("invalid JSON in {}: {e}", json_path.display())),
        Some(Ok(_)) => {}
    }
    for value in iter {
        if let Err(e) = value {
            return Some(format!("invalid JSON in {}: {e}", json_path.display()));
        }
    }
    None
}

fn validate_yaml_indentation(idx: usize, regression: &SigmahqRegression) -> Option<String> {
    let info_path = regression.get_info_path(idx)?.to_path_buf();
    let mut raw = match std::fs::read_to_string(&info_path) {
        Ok(s) => s,
        Err(e) => return Some(format!("cannot read {}: {e}", info_path.display())),
    };
    raw = raw
        .strip_prefix('\u{feff}')
        .map(|s| s.to_string())
        .unwrap_or(raw);

    // Re-parse from disk so the comparison is against the current file, not a
    // possibly stale in-memory copy.
    let info = match sigmacatch::regression::info::InfoYml::load(&info_path) {
        Ok(i) => i,
        Err(e) => return Some(format!("cannot parse {}: {e}", info_path.display())),
    };
    let canonical = match info.canonical_yaml() {
        Ok(c) => c,
        Err(e) => return Some(format!("cannot canonicalize {}: {e}", info_path.display())),
    };

    for (template, indent) in yaml_lines(&raw) {
        match canonical_indent(&canonical, &template) {
            Some(expected) if expected != indent => {
                return Some(format!(
                    "info.yml indentation not SigmaHQ 4-space style: {} ({:?})",
                    info_path.display(),
                    template
                ));
            }
            None => {
                return Some(format!(
                    "info.yml key not expected: {} ({:?})",
                    info_path.display(),
                    template
                ));
            }
            _ => {}
        }
    }
    None
}

/// `--lint`: normalize the formatting the validator rejects — a JSON file's
/// trailing newline and an `info.yml`'s indentation — and report every change.
///
/// It repairs what it reports (the CI round-trip gate diffs the tree against
/// the committed fixture) and exits 0; it is not a substitute for the
/// validation pass, which is what a bare run does.
///
/// A file it cannot fully place — unparsable YAML, a key the canonical document
/// does not know — is left byte-identical and reported on stderr. Rewriting a
/// document it did not understand would move content somewhere plausible and
/// call it normalization.
fn lint_and_normalize(regression: &SigmahqRegression) -> anyhow::Result<()> {
    let root = regression.path().to_path_buf();
    if !root.exists() {
        anyhow::bail!("Regression data directory not found: {}", root.display());
    }

    let mut newlines = 0usize;
    let mut total = 0usize;
    let mut yml_indents = 0usize;

    // Only touch files that belong to known regression entries; unrelated
    // .json artifacts are left alone.
    let mut dirs: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    for idx in 0..regression.len() {
        if let Some(info_path) = regression.get_info_path(idx)
            && let Some(parent) = info_path.parent()
        {
            dirs.insert(parent.to_path_buf());
        }
    }

    for dir in dirs {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("  [ERROR] Cannot read directory {}: {e}", dir.display());
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let fname = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if path.is_dir() {
                continue;
            }
            let is_json = path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
            let is_info_yml = fname.eq_ignore_ascii_case("info.yml");
            if is_json {
                total += 1;
                let bytes = match std::fs::read(&path) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("  [ERROR] Cannot read {}: {e}", path.display());
                        continue;
                    }
                };
                if bytes.is_empty() {
                    continue;
                }
                let finding = if bytes.last() != Some(&b'\n') {
                    Some("missing trailing newline")
                } else if bytes.len() >= 2 && bytes[bytes.len() - 2] == b'\n' {
                    Some("multiple trailing newlines")
                } else {
                    None
                };
                if let Some(reason) = finding {
                    match sigma_regression::normalize_trailing_newline(&path, &bytes) {
                        Ok(true) => {
                            newlines += 1;
                            println!("[LINT] {} ({reason}) — normalized", path.display());
                        }
                        Ok(false) => {}
                        Err(e) => {
                            eprintln!("  [ERROR] Cannot write {}: {e}", path.display());
                        }
                    }
                }
            } else if is_info_yml {
                let original = match std::fs::read_to_string(&path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("  [ERROR] Cannot read {}: {e}", path.display());
                        continue;
                    }
                };
                match sigmacatch::regression::info::InfoYml::load(&path) {
                    Ok(info) => match info.canonical_yaml() {
                        Ok(canonical) => {
                            match write_canonical_indent(&path, &original, &canonical) {
                                Ok(true) => {
                                    yml_indents += 1;
                                    println!(
                                        "[LINT] {} (indentation) — normalized",
                                        path.display()
                                    );
                                }
                                Ok(false) => {}
                                Err(e) => {
                                    eprintln!("  [ERROR] Cannot write {}: {e}", path.display());
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("  [ERROR] Cannot canonicalize {}: {e}", path.display());
                        }
                    },
                    Err(e) => {
                        eprintln!("  [ERROR] Cannot parse {}: {e}", path.display());
                    }
                }
            }
        }
    }

    println!(
        "\nScanned {total} JSON file(s), normalized {newlines} newline(s) and {yml_indents} info.yml indentation(s)."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigmacatch::regression::SigmahqRegression;
    use sigmacatch::rule::SigmahqRules;
    use std::fs;

    fn write_file(path: &Path, content: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn write_evtx(dir: &Path, rule_id: &str) {
        let path = dir.join(format!("{rule_id}.evtx"));
        fs::create_dir_all(dir).unwrap();
        // EVTX files must be non-empty for data_file_exists to return true.
        fs::write(path, vec![0u8; 4096]).unwrap();
    }

    const RULE_YML: &str = "title: Test Rule\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nstatus: test\nlevel: low\nlogsource:\n  product: windows\n  service: sysmon\ndetection:\n  selection:\n    EventID: 1\n  condition: selection\n";
    /// #6471 dropped the rule-side `regression_tests_path` for id references.
    /// An `info.yml` naming an id no loaded rule answers to is a hard failure:
    /// the test can never be attributed to a rule.
    #[test]
    fn validate_references_flags_an_id_no_rule_answers_to() {
        let tmp = std::env::temp_dir().join("regressiondata-check-test-missing-rule");
        let _ = fs::remove_dir_all(&tmp);

        let rules_dir = tmp.join("sigma").join("rules");
        let reg_dir = tmp.join("sigma").join("regression_data");
        write_file(&rules_dir.join("test_rule.yml"), RULE_YML);

        let info_dir = reg_dir.join("rules").join("test");
        write_file(
            &info_dir.join("info.yml"),
            "id: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb\ndescription: test\ndate: 2026-01-01\n\
             author: test\nrules:\n    - id: cccccccc-cccc-4ccc-9ccc-cccccccccccc\n\
             test_cases:\n    - name: test\n      type: evtx\n      path: dummy.evtx\n",
        );
        write_evtx(&info_dir, "cccccccc-cccc-4ccc-9ccc-cccccccccccc");

        let rules = SigmahqRules::new_from_path(&tmp.join("sigma")).unwrap();
        let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();

        let rv = validate_references(&rules, &regression, true, false);
        assert_eq!(rv.missing_rule.len(), 1, "dangling id must be reported");
        assert!(
            rv.missing_rule[0]
                .error
                .contains("cccccccc-cccc-4ccc-9ccc-cccccccccccc")
        );
        // The one rule in the set is status `test` and is named by no entry.
        assert_eq!(rv.untested_rule.len(), 1, "uncovered rule must be reported");
        assert!(
            rv.untested_rule[0]
                .error
                .contains("no test entry naming it")
        );

        fs::remove_dir_all(&tmp).unwrap();
    }

    /// A `test`/`stable` rule that no `info.yml` names is the coverage failure
    /// upstream CI rejects; an `experimental` one is not required to be covered.
    #[test]
    fn validate_references_requires_coverage_for_test_and_stable_only() {
        let tmp = std::env::temp_dir().join("regressiondata-check-test-coverage");
        let _ = fs::remove_dir_all(&tmp);

        let rules_dir = tmp.join("sigma").join("rules");
        let reg_dir = tmp.join("sigma").join("regression_data");
        write_file(&rules_dir.join("test_rule.yml"), RULE_YML);
        write_file(
            &rules_dir.join("experimental_rule.yml"),
            &RULE_YML
                .replace(
                    "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa",
                    "dddddddd-dddd-4ddd-9ddd-dddddddddddd",
                )
                .replace("status: test", "status: experimental"),
        );

        let info_dir = reg_dir.join("rules").join("test");
        write_file(
            &info_dir.join("info.yml"),
            "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\n\
             author: test\nrules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\n\
             test_cases:\n    - name: test\n      type: evtx\n      path: dummy.evtx\n",
        );
        write_evtx(&info_dir, "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa");

        let rules = SigmahqRules::new_from_path(&tmp.join("sigma")).unwrap();
        let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();

        let rv = validate_references(&rules, &regression, true, false);
        assert!(rv.missing_rule.is_empty(), "{:?}", rv.missing_rule);
        assert!(
            rv.untested_rule.is_empty(),
            "the covered `test` rule passes and the experimental rule is not required: {:?}",
            rv.untested_rule
        );

        fs::remove_dir_all(&tmp).unwrap();
    }

    const RULE_MATCH_YML: &str = "title: Test Rule\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nstatus: test\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    event_id: 1\n  condition: selection\n";

    /// Build a one-rule / one-entry scenario where the JSON data file holds a
    /// single event that matches the rule. `match_count` in `info.yml` controls
    /// whether the validation passes or fails; `None` omits the key entirely.
    fn setup_match_count(
        tmp: &Path,
        match_count: Option<usize>,
    ) -> (SigmahqRules, SigmahqRegression) {
        let rules_dir = tmp.join("sigma").join("rules");
        let reg_dir = tmp.join("sigma").join("regression_data");
        let info_dir = reg_dir.join("rules").join("test");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::create_dir_all(&info_dir).unwrap();

        write_file(&rules_dir.join("test_rule.yml"), RULE_MATCH_YML);

        let count = match match_count {
            Some(n) => format!("      match_count: {n}\n"),
            None => String::new(),
        };
        let info = format!(
            "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\n\
             description: test\ndate: 2026-01-01\nauthor: test\n\
             rules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\n\
             test_cases:\n    - name: test\n      type: json\n{count}\
             \x20     path: regression_data/rules/test/aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa.json\n"
        );
        write_file(&info_dir.join("info.yml"), &info);
        write_file(
            &info_dir.join("aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa.json"),
            "{\"event_id\": 1}\n",
        );

        let rules = SigmahqRules::new_from_path(&tmp.join("sigma")).unwrap();
        let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();
        (rules, regression)
    }

    /// Run the detection pipeline for entry 0 and return its hit count.
    fn detect_hits(rules: &SigmahqRules, regression: &SigmahqRegression) -> usize {
        let idx = 0;
        let raw = regression.get_raw_data(idx).expect("raw data present");
        let provider = regression
            .get_info(idx)
            .and_then(|info| info.test_cases.first())
            .map(|test| test.provider.as_str())
            .unwrap_or("");
        let events = parse_json_events(&raw, provider);
        let mut engine = DetectionEngine::new(rules).expect("engine builds");
        engine.put_events(events);
        engine.process_events();
        let alerts = engine.get_alerts();
        let entry = regression.get_entry(idx).expect("entry present");
        alerts.iter().filter(|a| a.rule_id == entry.rule_id).count()
    }

    /// Run the whole entry check the way `main` does, with JSON output enabled
    /// so no console lines are queued.
    fn check_entry_quiet(rules: &SigmahqRules, regression: &SigmahqRegression) -> EntryResult {
        let engine = DetectionEngine::new(rules).expect("engine builds");
        let loaded: HashSet<Uuid> = rules
            .iter()
            .filter_map(|rule| rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()))
            .collect();
        check_entry(0, regression, &engine, &loaded, true, false)
    }

    /// The sample decides when the spelling is ambiguous: `ndjson` over an
    /// `.evtx` file is EVTX (older sigmacatch wrote it that way), a misspelled
    /// `type` is read from its own sample, and only a file without a known
    /// extension falls back to the entry's format.
    #[test]
    fn case_logtype_follows_its_own_sample() {
        let evtx = Path::new("x.evtx");
        let log = Path::new("x.log");
        assert_eq!(
            resolve_case_logtype("ndjson", evtx, LogType::Json),
            LogType::Evtx,
            "legacy ndjson over .evtx"
        );
        assert_eq!(
            resolve_case_logtype("jsonl", log, LogType::Json),
            LogType::Log
        );
        assert_eq!(
            resolve_case_logtype("evtx", log, LogType::Json),
            LogType::Evtx,
            "a known spelling stays authoritative"
        );
        assert_eq!(
            resolve_case_logtype("bogus", log, LogType::Json),
            LogType::Log,
            "an unknown spelling is read from this case's sample"
        );
        assert_eq!(
            resolve_case_logtype("bogus", Path::new("x"), LogType::Evtx),
            LogType::Evtx,
            "no extension: the entry's format is the last resort"
        );
    }

    #[test]
    fn match_count_equal_to_the_hit_count_passes() {
        let tmp = std::env::temp_dir().join("regressiondata-check-test-mc-ok");
        let _ = fs::remove_dir_all(&tmp);

        let (rules, regression) = setup_match_count(&tmp, Some(1));
        assert_eq!(detect_hits(&rules, &regression), 1, "one matching event");

        let r = check_entry_quiet(&rules, &regression);
        assert_eq!((r.total, r.passed), (1, 1), "1 hit == match_count 1");
        assert!(r.failed.is_empty(), "{:?}", r.failed);

        fs::remove_dir_all(&tmp).unwrap();
    }

    /// Upstream now fails on *any* divergence, so too many hits is a failure
    /// too — the old "warns if more" rule let a stale `match_count` hide a
    /// widened rule.
    #[test]
    fn match_count_divergence_fails() {
        for declared in [2, 0] {
            let tmp = std::env::temp_dir().join(format!("regressiondata-check-test-mc-{declared}"));
            let _ = fs::remove_dir_all(&tmp);

            let (rules, regression) = setup_match_count(&tmp, Some(declared));
            assert_eq!(detect_hits(&rules, &regression), 1, "one matching event");

            let r = check_entry_quiet(&rules, &regression);
            assert_eq!(r.total, 1);
            assert_eq!(r.passed, 0, "match_count {declared} vs 1 hit must fail");
            assert_eq!(r.failed.len(), 1, "{:?}", r.failed);
            assert!(
                r.failed[0].error.contains("MATCH COUNT MISMATCH"),
                "{:?}",
                r.failed[0].error
            );

            fs::remove_dir_all(&tmp).unwrap();
        }
    }

    /// Omitting `match_count` means "at least one match", so one hit passes and
    /// a sample that matches nothing still fails.
    #[test]
    fn an_omitted_match_count_requires_at_least_one_hit() {
        let tmp = std::env::temp_dir().join("regressiondata-check-test-mc-none");
        let _ = fs::remove_dir_all(&tmp);

        let (rules, regression) = setup_match_count(&tmp, None);
        let r = check_entry_quiet(&rules, &regression);
        assert_eq!((r.total, r.passed), (1, 1), "one hit is enough");
        assert!(r.failed.is_empty(), "{:?}", r.failed);

        // A sample that matches nothing fails even without a declared count.
        write_file(
            &tmp.join("sigma")
                .join("regression_data")
                .join("rules")
                .join("test")
                .join("aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa.json"),
            "{\"event_id\": 2}\n",
        );
        let regression =
            SigmahqRegression::new_from_path(&tmp.join("sigma").join("regression_data")).unwrap();
        let r = check_entry_quiet(&rules, &regression);
        assert_eq!(r.passed, 0, "no hit must fail without a declared count");
        assert_eq!(r.failed.len(), 1, "{:?}", r.failed);

        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn lint_adds_missing_newline_and_leaves_valid_files_untouched() {
        let tmp = std::env::temp_dir().join("regressiondata-check-test-fix-json");
        let _ = fs::remove_dir_all(&tmp);

        let reg_dir = tmp.join("sigma").join("regression_data");
        let json_dir = reg_dir.join("rules").join("test");
        fs::create_dir_all(&json_dir).unwrap();

        // One info.yml so the dir is a known regression entry dir.
        write_file(
            &json_dir.join("info.yml"),
            "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\nrules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ntest_cases:\n  - name: test\n    type: json\n    path: dummy.json\n",
        );
        write_evtx(&json_dir, "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa");

        let no_nl_path = json_dir.join("aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa.json");
        let has_nl_path = json_dir.join("bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb.json");
        let multi_nl_path = json_dir.join("cccccccc-cccc-4ccc-9ccc-cccccccccccc.json");
        let unrelated_path = json_dir.join("unrelated.json");
        fs::write(&no_nl_path, b"{\"k\":\"v\"}").unwrap();
        fs::write(&has_nl_path, b"{\"k\":\"v\"}\n").unwrap();
        fs::write(&multi_nl_path, b"{\"k\":\"v\"}\n\n\n").unwrap();
        fs::write(&unrelated_path, b"{\"k\":\"v\"}").unwrap();

        let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();
        lint_and_normalize(&regression).unwrap();

        let expected = b"{\"k\":\"v\"}\n".to_vec();
        assert_eq!(fs::read(&no_nl_path).unwrap(), expected);
        assert_eq!(fs::read(&has_nl_path).unwrap(), expected);
        assert_eq!(fs::read(&multi_nl_path).unwrap(), expected);
        // Unrelated file within a known entry dir is still a JSON file whose
        // trailing newline is normalized (only files outside known dirs are skipped).
        assert_eq!(fs::read(&unrelated_path).unwrap(), expected);

        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn out_of_spec_types_flags_extensions_and_ignores_spec_types() {
        let tmp = std::env::temp_dir().join("regressiondata-check-test-spec-type");
        let _ = fs::remove_dir_all(&tmp);

        let reg_dir = tmp.join("sigma").join("regression_data");

        for (dir, id, ty) in [
            ("log_entry", "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa", "log"),
            ("raw_entry", "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb", "raw"),
            ("evtx_entry", "cccccccc-cccc-4ccc-9ccc-cccccccccccc", "evtx"),
            ("json_entry", "dddddddd-dddd-4ddd-9ddd-dddddddddddd", "json"),
            (
                "ndjson_entry",
                "eeeeeeee-eeee-4eee-9eee-eeeeeeeeeeee",
                "ndjson",
            ),
        ] {
            let d = reg_dir.join("rules").join("test").join(dir);
            fs::create_dir_all(&d).unwrap();
            write_file(
                &d.join("info.yml"),
                &format!(
                    "id: {id}\ndescription: test\ndate: 2026-01-01\nauthor: test\n\
                     rules:\n    - id: {id}\n\
                     test_cases:\n  - name: test\n    type: {ty}\n    path: dummy\n"
                ),
            );
            write_evtx(&d, id);
        }

        let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();
        let counts = out_of_spec_types(&regression);

        assert_eq!(counts.get("log"), Some(&1), "log is a sigmacatch extension");
        assert_eq!(counts.get("raw"), Some(&1), "raw is a sigmacatch extension");
        assert!(!counts.contains_key("evtx"));
        assert!(!counts.contains_key("json"));
        assert!(
            !counts.contains_key("ndjson"),
            "ndjson is in the spec even though from_declared rejects it"
        );
        assert_eq!(counts.len(), 2, "only the two extensions: {counts:?}");

        fs::remove_dir_all(&tmp).unwrap();
    }

    const ROOT_ID: &str = "242d26e0-1ce5-4a34-960d-144f34f60e37";
    const ENTRY_ID: &str = "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa";
    /// Entry directory, relative to the sigma root — the shape a real
    /// `test_cases[].path` has.
    const ENTRY_REL: &str = "regression_data/rules/test/entry";
    /// `pipelines`/`filters` items sit at 6 in the +0 form and 10 in the README form.
    const DASH_ZERO: usize = 6;
    const DASH_README: usize = 10;

    fn fresh_tmp(name: &str) -> PathBuf {
        let tmp = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&tmp);
        tmp
    }

    /// Build a one-entry sigma root; returns the index, the sigma root and the
    /// entry directory. `data_files` are created inside the entry directory.
    fn setup_entry(
        tmp: &Path,
        info_yaml: &str,
        data_files: &[&str],
    ) -> (SigmahqRegression, PathBuf, PathBuf) {
        let sigma_root = tmp.join("sigma");
        let dir = sigma_root.join(ENTRY_REL);
        fs::create_dir_all(&dir).unwrap();
        write_file(&dir.join("info.yml"), info_yaml);
        for name in data_files {
            write_file(
                &dir.join(name),
                if name.ends_with(".json") {
                    "{\"a\":1}\n"
                } else {
                    "x"
                },
            );
        }
        let regression =
            SigmahqRegression::new_from_path(&sigma_root.join("regression_data")).unwrap();
        (regression, sigma_root, dir)
    }

    /// `info.yml` with one test entry declaring `pipelines` and `filters`;
    /// `item_indent` is the column of their `- ` items.
    fn info_with_pipelines(item_indent: usize, pipeline: &str, filter: &str) -> String {
        let pad = " ".repeat(item_indent);
        format!(
            "id: {ROOT_ID}\ndescription: N/A\ndate: 2025-12-25\nauthor: t\n\
             rules:\n    - id: {ENTRY_ID}\n\
             test_cases:\n    - name: Positive Detection Test\n      type: json\n\
             \x20     match_count: 1\n      pipelines:\n{pad}- {pipeline}\n\
             \x20     filters:\n{pad}- {filter}\n      path: {ENTRY_REL}/{ENTRY_ID}.json\n"
        )
    }

    #[test]
    fn validate_declared_tests_accepts_resolvable_entries() {
        let tmp = fresh_tmp("regressiondata-check-test-declared-ok");
        let pipeline_dir = tmp.join("sigma").join("regression_data").join("pipelines");
        fs::create_dir_all(&pipeline_dir).unwrap();
        write_file(
            &pipeline_dir.join("fieldmapping.yml"),
            "name: fieldmapping\n",
        );
        let (regression, _sigma_root, dir) = setup_entry(
            &tmp,
            &info_with_pipelines(
                DASH_README,
                "regression_data/pipelines/fieldmapping.yml",
                "regression_data/pipelines/fieldmapping.yml",
            ),
            &[&format!("{ENTRY_ID}.json")],
        );
        let info = regression.get_info(0).unwrap();
        assert_eq!(validate_declared_tests(info, &dir), Vec::<String>::new());
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// A document-level `pipelines:` list is the fallback for a case that
    /// declares none: a missing file there must be reported like a per-case one.
    #[test]
    fn validate_declared_tests_uses_the_document_level_pipelines() {
        let tmp = fresh_tmp("regressiondata-check-test-root-pipelines");
        let info_yaml = format!(
            "id: {ROOT_ID}\ndescription: N/A\ndate: 2025-12-25\nauthor: t\n\
             pipelines:\n    - regression_data/pipelines/absent.yml\n\
             rules:\n    - id: {ENTRY_ID}\n\
             test_cases:\n    - name: Positive Detection Test\n      type: json\n\
             \x20     match_count: 1\n      path: {ENTRY_REL}/{ENTRY_ID}.json\n"
        );
        let (regression, _sigma_root, dir) =
            setup_entry(&tmp, &info_yaml, &[&format!("{ENTRY_ID}.json")]);
        let errs = validate_declared_tests(regression.get_info(0).unwrap(), &dir);
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(
            errs[0].contains("test[0] pipelines[0] not found"),
            "{errs:?}"
        );
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// The upstream `type: json` + `pipelines` entry is the *second* one, and
    /// `RegressionEntry` only carries the first: its path used to go unchecked.
    #[test]
    fn validate_declared_tests_checks_the_second_entry_too() {
        let tmp = fresh_tmp("regressiondata-check-test-declared-second");
        let (regression, _sigma_root, dir) = setup_entry(
            &tmp,
            &format!(
                "id: {ROOT_ID}\ndescription: N/A\ndate: 2025-12-25\nauthor: t\n\
                 rules:\n    - id: {ENTRY_ID}\n\
                 test_cases:\n    - name: Positive Detection Test\n      type: evtx\n\
                 \x20     path: {ENTRY_REL}/{ENTRY_ID}.evtx\n    - name: Positive Detection Test\n      type: json\n\
                 \x20     match_count: 1\n      path: {ENTRY_REL}/{ENTRY_ID}.absent.json\n"
            ),
            &[&format!("{ENTRY_ID}.evtx")],
        );
        let errs = validate_declared_tests(regression.get_info(0).unwrap(), &dir);
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(
            errs[0].contains("test[1] path not found") && errs[0].contains("absent.json"),
            "{errs:?}"
        );
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn validate_declared_tests_reports_a_missing_pipeline() {
        let tmp = fresh_tmp("regressiondata-check-test-declared-pipeline");
        let (regression, _sigma_root, dir) = setup_entry(
            &tmp,
            &info_with_pipelines(
                DASH_README,
                "regression_data/pipelines/absent.yml",
                "regression_data/pipelines/absent.yml",
            ),
            &[&format!("{ENTRY_ID}.json")],
        );
        let errs = validate_declared_tests(regression.get_info(0).unwrap(), &dir);
        assert_eq!(errs.len(), 2, "{errs:?}");
        assert!(
            errs[0].contains("test[0] pipelines[0] not found"),
            "{errs:?}"
        );
        assert!(errs[1].contains("test[0] filters[0] not found"), "{errs:?}");
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn validate_declared_tests_reports_an_empty_data_file() {
        let tmp = fresh_tmp("regressiondata-check-test-declared-empty");
        let (_, sigma_root, dir) = setup_entry(
            &tmp,
            &format!(
                "id: {ROOT_ID}\ndescription: N/A\ndate: 2025-12-25\nauthor: t\n\
                 rules:\n    - id: {ENTRY_ID}\n\
                 test_cases:\n    - name: Positive Detection Test\n      type: evtx\n\
                 \x20     path: {ENTRY_REL}/{ENTRY_ID}.evtx\n"
            ),
            &[&format!("{ENTRY_ID}.evtx")],
        );
        // Truncate to empty after discovery.
        fs::write(dir.join(format!("{ENTRY_ID}.evtx")), b"").unwrap();
        let reg_dir = sigma_root.join("regression_data");
        let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();
        let errs = validate_declared_tests(regression.get_info(0).unwrap(), &dir);
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(errs[0].contains("data file is empty"), "{errs:?}");
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// `get_absolute_path` upstream walks up from the entry directory, so a
    /// pipeline reachable from an ancestor must not be reported missing.
    #[test]
    fn resolve_declared_path_walks_up_from_the_entry_directory() {
        let tmp = fresh_tmp("regressiondata-check-test-declared-walkup");
        let nested = tmp.join("a").join("b");
        fs::create_dir_all(nested.join("regression_data").join("pipelines")).unwrap();
        write_file(
            &nested
                .join("regression_data")
                .join("pipelines")
                .join("p.yml"),
            "name: p\n",
        );
        assert_eq!(
            sigmacatch::regression::resolve_declared_path(
                &nested.join("regression_data"),
                "regression_data/pipelines/p.yml"
            ),
            Some(
                nested
                    .join("regression_data")
                    .join("pipelines")
                    .join("p.yml")
            )
        );
        assert!(
            sigmacatch::regression::resolve_declared_path(
                &nested.join("regression_data"),
                "regression_data/pipelines/no.yml"
            )
            .is_none()
        );
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// The +0 form committed in three SigmaHQ files is now non-canonical.
    #[test]
    fn validate_yaml_indentation_rejects_the_zero_indent_pipelines_form() {
        let tmp = fresh_tmp("regressiondata-check-test-indent-zero");
        let (regression, _, dir) = setup_entry(
            &tmp,
            &info_with_pipelines(
                DASH_ZERO,
                "regression_data/pipelines/x.yml",
                "regression_data/pipelines/x.yml",
            ),
            &[&format!("{ENTRY_ID}.json")],
        );
        let err = validate_yaml_indentation(0, &regression).expect("+0 pipelines must be rejected");
        assert!(err.contains("indentation"), "{err}");
        assert!(dir.join("info.yml").exists());
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn validate_yaml_indentation_accepts_the_readme_pipelines_form() {
        let tmp = fresh_tmp("regressiondata-check-test-indent-readme");
        let (regression, _, _) = setup_entry(
            &tmp,
            &info_with_pipelines(
                DASH_README,
                "regression_data/pipelines/x.yml",
                "regression_data/pipelines/x.yml",
            ),
            &[&format!("{ENTRY_ID}.json")],
        );
        assert_eq!(validate_yaml_indentation(0, &regression), None);
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn lint_moves_a_pipelines_sequence_to_four_columns_under_its_key() {
        let tmp = fresh_tmp("regressiondata-check-test-fix-pipelines");
        let (_, _, dir) = setup_entry(
            &tmp,
            &info_with_pipelines(
                DASH_ZERO,
                "regression_data/pipelines/x.yml",
                "regression_data/pipelines/x.yml",
            ),
            &[&format!("{ENTRY_ID}.json")],
        );
        let reg_dir = tmp.join("sigma").join("regression_data");
        let info_path = dir.join("info.yml");

        let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();
        lint_and_normalize(&regression).unwrap();
        let fixed = fs::read_to_string(&info_path).unwrap();
        assert!(
            fixed.contains("\n          - regression_data/pipelines/x.yml\n"),
            "pipelines item must land at +4:\n{fixed}"
        );
        assert!(
            fixed.contains("\n      pipelines:\n"),
            "the key itself stays at 6:\n{fixed}"
        );

        // Idempotent: a second pass is a no-op.
        let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();
        lint_and_normalize(&regression).unwrap();
        assert_eq!(fs::read_to_string(&info_path).unwrap(), fixed);

        // And the fixed form now passes the blocking indentation check.
        let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();
        assert_eq!(validate_yaml_indentation(0, &regression), None);
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// The structural check the writer and the validator share: an EVTX sample
    /// without its header, or a sample over the 64 MiB bound, is rejected before
    /// it is read; text and JSON samples are checked for their prefix.
    #[test]
    fn structural_problem_rejects_broken_and_oversized_samples() {
        let tmp = fresh_tmp("regressiondata-check-test-structural");
        fs::create_dir_all(&tmp).unwrap();

        let bad_evtx = tmp.join("bad.evtx");
        fs::write(&bad_evtx, b"not-an-evtx").unwrap();
        assert!(structural_problem(&bad_evtx, LogType::Evtx).is_some());

        let good_evtx = tmp.join("good.evtx");
        fs::write(&good_evtx, b"ElfFile\0rest").unwrap();
        assert!(structural_problem(&good_evtx, LogType::Evtx).is_none());

        let text = tmp.join("good.log");
        fs::write(&text, b"type=EXECVE msg=audit(1.2:3)\n").unwrap();
        assert!(structural_problem(&text, LogType::Log).is_none());

        let json = tmp.join("good.json");
        fs::write(&json, b"{\"a\":1}\n").unwrap();
        assert!(structural_problem(&json, LogType::Json).is_none());

        // `raw` has no structural contract, so nothing is claimed about it.
        assert!(structural_problem(&bad_evtx, LogType::Raw).is_none());

        let oversized = tmp.join("oversized.evtx");
        let file = fs::File::create(&oversized).unwrap();
        file.set_len(sigmacatch::regression::MAX_DATA_BLOB_SIZE as u64 + 1)
            .unwrap();
        drop(file);
        assert!(
            structural_problem(&oversized, LogType::Evtx).is_some(),
            "the 64 MiB bound is enforced before the read"
        );
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// A JSON sample named anything follows the same layout rules as the
    /// auxiliary export.
    #[test]
    fn validate_json_file_checks_the_layout() {
        let tmp = fresh_tmp("regressiondata-check-test-json-file");
        fs::create_dir_all(&tmp).unwrap();
        let path = tmp.join("sample.json");

        fs::write(&path, b"{\"a\":1}\n{\"a\":2}\n").unwrap();
        assert_eq!(
            validate_json_file(&path),
            None,
            "ndjson with one newline each"
        );

        fs::write(&path, b"{\"a\":1}").unwrap();
        assert!(
            validate_json_file(&path)
                .unwrap()
                .contains("missing trailing newline")
        );

        fs::write(&path, b"{\"a\":1}\n\n").unwrap();
        assert!(
            validate_json_file(&path)
                .unwrap()
                .contains("multiple trailing newlines")
        );

        fs::write(&path, b"{\"a\":1\n").unwrap();
        assert!(validate_json_file(&path).unwrap().contains("invalid JSON"));

        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn validate_json_auxiliary_rejects_bad_json() {
        let tmp = std::env::temp_dir().join("regressiondata-check-test-json-aux");
        let _ = fs::remove_dir_all(&tmp);

        let reg_dir = tmp.join("sigma").join("regression_data");
        let json_dir = reg_dir.join("rules").join("test");
        fs::create_dir_all(&json_dir).unwrap();
        write_file(
            &json_dir.join("info.yml"),
            "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\nrules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ntest_cases:\n  - name: test\n    type: json\n    path: x.json\n",
        );
        let rule_id = &"aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa"
            .parse::<Uuid>()
            .unwrap();
        let good = json_dir.join(format!("{rule_id}.json"));
        fs::write(&good, b"{\"k\":\"v\"}\n").unwrap();
        let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();

        assert_eq!(validate_json_auxiliary(0, rule_id, &regression), None);

        fs::write(&good, b"{\"k\":\"v\"}").unwrap();
        let err =
            validate_json_auxiliary(0, rule_id, &regression).expect("missing newline should fail");
        assert!(err.contains("missing trailing newline"), "got: {err}");

        fs::write(&good, b"{\"k\":\"v\"}\n\n\n").unwrap();
        let err = validate_json_auxiliary(0, rule_id, &regression)
            .expect("multiple newlines should fail");
        assert!(err.contains("multiple trailing newlines"), "got: {err}");

        fs::write(&good, b"{\"k\":\"v\"\n").unwrap();
        let err =
            validate_json_auxiliary(0, rule_id, &regression).expect("invalid JSON should fail");
        assert!(err.contains("invalid JSON"), "got: {err}");

        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn validate_yaml_indentation_accepts_comments_and_rejects_bad_indent() {
        let tmp = std::env::temp_dir().join("regressiondata-check-test-yaml-indent");
        let _ = fs::remove_dir_all(&tmp);

        let reg_dir = tmp.join("sigma").join("regression_data");
        let json_dir = reg_dir.join("rules").join("test");
        fs::create_dir_all(&json_dir).unwrap();
        let path = json_dir.join("info.yml");

        // Proper 4-space SigmaHQ style plus comment lines: must pass.
        let commented = "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa  # info id\ndescription: test\ndate: 2026-01-01\nauthor: test\nrules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa  # must match rule\ntest_cases:\n    - name: test\n      type: json\n      path: x.json\n";
        fs::write(&path, commented).unwrap();
        let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();
        assert_eq!(
            validate_yaml_indentation(0, &regression),
            None,
            "4-space indent with comments must pass"
        );

        // 2-space / 0-indent style (serde default): must fail.
        let bad = "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\nrules:\n- id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ntest_cases:\n- name: test\n  type: json\n  path: x.json\n";
        fs::write(&path, bad).unwrap();
        let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();
        let err = validate_yaml_indentation(0, &regression)
            .expect("non-conformant indentation should fail");
        assert!(err.contains("indentation"), "got: {err}");

        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn reindent_yaml_preserves_comments() {
        let raw = "# top comment\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nrules:\n- id: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb\n";
        let canonical = "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nrules:\n    - id: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb\n";
        let out = sigma_regression::indent::reindent_yaml(raw, canonical);
        assert!(
            out.starts_with("# top comment\n"),
            "comment preserved, got: {out}"
        );
        assert!(
            out.contains("    - id: bbbbbbbb-"),
            "list re-indented, got: {out}"
        );
    }

    #[test]
    fn path_option_contract_regression_parent_is_sigma_root() {
        let tmp = std::env::temp_dir().join("regressiondata-check-test-path-option");
        let _ = fs::remove_dir_all(&tmp);

        let sigma = tmp.join("sigma");
        let reg_dir = sigma.join("regression_data");
        let info_dir = reg_dir.join("rules").join("test");
        fs::create_dir_all(sigma.join("rules")).unwrap();
        fs::create_dir_all(&info_dir).unwrap();
        write_file(
            &info_dir.join("info.yml"),
            "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\nrules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ntest_cases:\n    - name: test\n      type: evtx\n      path: dummy.evtx\n",
        );

        let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();
        let parent = regression
            .path()
            .parent()
            .expect("regression path must have a parent");
        assert_eq!(
            parent,
            sigma.as_path(),
            "path().parent() must stay the sigma root: declared test paths resolve against it"
        );

        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn parse_auditd_lines_keeps_trailing_newline() {
        let execve =
            b"type=EXECVE msg=audit(1788080493.486:1867): argc=2 a0=\"passwd\" a1=\"-S\"\n";
        let sycall = b"type=SYSCALL msg=audit(1788080493.486:1867): arch=c000003e syscall=59 success=yes exit=0 key=\"exec\"\x1dARCH=x86_64 SYSCALL=execve\n";
        let raw = [&sycall[..], &execve[..]].concat();
        let (events, dropped) = parse_auditd_lines(&raw);
        assert_eq!(
            dropped, 0,
            "auditd lines must parse like the live tail collector feeds them"
        );
        assert_eq!(events.len(), 2);
        let execve_event = events
            .iter()
            .find(|e| e.event_raw.starts_with(b"type=EXECVE"))
            .expect("EXECVE event present");
        let fields = &execve_event.event_json;
        assert_eq!(fields.get("a0").and_then(|v| v.as_str()), Some("passwd"));
        assert_eq!(fields.get("type").and_then(|v| v.as_str()), Some("EXECVE"));
    }

    #[test]
    fn json_classification_keys_on_provider_not_on_the_event_wrapper() {
        let winevt_json = br##"{"Event":{"System":{"Provider":{"#attributes":{"Name":"Microsoft-Windows-Sysmon"}},"EventID":"1"}}}"##;
        let ebpf_json =
            br##"{"Event":{"System":{"Provider":{"#attributes":{"Name":"Linux-Sysmon"}}}}}"##;
        let auditd_json = br#"{"stamp":"2026-01-01","fields":{"key":"value"}}"#;

        // The wrapper alone must not classify a document: winevt JSON exports
        // and the Sysmon-for-Linux tail share the `Event` key; only the
        // provider name tells them apart.
        let events = parse_json_events(winevt_json, "");
        assert_eq!(
            events[0]
                .event_json
                .get("product")
                .unwrap()
                .as_str()
                .unwrap(),
            "windows"
        );
        assert_eq!(
            events[0]
                .event_json
                .get("service")
                .unwrap()
                .as_str()
                .unwrap(),
            "sysmon"
        );

        let events = parse_json_events(ebpf_json, "");
        assert_eq!(
            events[0]
                .event_json
                .get("product")
                .unwrap()
                .as_str()
                .unwrap(),
            "linux"
        );
        assert!(events[0].event_json.get("service").is_none());

        // Declared provider wins over the document's own System section.
        let events = parse_json_events(winevt_json, "sigmacatch-ebpf");
        assert_eq!(
            events[0]
                .event_json
                .get("product")
                .unwrap()
                .as_str()
                .unwrap(),
            "linux"
        );

        // auditd shape, no declared provider: stamped/fields document.
        let events = parse_json_events(auditd_json, "");
        assert_eq!(
            events[0]
                .event_json
                .get("product")
                .unwrap()
                .as_str()
                .unwrap(),
            "linux"
        );
        assert_eq!(
            events[0]
                .event_json
                .get("service")
                .unwrap()
                .as_str()
                .unwrap(),
            "auditd"
        );

        // A bare document with no System section reaches the windows path.
        let events = parse_json_events(br#"{"key":"value"}"#, "");
        assert_eq!(
            events[0]
                .event_json
                .get("product")
                .unwrap()
                .as_str()
                .unwrap(),
            "windows"
        );
    }
}
