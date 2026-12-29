// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Cross-platform regression validation tool.
//!
//! Loads Sigma rules and regression data, replays each stored event through
//! the detection engine, and reports whether the expected rule still matches.
//! Works on both Linux and Windows — no platform-specific collectors required.
//!
//! The default output is shaped for a log or a CI: a table of failed
//! `info.yml` files, a `Y/X Pass` line, GitHub Actions error annotations and a
//! step summary when `$GITHUB_STEP_SUMMARY` is set. `--full-report` lists every
//! `info.yml` on disk, valid or not. `--json` replaces it with one JSON
//! payload. The tool is read-only: it reports every finding, it never rewrites
//! a rule, an `info.yml` or a sample — formatting problems are failures to fix
//! in the data, not something the run repairs.
//!
//! # Example
//!
//! ```bash
//! # Validate all regression data in a SigmaHQ clone
//! regressiondata-check --path ./sigma
//!
//! # List every info.yml, including the passing ones
//! regressiondata-check --path ./sigma --full-report
//!
//! # The same run as one JSON payload
//! regressiondata-check --path ./sigma --json
//! ```

mod args;
mod entry;
mod report;
mod sample;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use rayon::prelude::*;
use serde_json::Value as JsonValue;
use sigmacatch_core::config::Config;
use sigmacatch_core::regression::info::InfoYml;
use sigmacatch_core::regression::list_candidates;
use sigmacatch_core::regression::load_candidates;
use sigmacatch_core::regression::logtype::SIGMA_SPEC_TYPES;
use sigmacatch_core::rule::{SigmahqRules, SourceDigests};
use sigmacatch_detection::DetectionEngine;
use sigmacatch_output_regression::SigmahqRegression;
use uuid::Uuid;

use crate::args::{HELP, VERSION};
use crate::entry::{Replay, check_entry, out_of_spec_types, validate_references};
use crate::report::{
    CheckFail, EntryResult, RunSummary, console_report, display_path, escape_data,
    github_annotation, report_files, step_summary,
};

/// Run the checker on `args` (the process argv, program name first).
///
/// Prints the report and returns the process exit code: 1 when a check fails,
/// a `--path`/`--rules`/`--hir-cache` value is missing or invalid, or `--rules`
/// names a non-directory; 2 on any other usage error (an unknown flag,
/// `--json` with `--full-report`); 0 when every check passed (or after
/// `--help` / `--version`). Errors loading the rules or the regression data
/// are returned as `Err`; the binary exits on both.
pub fn run(args: Vec<String>) -> anyhow::Result<std::process::ExitCode> {
    let mut json_output = false;
    let mut full_report = false;
    let mut sigma_path = PathBuf::from("./sigma");
    let mut rules_dirs: Vec<PathBuf> = Vec::new();
    let mut hir_cache_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_output = true,
            "--full-report" => full_report = true,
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
            "--rules" => {
                if i + 1 >= args.len() {
                    eprintln!("Missing value for --rules\n\n{HELP}");
                    return Ok(std::process::ExitCode::from(1));
                }
                i += 1;
                let value = args[i].as_str();
                if value.is_empty() || value.starts_with('-') {
                    eprintln!("Invalid value for --rules: expected a directory path\n\n{HELP}");
                    return Ok(std::process::ExitCode::from(1));
                }
                rules_dirs.push(PathBuf::from(value));
            }
            "--hir-cache" => {
                if i + 1 >= args.len() {
                    eprintln!("Missing value for --hir-cache\n\n{HELP}");
                    return Ok(std::process::ExitCode::from(1));
                }
                i += 1;
                let value = args[i].as_str();
                if value.is_empty() || value.starts_with('-') {
                    eprintln!("Invalid value for --hir-cache: expected a file path\n\n{HELP}");
                    return Ok(std::process::ExitCode::from(1));
                }
                hir_cache_path = Some(PathBuf::from(value));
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
    // `--full-report` shapes the console table only; `--json` reserves stdout
    // for the payload alone, so combining them would be a silent no-op.
    if json_output && full_report {
        eprintln!("--json and --full-report cannot be combined\n\n{HELP}");
        return Ok(std::process::ExitCode::from(2));
    }

    // Correlations are loaded for replay; the checker has no capture limits
    // (it reads the whole sample at once).
    let correlation_config = sigmacatch_core::rule::CorrelationLoadConfig {
        enabled: true,
        max_timespan_secs: u64::MAX,
        event_count_max: usize::MAX,
    };
    // `--rules` names the directories explicitly — resolved against the sigma
    // root when relative, like the upstream workflow's `--rules-paths rules
    // rules-emerging-threats rules-threat-hunting`. Without it, every `rules*`
    // directory under the root is loaded, as before.
    // A HIR cache key is the only consumer of the per-file digests: skip the
    // hashing when no cache is configured.
    let digests = if hir_cache_path.is_some() {
        SourceDigests::Load
    } else {
        SourceDigests::Skip
    };
    let rules = if rules_dirs.is_empty() {
        SigmahqRules::new_from_path_with_options(&sigma_path, correlation_config, digests)?
    } else {
        let dirs: Vec<PathBuf> = rules_dirs
            .iter()
            .map(|dir| {
                if dir.is_absolute() {
                    dir.clone()
                } else {
                    sigma_path.join(dir)
                }
            })
            .collect();
        if let Some(missing) = dirs.iter().find(|dir| !dir.is_dir()) {
            eprintln!("--rules: not a directory: {}", display_path(missing));
            return Ok(std::process::ExitCode::from(1));
        }
        SigmahqRules::new_from_dirs_with_options(&dirs, correlation_config, digests)?
    };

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

    // The denominator comes from the files on disk, not from `load_all`: an
    // unparsable `info.yml` is dropped by `load_all` with only a warning, and
    // must still count as a failed file here rather than vanish from Y/X.
    let regression_dir = sigma_path.join("regression_data");
    let candidates = list_candidates(&regression_dir);
    if candidates.is_empty() {
        let msg = "No regression entries found — nothing to validate";
        eprintln!("{msg}");
        // An empty corpus is a failure in every mode: a CI pointed at the
        // wrong directory must never pass.
        if json_output {
            let output = serde_json::json!({
                "version": VERSION,
                "error": msg,
                "total": 0,
                "total_files": 0,
                "valid_files": 0,
                "passed": 0,
                "failed_count": 0,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&output)
                    .expect("serde_json Value serialization is infallible")
            );
        } else {
            println!(
                "::error title=regressiondata-check::{}",
                escape_data(&format!("{msg} in {}", display_path(&regression_dir)))
            );
        }
        return Ok(std::process::ExitCode::from(1));
    }

    // One walk, one read and one parse per `info.yml`: the candidates are
    // loaded here, the loader hands back the raw text the layout check needs
    // and the reason every unusable file is refused, so nothing is read twice.
    let mut raw_info: HashMap<PathBuf, String> = HashMap::new();
    let mut info_entries: Vec<(PathBuf, InfoYml)> = Vec::new();
    let mut invalid_candidates: Vec<(PathBuf, String)> = Vec::new();
    for (path, loaded) in load_candidates(&candidates) {
        match loaded {
            Ok(loaded) => {
                raw_info.insert(path.clone(), loaded.raw);
                info_entries.push((path, loaded.info));
            }
            Err(reason) => invalid_candidates.push((path, reason)),
        }
    }
    let regression = SigmahqRegression::from_entries(&regression_dir, info_entries);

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

    // Pre-6471 entries load through the compatibility keys; say how many so
    // the rewrite stays visible instead of being silently absorbed.
    let legacy_entries = regression
        .iter_entries()
        .filter(|(_, info, _)| info.legacy_shape)
        .count();
    if legacy_entries > 0 {
        let msg = format!(
            "{legacy_entries} info.yml file(s) use the pre-6471 keys \
             (rule_metadata/regression_tests_info), read as rules/test_cases"
        );
        eprintln!("[WARN] {msg}");
        warnings.push(msg);
    }

    // An entry with no test case has nothing to replay: the upstream runner
    // skips it too, so `check_entry` skips it and the file is named here once.
    let empty_cases: Vec<String> = regression
        .iter_entries()
        .filter(|(_, info, _)| info.test_cases.is_empty())
        .map(|(path, _, _)| display_path(path))
        .collect();
    if !empty_cases.is_empty() {
        let msg = format!(
            "{} info.yml file(s) declare no test_cases and are skipped: {}",
            empty_cases.len(),
            empty_cases.join(", ")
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
    // Only what the entries name reaches the engine: the union of every
    // `rules[].id`, plus the base rules a referenced correlation needs. On the
    // SigmaHQ tree 475 of 3806 rule files are referenced, and compiling the rest
    // costs nearly all of the run's time and memory. The full set stays parsed
    // up to here for reference validation, then is dropped before the engine
    // is built.
    let correlation_ids: HashSet<Uuid> = rules
        .correlations()
        .iter()
        .filter_map(|c| c.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()))
        .collect();
    let referenced: HashSet<Uuid> = regression
        .iter_entries()
        .flat_map(|(_, info, _)| info.rules.iter().map(|rule| rule.id))
        .collect();
    let replay_rules = rules.subset(&referenced);
    drop(rules);
    let (engine, failed_rules) =
        DetectionEngine::new_lenient_with_options(&replay_rules, hir_cache_path, &placeholders)?;

    if !failed_rules.is_empty() {
        let msg = format!(
            "{} rule(s) failed to compile (lenient mode): {:?}",
            failed_rules.len(),
            failed_rules.iter().map(|(i, _)| *i).collect::<Vec<_>>()
        );
        eprintln!("[WARN] {msg}");
        warnings.push(msg);
    }
    let skipped_placeholders = engine.skipped_rules().len();
    if skipped_placeholders > 0 {
        let msg = format!(
            "{skipped_placeholders} rule(s) skipped (lenient mode): an unresolved |expand \
             placeholder no configured variable resolves"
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

    // Every on-disk `info.yml` the loader refused (unparsable YAML, no
    // `rules`, ...) becomes a failure attached to its path, with the reason
    // already in hand.
    for (path, error) in &invalid_candidates {
        failed.push(CheckFail {
            rule_name: "<invalid info.yml>".to_string(),
            error: error.clone(),
        });
        failed_files.push(Some(display_path(path)));
    }
    let candidate_failures = failed.len() - reference_failures;

    // Ids the replay can attribute a hit to. A rule named by an entry but
    // absent from the set is reported once, by `validate_references`.
    let mut loaded: HashSet<Uuid> = replay_rules
        .iter()
        .filter_map(|rule| rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()))
        .collect();
    loaded.extend(correlation_ids.iter().copied());

    let replay = Replay {
        rules: &replay_rules,
        engine: &engine,
        loaded: &loaded,
        correlation_ids: &correlation_ids,
        raw_info: &raw_info,
    };
    let n_entries = regression.len();
    // Entries are evaluated in parallel; rayon's indexed par-iter collects in
    // index order so the report stays deterministic.
    let results: Vec<EntryResult> = (0..n_entries)
        .into_par_iter()
        .map(|idx| check_entry(idx, &regression, &replay))
        .collect();

    let mut skipped_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut cases_json: Vec<JsonValue> = Vec::new();
    for (idx, r) in results.into_iter().enumerate() {
        total += r.total;
        passed += r.passed;
        skipped += r.skipped;
        let file = regression.get_info_path(idx).map(display_path);
        if json_output {
            for case in &r.cases {
                cases_json.push(serde_json::json!({
                    "file": file.as_deref(),
                    "test": case.test,
                    "rule_id": case.rule_id.to_string(),
                    "hits": case.hits,
                    "expected": case.expected,
                    "passed": case.passed,
                }));
            }
        }
        if r.skipped > 0
            && let Some(ref file) = file
        {
            *skipped_counts.entry(file.clone()).or_default() += r.skipped;
        }
        failed_files.extend(std::iter::repeat_n(file, r.failed.len()));
        failed.extend(r.failed);
    }

    // Reference and candidate failures are checks too: they belong in `total`,
    // so that `total == passed + failed_count + skipped` holds for one payload.
    total += reference_failures + candidate_failures;

    // `total` already counts every skipped check (`total == passed + failed +
    // skipped`), so the denominator is the evaluated checks only — adding
    // `skipped` a second time would understate the rate whenever one is.
    let evaluated = total - skipped;
    let check_pass_rate = if evaluated > 0 {
        (passed as f64 / evaluated as f64) * 100.0
    } else {
        0.0
    };

    let candidate_display: Vec<String> = candidates.iter().map(|p| display_path(p)).collect();
    let files = report_files(&candidate_display, &failed, &failed_files, &skipped_counts);
    let total_files = files.len();
    let valid_files = files.iter().filter(|f| f.status != "FAIL").count();
    let skipped_files = files.iter().filter(|f| f.status == "SKIP").count();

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
            "total_files": total_files,
            "valid_files": valid_files,
            "passed": passed,
            "skipped": skipped,
            "missing_rule": missing_rule,
            "failed_count": failed.len(),
            "pass_rate": check_pass_rate,
            "failed": failed_json,
            "test_cases": cases_json,
            "warning_count": warnings.len(),
            "warnings": warnings,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&output)
                .expect("serde_json Value serialization is infallible")
        );
    } else {
        println!("{}", console_report(&files, full_report, warnings.len()));
        for (f, file) in failed.iter().zip(&failed_files) {
            println!("{}", github_annotation(f, file.as_deref()));
        }
        let summary = RunSummary {
            valid: valid_files,
            total_files,
            failed: &failed,
            failed_files: &failed_files,
            skipped_files,
            warnings: warnings.len(),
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
