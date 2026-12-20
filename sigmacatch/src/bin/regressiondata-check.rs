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

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use rayon::prelude::*;
use serde::Serialize;
use serde_json::Value as JsonValue;
use sigma_regression::indent::{canonical_indent, yaml_lines};
use sigmacatch::config::Config;
use sigmacatch::regression::DataFormat;
use sigmacatch::regression::SigmahqRegression;
use sigmacatch::regression::info::InfoYml;
use sigmacatch::regression::logtype::{LogType, SIGMA_SPEC_TYPES, is_sigma_spec_type};
use sigmacatch::rule::{SigmaRule, SigmahqRules};
use sigmacatch::types::{Alert, Event};
use sigmacatch_detection::{DetectionEngine, NamedYaml, count_raw_json_matches};
use uuid::Uuid;

/// The version a run reports, so a remote CI log names the checker it ran.
const VERSION: &str = env!("CARGO_PKG_VERSION");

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
      --json               Output one JSON payload instead of the [i/n] console stream\n\
      --github             Also emit GitHub Actions error annotations and append a\n\
                           summary to $GITHUB_STEP_SUMMARY (exclusive with --json)\n\
      --ignore             Skip invalid entries without counting them\n\
      --path <DIR>         Root of the sigma repository (default: ./sigma)\n\
      --version, -V        Print the version and exit\n\
      --help, -h           Print this help and exit\n\
    \n\
    Notes:\n\
      The default output is CI-shaped: one [i/n] line per entry, then a compact\n\
      summary and the failed-rules list.\n\
      The run is read-only: it reports findings, it never rewrites rules or data.\n\
      JSON/NDJSON data and auxiliary .json files accept one document or one object per line.";

/// Counters and output of one regression entry, so entries can be evaluated in
/// parallel and still be reported in index order.
#[derive(Default)]
struct EntryResult {
    total: usize,
    passed: usize,
    skipped: usize,
    ignored: usize,
    failed: Vec<CheckFail>,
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
    rules: &SigmahqRules,
    engine: &DetectionEngine,
    loaded: &HashSet<Uuid>,
    correlation_ids: &HashSet<Uuid>,
    ignore_invalid: bool,
) -> EntryResult {
    let mut r = EntryResult::default();
    let entry = match regression.get_entry(idx) {
        Some(e) => e,
        None => {
            if ignore_invalid {
                r.ignored += 1;
            } else {
                r.total += 1;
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
        return r;
    }

    // Validate info.yml indentation matches SigmaHQ 4-space style.
    if let Some(indent_err) = validate_yaml_indentation(idx, regression) {
        r.total += 1;
        r.failed.push(CheckFail {
            rule_name: entry.rule_name.clone(),
            error: indent_err,
        });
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
        } else {
            r.total += 1;
            r.failed.push(CheckFail {
                rule_name: entry.rule_name.clone(),
                error: msg.to_string(),
            });
        }
        return r;
    }

    let Some(info) = regression.get_info(idx) else {
        r.total += 1;
        r.failed.push(CheckFail {
            rule_name: entry.rule_name.clone(),
            error: "no parsed info.yml".to_string(),
        });
        return r;
    };
    let Some(info_dir) = regression.get_info_path(idx).and_then(Path::parent) else {
        r.total += 1;
        r.failed.push(CheckFail {
            rule_name: entry.rule_name.clone(),
            error: "info.yml has no parent directory".to_string(),
        });
        return r;
    };

    // Every declared sample must resolve — not only the first one, which is
    // the only entry `RegressionEntry` carries.
    let errs = validate_declared_tests(info, info_dir);
    if !errs.is_empty() {
        let msg = errs.join("; ");
        if ignore_invalid {
            r.ignored += 1;
        } else {
            r.total += 1;
            r.failed.push(CheckFail {
                rule_name: entry.rule_name.clone(),
                error: msg.clone(),
            });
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

        // One file (a plain detection test) or one file per Path (a correlation
        // test): every file is read with its own format, then the records are
        // merged into one stream ordered by event time.
        let declared_paths = case.path.paths();
        let mut data_paths: Vec<PathBuf> = Vec::with_capacity(declared_paths.len());
        let mut path_error: Option<String> = None;
        for (j, declared) in declared_paths.iter().enumerate() {
            match sigmacatch::regression::resolve_declared_path(info_dir, declared) {
                Some(path) => data_paths.push(path),
                None => {
                    let where_ = if declared_paths.len() > 1 {
                        format!("{label} path[{j}]")
                    } else {
                        label.clone()
                    };
                    path_error = Some(format!("{where_}: path not found: {declared}"));
                    break;
                }
            }
        }
        if let Some(error) = path_error {
            r.total += 1;
            r.failed.push(CheckFail {
                rule_name: entry.rule_name.clone(),
                error,
            });
            continue;
        }

        // A JSON case that declares pipelines or filters is replayed the way
        // the upstream JSON test runs it (raw documents, see below); every
        // other case through events. Each sample fills one of the two.
        let transforms = declared_transforms(info, case);
        let mut events = Vec::new();
        let mut documents: Vec<JsonValue> = Vec::new();
        let mut case_logtype: Option<LogType> = None;
        let mut sample_failed = false;
        let mut raw_skipped = false;
        for (j, data_path) in data_paths.iter().enumerate() {
            let declared = &declared_paths[j];
            let logtype = resolve_case_logtype(&case.test_type, data_path, entry.logtype);
            if let Some(prev) = case_logtype {
                if prev != logtype {
                    r.total += 1;
                    r.failed.push(CheckFail {
                        rule_name: entry.rule_name.clone(),
                        error: format!(
                            "{label}: sample paths mix formats ({prev:?} and {logtype:?}) — \
                             formats are never mixed"
                        ),
                    });
                    sample_failed = true;
                    break;
                }
            } else {
                case_logtype = Some(logtype);
            }

            // Cheap structural check before the file is read whole: EVTX
            // header, UTF-8 text, JSON prefix, and the 64 MiB bound.
            if let Some(problem) = structural_problem(data_path, logtype) {
                r.total += 1;
                r.failed.push(CheckFail {
                    rule_name: entry.rule_name.clone(),
                    error: format!("{label}: {problem}"),
                });
                sample_failed = true;
                break;
            }

            // A JSON sample is held to the same layout as the auxiliary export.
            if matches!(logtype, LogType::Json)
                && let Some(err) = validate_json_file(data_path)
            {
                r.total += 1;
                r.failed.push(CheckFail {
                    rule_name: entry.rule_name.clone(),
                    error: format!("{label}: {err}"),
                });
                sample_failed = true;
                break;
            }

            let raw = match std::fs::read(data_path) {
                Ok(raw) => raw,
                Err(e) => {
                    r.total += 1;
                    r.failed.push(CheckFail {
                        rule_name: entry.rule_name.clone(),
                        error: format!("{label}: cannot read {}: {e}", data_path.display()),
                    });
                    sample_failed = true;
                    break;
                }
            };

            let produced = match logtype {
                LogType::Evtx => match sigmacatch::evtx_reader::parse_evtx_bytes(&raw) {
                    Ok(parsed) => extend_counted(&mut events, parsed),
                    Err(e) => {
                        r.total += 1;
                        r.failed.push(CheckFail {
                            rule_name: entry.rule_name.clone(),
                            error: format!("{label}: EVTX parse error: {e}"),
                        });
                        sample_failed = true;
                        break;
                    }
                },
                LogType::Log => extend_counted(
                    &mut events,
                    parse_log_sample(&raw, data_path, &case.provider),
                ),
                LogType::Json if !transforms.is_empty() => {
                    extend_counted(&mut documents, parse_json_values(&raw))
                }
                LogType::Json => extend_counted(
                    &mut events,
                    json_values_to_events(parse_json_values(&raw), &case.provider),
                ),
                LogType::Raw => {
                    r.skipped += 1;
                    r.total += 1;
                    raw_skipped = true;
                    break;
                }
            };

            if produced == 0 {
                let msg = format!("{label}: EMPTY — no events produced from {declared}");
                if ignore_invalid {
                    r.ignored += 1;
                } else {
                    r.total += 1;
                    r.failed.push(CheckFail {
                        rule_name: entry.rule_name.clone(),
                        error: msg.clone(),
                    });
                }
                sample_failed = true;
                break;
            }
        }
        if sample_failed || raw_skipped {
            continue;
        }

        // The raw-document replay: the rules compiled with exactly the
        // declared pipelines and filters.
        if case_logtype == Some(LogType::Json) && !transforms.is_empty() {
            let named: Vec<SigmaRule> = info
                .rules
                .iter()
                .filter(|rule| loaded.contains(&rule.id))
                .filter_map(|rule| rules.get(&rule.id))
                .cloned()
                .collect();
            let counts = if info.rules.iter().any(|r| correlation_ids.contains(&r.id)) {
                Err(format!(
                    "{label}: pipelines/filters on a correlation test are not supported"
                ))
            } else {
                replay_raw_json(info_dir, &transforms, named, &documents)
                    .map_err(|e| format!("{label}: {e}"))
            };
            let counts = match counts {
                Ok(counts) => counts,
                Err(error) => {
                    r.total += 1;
                    r.failed.push(CheckFail {
                        rule_name: entry.rule_name.clone(),
                        error,
                    });
                    continue;
                }
            };
            let produced: usize = counts.values().sum();
            let mut matched: Vec<String> = counts
                .iter()
                .filter(|(_, n)| **n > 0)
                .map(|(id, _)| id.to_string())
                .collect();
            matched.sort_unstable();
            for rule in &info.rules {
                if !loaded.contains(&rule.id) {
                    continue;
                }
                r.total += 1;
                let hits = counts.get(&rule.id).copied().unwrap_or(0);
                match verdict(
                    &label,
                    rule.id,
                    hits,
                    case.match_count,
                    produced,
                    &matched.join(", "),
                ) {
                    None => r.passed += 1,
                    Some(error) => r.failed.push(CheckFail {
                        rule_name: entry.rule_name.clone(),
                        error,
                    }),
                }
            }
            continue;
        }

        let is_correlation =
            info.rules.iter().any(|r| correlation_ids.contains(&r.id)) || case.path.is_multi();
        // The `date` anchors dateless event times (RFC3164 syslog). A
        // correlation replay cannot guess it: an epoch fallback would land
        // every such event in 1970.
        let reference_secs = match sigmacatch_core::event_time::parse_date_secs(&info.date) {
            Some(secs) => secs,
            None if is_correlation => {
                r.total += 1;
                r.failed.push(CheckFail {
                    rule_name: entry.rule_name.clone(),
                    error: format!(
                        "{label}: info.yml date {:?} is not YYYY-MM-DD — a correlation replay \
                         needs it as the event-time reference",
                        info.date
                    ),
                });
                continue;
            }
            None => 0,
        };

        // Merge every file's records into one chronological stream, ordered by
        // the same time the correlation engine sees. Stable sort: equal
        // timestamps keep file and line order.
        events.sort_by_cached_key(|event| event.replay_event_time(reference_secs));

        let alerts = if is_correlation {
            let tested: HashSet<Uuid> = info
                .rules
                .iter()
                .map(|r| r.id)
                .filter(|id| correlation_ids.contains(id))
                .collect();
            engine.evaluate_with_correlations(&events, reference_secs, &tested)
        } else {
            engine.evaluate(&events)
        };
        for rule in &info.rules {
            if !loaded.contains(&rule.id) {
                // `validate_references` already failed this id; replaying it
                // would report one defect twice.
                continue;
            }
            r.total += 1;
            let hits = alerts.iter().filter(|a| a.rule_id == rule.id).count();
            match verdict(
                &label,
                rule.id,
                hits,
                case.match_count,
                alerts.len(),
                &matched_ids(&alerts),
            ) {
                None => r.passed += 1,
                Some(error) => r.failed.push(CheckFail {
                    rule_name: entry.rule_name.clone(),
                    error,
                }),
            }
        }
    }

    r
}

/// The failure of one (test case, rule) check, or `None` when it passes.
///
/// An omitted `match_count` means "at least one match"; a declared one must be
/// exact — any divergence fails, as upstream does.
fn verdict(
    label: &str,
    rule_id: Uuid,
    hits: usize,
    expected: Option<usize>,
    produced: usize,
    matched: &str,
) -> Option<String> {
    if expected.map_or(hits > 0, |n| hits == n) {
        return None;
    }
    Some(if hits == 0 {
        let others = if matched.is_empty() {
            String::new()
        } else {
            format!(" (matched: {matched})")
        };
        format!(
            "{label}: RULE NOT MATCHED — expected '{rule_id}', {produced} alert(s) produced{others}"
        )
    } else {
        format!(
            "{label}: MATCH COUNT MISMATCH — expected {} hit(s), got {hits}",
            expected.unwrap_or(1)
        )
    })
}

/// The pipelines and filters one test case declares: its own `pipelines`, or
/// the document-level list when it has none, and its `filters`.
struct Transforms<'a> {
    pipelines: &'a [String],
    filters: &'a [String],
}

impl Transforms<'_> {
    fn is_empty(&self) -> bool {
        self.pipelines.is_empty() && self.filters.is_empty()
    }
}

fn declared_transforms<'a>(
    info: &'a InfoYml,
    case: &'a sigmacatch::regression::info::TestCase,
) -> Transforms<'a> {
    Transforms {
        pipelines: case.pipelines.as_deref().unwrap_or(&info.pipelines),
        filters: case.filters.as_deref().unwrap_or(&[]),
    }
}

/// Count the matches of `rules` over the raw `documents`, compiled with only
/// the declared pipelines and filters, read from the repository.
fn replay_raw_json(
    info_dir: &Path,
    transforms: &Transforms<'_>,
    rules: Vec<SigmaRule>,
    documents: &[JsonValue],
) -> Result<std::collections::HashMap<Uuid, usize>, String> {
    let read = |kind: &str, declared: &String| -> Result<String, String> {
        let path = sigmacatch::regression::resolve_declared_path(info_dir, declared)
            .ok_or_else(|| format!("{kind} not found: {declared}"))?;
        std::fs::read_to_string(&path).map_err(|e| format!("cannot read {kind} {declared}: {e}"))
    };
    let pipelines: Vec<String> = transforms
        .pipelines
        .iter()
        .map(|p| read("pipeline", p))
        .collect::<Result<_, _>>()?;
    let filters: Vec<String> = transforms
        .filters
        .iter()
        .map(|f| read("filter", f))
        .collect::<Result<_, _>>()?;
    count_raw_json_matches(
        rules,
        &named_yaml(transforms.pipelines, &pipelines),
        &named_yaml(transforms.filters, &filters),
        documents,
    )
    .map_err(|e| e.to_string())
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
    // Before rayon starts its pool: the local offset is only readable from a
    // single-threaded process on Unix (dateless syslog times).
    sigmacatch_core::event_time::init_local_offset();

    let args: Vec<String> = std::env::args().collect();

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
            "--version" | "-V" => {
                println!("regressiondata-check {VERSION}");
                return Ok(());
            }
            other => {
                eprintln!("Unknown argument: {other}\n\n{HELP}");
                std::process::exit(2);
            }
        }
        i += 1;
    }
    // Annotations are workflow commands on stdout, which `--json` reserves
    // for the payload alone.
    if json_output && github_output {
        eprintln!("--json and --github cannot be combined\n\n{HELP}");
        std::process::exit(2);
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
        std::process::exit(1);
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

    // A self-contained root (sigmacatch's `sigma_rules_test`) carries the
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
        std::process::exit(1);
    }

    Ok(())
}

/// Reference failures between rules and regression entries.
struct ReferenceValidation {
    /// `rules[].id` values no loaded rule answers to.
    missing_rule: Vec<CheckFail>,
    /// The `info.yml` naming each entry of `missing_rule`, index for index.
    missing_rule_files: Vec<PathBuf>,
}

/// Validate the id references that replaced the rule-side
/// `regression_tests_path` in SigmaHQ/sigma#6471.
///
/// An `info.yml` names the rule(s) it tests by `id`; every one of those ids
/// must resolve to a loaded rule, or the entry can never be attributed. The
/// reverse direction is deliberately not checked: whether every `test`/`stable`
/// rule has an entry is a coverage audit of the corpus, not a validation of
/// the entries present.
fn validate_references(
    rules: &SigmahqRules,
    regression: &SigmahqRegression,
) -> ReferenceValidation {
    let mut missing_rule = Vec::new();
    let mut missing_rule_files = Vec::new();

    for (info_path, info, _entry) in regression.iter_entries() {
        for rule_ref in &info.rules {
            let is_correlation = rules.correlations().iter().any(|c| {
                c.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()) == Some(rule_ref.id)
            });
            if rules.get(&rule_ref.id).is_some() || is_correlation {
                continue;
            }
            let error = format!(
                "rule {} referenced by {} is not in the loaded rule set",
                rule_ref.id,
                info_path.display()
            );
            eprintln!("[FAIL] {error}");
            missing_rule.push(CheckFail {
                rule_name: rule_ref.id.to_string(),
                error,
            });
            missing_rule_files.push(info_path.to_path_buf());
        }
    }

    ReferenceValidation {
        missing_rule,
        missing_rule_files,
    }
}

/// A path as a GitHub annotation expects it: relative to the working
/// directory, without the leading `./`.
fn display_path(path: &Path) -> String {
    path.strip_prefix(".").unwrap_or(path).display().to_string()
}

/// Escape the message of a GitHub Actions workflow command.
fn escape_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// Escape a property (`file=`, `title=`) of a GitHub Actions workflow command.
fn escape_property(s: &str) -> String {
    escape_data(s).replace(':', "%3A").replace(',', "%2C")
}

/// One `::error` workflow command; GitHub shows it on the `info.yml` when the
/// file is known.
fn github_annotation(fail: &CheckFail, file: Option<&str>) -> String {
    let title = escape_property(&fail.rule_name);
    let message = escape_data(&fail.error);
    match file {
        Some(file) => format!(
            "::error file={},title={title}::{message}",
            escape_property(file)
        ),
        None => format!("::error title={title}::{message}"),
    }
}

/// What the step summary reports.
struct RunSummary<'a> {
    passed: usize,
    failed: &'a [CheckFail],
    failed_files: &'a [Option<String>],
    ignored: usize,
    skipped: usize,
    warnings: usize,
    pass_rate: f64,
}

/// Failures listed in the step summary; the rest is counted. GitHub caps a
/// summary at 1 MiB.
const SUMMARY_MAX_FAILURES: usize = 200;

/// The Markdown appended to `$GITHUB_STEP_SUMMARY`.
fn step_summary(s: &RunSummary<'_>) -> String {
    let cell = |v: &str| v.replace('|', "\\|").replace(['\r', '\n'], " ");
    let mut out = format!(
        "## regressiondata-check {VERSION}\n\n\
         | Passed | Failed | Ignored | Skipped | Warnings | Pass rate |\n\
         |---|---|---|---|---|---|\n\
         | {} | {} | {} | {} | {} | {:.1}% |\n",
        s.passed,
        s.failed.len(),
        s.ignored,
        s.skipped,
        s.warnings,
        s.pass_rate
    );
    if !s.failed.is_empty() {
        out.push_str("\n### Failures\n\n| Rule | File | Error |\n|---|---|---|\n");
        for (f, file) in s
            .failed
            .iter()
            .zip(s.failed_files)
            .take(SUMMARY_MAX_FAILURES)
        {
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                cell(&f.rule_name),
                file.as_deref().map(cell).unwrap_or_default(),
                cell(&f.error)
            ));
        }
        if s.failed.len() > SUMMARY_MAX_FAILURES {
            out.push_str(&format!(
                "\n…and {} more, see the step log.\n",
                s.failed.len() - SUMMARY_MAX_FAILURES
            ));
        }
    }
    out.push('\n');
    out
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
        let multi = test.path.is_multi();
        for (j, declared) in test.path.paths().iter().enumerate() {
            let where_ = if multi {
                format!("test[{i}] path[{j}]")
            } else {
                format!("test[{i}]")
            };
            let data = sigmacatch::regression::resolve_declared_path(info_dir, declared);
            match data {
                None => errors.push(format!("{where_} path not found: {declared}")),
                Some(ref data) if std::fs::metadata(data).is_ok_and(|m| m.len() == 0) => {
                    errors.push(format!("{where_} data file is empty: {declared}"));
                }
                Some(_) => {}
            }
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

/// Pair each declared path with the content read from it.
fn named_yaml<'a>(labels: &'a [String], texts: &'a [String]) -> Vec<NamedYaml<'a>> {
    labels
        .iter()
        .zip(texts)
        .map(|(label, yaml)| NamedYaml { label, yaml })
        .collect()
}

/// Read a `.log` sample: syslog lines (plain or Sysmon-for-Linux) as the
/// syslog collectors emitted them, otherwise auditd records.
///
/// A syslog program without a service mapping took the Sigma service of its
/// source file live (`auth`, `cron`); the sample keeps it as the `info.yml`
/// provider or as the file name (`auth.log` in a correlation), so it is
/// restored from there.
fn parse_log_sample(raw: &[u8], data_path: &Path, provider: &str) -> Vec<Event> {
    use sigmacatch_core::syslog_reader::{FALLBACK_SERVICES, parse_syslog_lines};
    let stem = data_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let fallback = [provider, stem]
        .into_iter()
        .find(|hint| FALLBACK_SERVICES.contains(hint));
    parse_syslog_lines(raw, fallback).unwrap_or_else(|| parse_auditd_lines(raw).0)
}

fn parse_auditd_lines(raw: &[u8]) -> (Vec<Event>, usize) {
    sigmacatch_core::audit_reader::parse_auditd_lines(raw)
}

#[cfg(test)]
fn parse_json_events(raw: &[u8], provider: &str) -> Vec<Event> {
    json_values_to_events(parse_json_values(raw), provider)
}

/// Append `items` to `into` and return how many there were.
fn extend_counted<T>(into: &mut Vec<T>, items: Vec<T>) -> usize {
    let count = items.len();
    into.extend(items);
    count
}

/// The JSON documents of a sample: one pretty-printed document or NDJSON — the
/// stream deserializer walks concatenated values without depending on line
/// boundaries. A malformed sample yields none.
fn parse_json_values(raw: &[u8]) -> Vec<JsonValue> {
    serde_json::Deserializer::from_slice(raw)
        .into_iter::<JsonValue>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_default()
}

/// Turn JSON documents into replayable events.
fn json_values_to_events(values: Vec<JsonValue>, provider: &str) -> Vec<Event> {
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

    #[test]
    fn github_annotation_escapes_the_message_and_the_properties() {
        let fail = CheckFail {
            rule_name: "a,b:c".to_string(),
            error: "100% wrong\nsecond line".to_string(),
        };
        assert_eq!(
            github_annotation(&fail, Some("regression_data/x,y/info.yml")),
            "::error file=regression_data/x%2Cy/info.yml,title=a%2Cb%3Ac::100%25 wrong%0Asecond line"
        );
        assert_eq!(
            github_annotation(&fail, None),
            "::error title=a%2Cb%3Ac::100%25 wrong%0Asecond line"
        );
    }

    #[test]
    fn display_path_drops_the_leading_current_dir() {
        assert_eq!(
            display_path(Path::new("./regression_data/a/info.yml")),
            "regression_data/a/info.yml"
        );
        assert_eq!(display_path(Path::new("sigma/x.yml")), "sigma/x.yml");
    }

    #[test]
    fn step_summary_counts_and_lists_failures_with_escaped_cells() {
        let failed = vec![CheckFail {
            rule_name: "rule|one".to_string(),
            error: "bad\nthing".to_string(),
        }];
        let files = vec![Some("regression_data/r/info.yml".to_string())];
        let md = step_summary(&RunSummary {
            passed: 3,
            failed: &failed,
            failed_files: &files,
            ignored: 0,
            skipped: 1,
            warnings: 2,
            pass_rate: 75.0,
        });
        assert!(md.starts_with(&format!("## regressiondata-check {VERSION}\n")));
        assert!(md.contains("| 3 | 1 | 0 | 1 | 2 | 75.0% |"), "{md}");
        assert!(
            md.contains("| rule\\|one | regression_data/r/info.yml | bad thing |"),
            "{md}"
        );
    }

    #[test]
    fn step_summary_caps_the_failure_list() {
        let failed: Vec<CheckFail> = (0..SUMMARY_MAX_FAILURES + 5)
            .map(|i| CheckFail {
                rule_name: format!("r{i}"),
                error: "e".to_string(),
            })
            .collect();
        let files = vec![None; failed.len()];
        let md = step_summary(&RunSummary {
            passed: 0,
            failed: &failed,
            failed_files: &files,
            ignored: 0,
            skipped: 0,
            warnings: 0,
            pass_rate: 0.0,
        });
        assert_eq!(md.matches("| e |").count(), SUMMARY_MAX_FAILURES);
        assert!(md.contains("…and 5 more"), "{md}");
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

        let rv = validate_references(&rules, &regression);
        assert_eq!(rv.missing_rule.len(), 1, "dangling id must be reported");
        assert!(
            rv.missing_rule[0]
                .error
                .contains("cccccccc-cccc-4ccc-9ccc-cccccccccccc")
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

    /// Run the whole entry check the way `main` does.
    fn run_entry_check(rules: &SigmahqRules, regression: &SigmahqRegression) -> EntryResult {
        let engine = DetectionEngine::new(rules).expect("engine builds");
        let loaded: HashSet<Uuid> = rules
            .iter()
            .filter_map(|rule| rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()))
            .collect();
        check_entry(
            0,
            regression,
            rules,
            &engine,
            &loaded,
            &HashSet::new(),
            false,
        )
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

    /// Build a `temporal_ordered` A-then-B correlation tree whose two sample
    /// files list B (later) first and A (earlier) second, with `date`.
    fn ordered_correlation_tree(tmp: &Path, date: &str) -> (SigmahqRules, SigmahqRegression) {
        let sigma_root = tmp.join("sigma");
        let rules_dir = sigma_root.join("rules");
        let info_dir = sigma_root.join("regression_data/rules/test/ordered");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::create_dir_all(&info_dir).unwrap();
        for (name, id, event_id) in [
            ("a", "11111111-1111-1111-1111-111111111111", 1),
            ("b", "22222222-2222-2222-2222-222222222222", 2),
        ] {
            write_file(
                &rules_dir.join(format!("{name}.yml")),
                &format!(
                    "title: Rule {name}\nid: {id}\nstatus: stable\nlevel: low\nlogsource:\n  \
                     product: windows\ndetection:\n  selection:\n    event_id: {event_id}\n  \
                     condition: selection\n"
                ),
            );
        }
        write_file(
            &rules_dir.join("corr.yml"),
            "title: A then B\nid: 77777777-7777-4777-8777-777777777777\nstatus: experimental\n\
             correlation:\n  type: temporal_ordered\n  rules:\n    - \
             11111111-1111-1111-1111-111111111111\n    - 22222222-2222-2222-2222-222222222222\n  \
             timespan: 5m\n  condition:\n    gte: 2\n",
        );
        write_file(
            &info_dir.join("info.yml"),
            &format!(
                "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: {date}\n\
                 author: test\nrules:\n    - id: 77777777-7777-4777-8777-777777777777\n\
                 test_cases:\n    - name: test\n      type: json\n      match_count: 1\n      \
                 path:\n          - regression_data/rules/test/ordered/b.json\n          - \
                 regression_data/rules/test/ordered/a.json\n"
            ),
        );
        write_file(
            &info_dir.join("b.json"),
            "{\"event_id\":2,\"UtcTime\":\"2026-01-01 00:00:02.000\"}\n",
        );
        write_file(
            &info_dir.join("a.json"),
            "{\"event_id\":1,\"UtcTime\":\"2026-01-01 00:00:01.000\"}\n",
        );
        let rules = SigmahqRules::new_from_path_with_correlations(
            &sigma_root,
            sigmacatch_core::rule::CorrelationLoadConfig {
                enabled: true,
                max_timespan_secs: u64::MAX,
                event_count_max: usize::MAX,
            },
        )
        .unwrap();
        let regression =
            SigmahqRegression::new_from_path(&sigma_root.join("regression_data")).unwrap();
        (rules, regression)
    }

    fn check_correlation_entry(
        rules: &SigmahqRules,
        regression: &SigmahqRegression,
    ) -> EntryResult {
        let (engine, failed) = DetectionEngine::new_lenient(rules).unwrap();
        assert!(failed.is_empty());
        let correlation_ids: HashSet<Uuid> = rules
            .correlations()
            .iter()
            .filter_map(|c| c.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()))
            .collect();
        let mut loaded: HashSet<Uuid> = rules
            .iter()
            .filter_map(|rule| rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()))
            .collect();
        loaded.extend(correlation_ids.iter().copied());
        check_entry(
            0,
            regression,
            rules,
            &engine,
            &loaded,
            &correlation_ids,
            false,
        )
    }

    /// The sample files are replayed by event time, not in `path` order: an
    /// order-sensitive correlation fires although B's file is listed first.
    #[test]
    fn correlation_entry_orders_events_across_files() {
        let tmp = fresh_tmp("regressiondata-check-correlation-ordered");
        let (rules, regression) = ordered_correlation_tree(&tmp, "2026-01-01");
        let r = check_correlation_entry(&rules, &regression);
        assert_eq!((r.total, r.passed), (1, 1), "failed: {:?}", r.failed);
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// Write a one-rule tree whose `info.yml` tests `rule_yaml` against
    /// `sample` (`type: log`, provider `provider`).
    fn log_entry_tree(tmp: &Path, rule_yaml: &str, provider: &str, sample: &str) -> PathBuf {
        let sigma_root = tmp.join("sigma");
        let rules_dir = sigma_root.join("rules");
        let info_dir = sigma_root.join("regression_data/rules/test/log");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::create_dir_all(&info_dir).unwrap();
        write_file(&rules_dir.join("rule.yml"), rule_yaml);
        write_file(
            &info_dir.join("info.yml"),
            &format!(
                "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\n\
                 author: test\nrules:\n    - id: 11111111-1111-1111-1111-111111111111\n\
                 test_cases:\n    - name: test\n      type: log\n      provider: {provider}\n      \
                 match_count: 1\n      path: regression_data/rules/test/log/sample.log\n"
            ),
        );
        write_file(&info_dir.join("sample.log"), sample);
        sigma_root
    }

    fn check_log_entry(sigma_root: &Path) -> EntryResult {
        let rules = SigmahqRules::new_from_path(sigma_root).unwrap();
        let regression =
            SigmahqRegression::new_from_path(&sigma_root.join("regression_data")).unwrap();
        run_entry_check(&rules, &regression)
    }

    /// A syslog `.log` sample is replayed with the syslog reader, not the
    /// auditd parser (which would read no event from it).
    #[test]
    fn syslog_sample_is_replayed() {
        let tmp = fresh_tmp("regressiondata-check-syslog-sample");
        let root = log_entry_tree(
            &tmp,
            "title: SSH Failure\nid: 11111111-1111-1111-1111-111111111111\nstatus: stable\n\
             level: low\nlogsource:\n  product: linux\n  service: sshd\ndetection:\n  \
             keywords:\n    - 'Failed password'\n  condition: keywords\n",
            "sshd",
            "Jan  1 10:00:00 host sshd[1]: Failed password for root from 1.2.3.4\n",
        );
        let r = check_log_entry(&root);
        assert_eq!((r.total, r.passed), (1, 1), "failed: {:?}", r.failed);
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// An unmapped program from the authpriv file took the `auth` service
    /// live; the `info.yml` provider restores it at replay.
    #[test]
    fn syslog_sample_restores_the_fallback_service() {
        let tmp = fresh_tmp("regressiondata-check-syslog-auth");
        let root = log_entry_tree(
            &tmp,
            "title: Su Session\nid: 11111111-1111-1111-1111-111111111111\nstatus: stable\n\
             level: low\nlogsource:\n  product: linux\n  service: auth\ndetection:\n  \
             keywords:\n    - 'session opened'\n  condition: keywords\n",
            "auth",
            "Jan  1 10:00:00 host su[2]: pam_unix(su:session): session opened\n",
        );
        let r = check_log_entry(&root);
        assert_eq!((r.total, r.passed), (1, 1), "failed: {:?}", r.failed);
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// A Linux correlation over auditd then sshd: the timed auditd record and
    /// the dateless syslog line (read in UTC) are ordered across the two files.
    #[test]
    fn correlation_entry_mixes_auditd_and_dateless_syslog() {
        let tmp = fresh_tmp("regressiondata-check-correlation-linux");
        let sigma_root = tmp.join("sigma");
        let rules_dir = sigma_root.join("rules");
        let info_dir = sigma_root.join("regression_data/rules/test/linux");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::create_dir_all(&info_dir).unwrap();
        write_file(
            &rules_dir.join("exec.yml"),
            "title: Passwd Exec\nid: 11111111-1111-1111-1111-111111111111\nstatus: stable\n\
             level: low\nlogsource:\n  product: linux\n  service: auditd\ndetection:\n  \
             selection:\n    type: EXECVE\n    a0: passwd\n  condition: selection\n",
        );
        write_file(
            &rules_dir.join("ssh.yml"),
            "title: SSH Failure\nid: 22222222-2222-2222-2222-222222222222\nstatus: stable\n\
             level: low\nlogsource:\n  product: linux\n  service: sshd\ndetection:\n  \
             keywords:\n    - 'Failed password'\n  condition: keywords\n",
        );
        write_file(
            &rules_dir.join("corr.yml"),
            "title: Passwd then SSH failure\nid: 77777777-7777-4777-8777-777777777777\n\
             status: experimental\ncorrelation:\n  type: temporal_ordered\n  rules:\n    - \
             11111111-1111-1111-1111-111111111111\n    - 22222222-2222-2222-2222-222222222222\n  \
             timespan: 5m\n  condition:\n    gte: 2\n",
        );
        write_file(
            &info_dir.join("info.yml"),
            "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\n\
             author: test\nrules:\n    - id: 77777777-7777-4777-8777-777777777777\n\
             test_cases:\n    - name: test\n      type: log\n      provider: auditd\n      \
             match_count: 1\n      path:\n          - regression_data/rules/test/linux/sshd.log\n\
             \x20         - regression_data/rules/test/linux/audit.log\n",
        );
        // 2026-01-01T00:00:00Z, then the SSH failure 30 s later (UTC).
        write_file(
            &info_dir.join("audit.log"),
            "type=EXECVE msg=audit(1767225600.000:1): argc=1 a0=\"passwd\"\n",
        );
        write_file(
            &info_dir.join("sshd.log"),
            "Jan  1 00:00:30 host sshd[1]: Failed password for root from 1.2.3.4\n",
        );
        let rules = SigmahqRules::new_from_path_with_correlations(
            &sigma_root,
            sigmacatch_core::rule::CorrelationLoadConfig {
                enabled: true,
                max_timespan_secs: u64::MAX,
                event_count_max: usize::MAX,
            },
        )
        .unwrap();
        let regression =
            SigmahqRegression::new_from_path(&sigma_root.join("regression_data")).unwrap();
        let r = check_correlation_entry(&rules, &regression);
        assert_eq!((r.total, r.passed), (1, 1), "failed: {:?}", r.failed);
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// A correlation replay needs `date` as its event-time reference.
    #[test]
    fn correlation_entry_with_an_invalid_date_fails() {
        let tmp = fresh_tmp("regressiondata-check-correlation-bad-date");
        let (rules, regression) = ordered_correlation_tree(&tmp, "someday");
        let r = check_correlation_entry(&rules, &regression);
        assert_eq!(r.passed, 0);
        assert!(
            r.failed
                .iter()
                .any(|f| f.error.contains("is not YYYY-MM-DD")),
            "{:?}",
            r.failed
        );
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// `validate_references` resolves a correlation id named in `rules[].id`.
    #[test]
    fn validate_references_accepts_a_correlation_id() {
        let tmp = fresh_tmp("regressiondata-check-correlation-refs");
        let (rules, regression) = ordered_correlation_tree(&tmp, "2026-01-01");
        let rv = validate_references(&rules, &regression);
        assert!(rv.missing_rule.is_empty(), "{:?}", rv.missing_rule);
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// A correlation entry lists one file per Path; the checker merges their
    /// events by time and counts the correlation firing (not the base events).
    #[test]
    fn correlation_entry_replays_merged_path_list() {
        let tmp = fresh_tmp("regressiondata-check-correlation-paths");
        let sigma_root = tmp.join("sigma");
        let rules_dir = sigma_root.join("rules");
        let info_dir = sigma_root.join("regression_data/rules/test/corr");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::create_dir_all(&info_dir).unwrap();
        write_file(
            &rules_dir.join("base.yml"),
            "title: Base\nid: 11111111-1111-1111-1111-111111111111\nstatus: stable\n\
             level: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    \
             event_id: 1\n  condition: selection\n",
        );
        write_file(
            &rules_dir.join("corr.yml"),
            "title: Burst\nid: 55555555-5555-5555-5555-555555555555\nstatus: experimental\n\
             correlation:\n  type: event_count\n  rules:\n    - \
             11111111-1111-1111-1111-111111111111\n  timespan: 5m\n  condition:\n    gte: 2\n",
        );
        write_file(
            &info_dir.join("info.yml"),
            "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\n\
             author: test\nrules:\n    - id: 55555555-5555-5555-5555-555555555555\n\
             test_cases:\n    - name: test\n      type: json\n      match_count: 1\n      path:\n\
             \x20         - regression_data/rules/test/corr/a.json\n\
             \x20         - regression_data/rules/test/corr/b.json\n",
        );
        // Deliberately out of chronological order across the two files.
        write_file(
            &info_dir.join("a.json"),
            "{\"event_id\":1,\"UtcTime\":\"2026-01-01 00:00:02.000\"}\n",
        );
        write_file(
            &info_dir.join("b.json"),
            "{\"event_id\":1,\"UtcTime\":\"2026-01-01 00:00:01.000\"}\n",
        );

        let rules = SigmahqRules::new_from_path_with_correlations(
            &sigma_root,
            sigmacatch_core::rule::CorrelationLoadConfig {
                enabled: true,
                max_timespan_secs: u64::MAX,
                event_count_max: usize::MAX,
            },
        )
        .unwrap();
        let regression =
            SigmahqRegression::new_from_path(&sigma_root.join("regression_data")).unwrap();
        let (engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();
        assert!(failed.is_empty());
        let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
        let mut loaded: HashSet<Uuid> = rules
            .iter()
            .filter_map(|rule| rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()))
            .collect();
        loaded.insert(corr_id);
        let correlation_ids: HashSet<Uuid> = [corr_id].into_iter().collect();

        let r = check_entry(
            0,
            &regression,
            &rules,
            &engine,
            &loaded,
            &correlation_ids,
            false,
        );
        assert_eq!((r.total, r.passed), (1, 1), "failed: {:?}", r.failed);

        fs::remove_dir_all(&tmp).unwrap();
    }

    /// An absence sample holds only the positive event; the checker advances
    /// the correlation clock past the deadline at the end of the replay.
    #[test]
    fn correlation_entry_absence_fires_at_end_of_replay() {
        let tmp = fresh_tmp("regressiondata-check-correlation-absence");
        let sigma_root = tmp.join("sigma");
        let rules_dir = sigma_root.join("rules");
        let info_dir = sigma_root.join("regression_data/rules/test/absence");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::create_dir_all(&info_dir).unwrap();
        write_file(
            &rules_dir.join("a.yml"),
            "title: Rule A\nname: rule_a\nid: 11111111-1111-1111-1111-111111111111\n\
             status: stable\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  \
             selection:\n    event_id: 1\n  condition: selection\n",
        );
        write_file(
            &rules_dir.join("b.yml"),
            "title: Rule B\nname: rule_b\nid: 22222222-2222-2222-2222-222222222222\n\
             status: stable\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  \
             selection:\n    event_id: 2\n  condition: selection\n",
        );
        write_file(
            &rules_dir.join("corr.yml"),
            "title: Missing B\nid: 88888888-8888-4888-8888-888888888888\n\
             status: experimental\ncorrelation:\n  type: temporal\n  rules:\n    - rule_a\n    \
             - rule_b\n  timespan: 5m\n  condition: rule_a and not rule_b\n",
        );
        write_file(
            &info_dir.join("info.yml"),
            "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\n\
             author: test\nrules:\n    - id: 88888888-8888-4888-8888-888888888888\n\
             test_cases:\n    - name: test\n      type: json\n      match_count: 1\n      \
             path: regression_data/rules/test/absence/a.json\n",
        );
        write_file(
            &info_dir.join("a.json"),
            "{\"event_id\":1,\"UtcTime\":\"2026-01-01 00:00:01.000\"}\n",
        );

        let rules = SigmahqRules::new_from_path_with_correlations(
            &sigma_root,
            sigmacatch_core::rule::CorrelationLoadConfig {
                enabled: true,
                max_timespan_secs: u64::MAX,
                event_count_max: usize::MAX,
            },
        )
        .unwrap();
        let regression =
            SigmahqRegression::new_from_path(&sigma_root.join("regression_data")).unwrap();
        let (engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();
        assert!(failed.is_empty());
        let corr_id = Uuid::parse_str("88888888-8888-4888-8888-888888888888").unwrap();
        let loaded: HashSet<Uuid> = std::iter::once(corr_id).collect();
        let correlation_ids = loaded.clone();

        let r = check_entry(
            0,
            &regression,
            &rules,
            &engine,
            &loaded,
            &correlation_ids,
            false,
        );
        assert_eq!((r.total, r.passed), (1, 1), "failed: {:?}", r.failed);

        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn match_count_equal_to_the_hit_count_passes() {
        let tmp = std::env::temp_dir().join("regressiondata-check-test-mc-ok");
        let _ = fs::remove_dir_all(&tmp);

        let (rules, regression) = setup_match_count(&tmp, Some(1));
        assert_eq!(detect_hits(&rules, &regression), 1, "one matching event");

        let r = run_entry_check(&rules, &regression);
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

            let r = run_entry_check(&rules, &regression);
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
        let r = run_entry_check(&rules, &regression);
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
        let r = run_entry_check(&rules, &regression);
        assert_eq!(r.passed, 0, "no hit must fail without a declared count");
        assert_eq!(r.failed.len(), 1, "{:?}", r.failed);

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

    /// A JSON case that declares pipelines/filters (#193) is replayed on the raw
    /// documents with exactly those: the declared mapping decides the match,
    /// a broken one fails, and a filter removes the events it excludes. The
    /// rule is found whatever the case of the id in its file (#219).
    #[test]
    fn json_case_is_replayed_with_its_declared_pipelines_and_filters() {
        const RULE: &str = "title: Amsi\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nstatus: test\n\
            level: high\nlogsource:\n  category: process_creation\n  product: windows\n\
            detection:\n  selection:\n    CommandLine|contains: amsi\n  condition: selection\n";
        const FILTER: &str = "title: Not svc\nid: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb\n\
            logsource:\n  category: process_creation\n  product: windows\n\
            filter:\n  rules:\n    - aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\n\
            \x20 selection:\n    Event.EventData.User: svc\n  condition: not selection\n";
        let pipeline = |target: &str| {
            format!(
                "name: map\npriority: 100\ntransformations:\n    - id: map\n\
                 \x20     type: field_name_mapping\n      mapping:\n\
                 \x20         CommandLine: {target}\n"
            )
        };
        let info = |match_count: usize, filter: bool| {
            let filters = if filter {
                "      filters:\n          - regression_data/filters/not_svc.yml\n"
            } else {
                ""
            };
            format!(
                "id: {ROOT_ID}\ndescription: N/A\ndate: 2025-12-25\nauthor: t\n\
                 rules:\n    - id: {ENTRY_ID}\n\
                 test_cases:\n    - name: Positive Detection Test\n      type: json\n\
                 \x20     match_count: {match_count}\n      pipelines:\n\
                 \x20         - regression_data/pipelines/map.yml\n{filters}\
                 \x20     path: {ENTRY_REL}/{ENTRY_ID}.json\n"
            )
        };
        let run_rule = |name: &str, rule: &str, target: &str, match_count: usize, filter: bool| {
            let tmp = fresh_tmp(name);
            let (_, sigma_root, dir) = setup_entry(&tmp, &info(match_count, filter), &[]);
            write_file(&sigma_root.join("rules").join("amsi.yml"), rule);
            write_file(
                &sigma_root.join("regression_data/pipelines/map.yml"),
                &pipeline(target),
            );
            write_file(
                &sigma_root.join("regression_data/filters/not_svc.yml"),
                FILTER,
            );
            write_file(
                &dir.join(format!("{ENTRY_ID}.json")),
                "{\"Event\":{\"EventData\":{\"CommandLine\":\"amsi\",\"User\":\"alice\"}}}\n\
                 {\"Event\":{\"EventData\":{\"CommandLine\":\"amsi\",\"User\":\"svc\"}}}\n",
            );
            let rules = SigmahqRules::new_from_path(&sigma_root).unwrap();
            let regression =
                SigmahqRegression::new_from_path(&sigma_root.join("regression_data")).unwrap();
            let r = run_entry_check(&rules, &regression);
            fs::remove_dir_all(&tmp).unwrap();
            r
        };
        let run = |name: &str, target: &str, match_count: usize, filter: bool| {
            run_rule(name, RULE, target, match_count, filter)
        };

        let r = run("rdc-193-mapped", "Event.EventData.CommandLine", 2, false);
        assert_eq!((r.passed, r.failed.len()), (1, 0), "{:?}", r.failed);

        let r = run("rdc-193-broken", "Event.EventData.Nope", 2, false);
        assert_eq!(r.failed.len(), 1);
        assert!(
            r.failed[0].error.contains("RULE NOT MATCHED"),
            "{:?}",
            r.failed
        );

        let r = run("rdc-193-filtered", "Event.EventData.CommandLine", 1, true);
        assert_eq!((r.passed, r.failed.len()), (1, 0), "{:?}", r.failed);

        let upper = RULE.replace(ENTRY_ID, &ENTRY_ID.to_uppercase());
        let r = run_rule(
            "rdc-219-upper",
            &upper,
            "Event.EventData.CommandLine",
            2,
            false,
        );
        assert_eq!((r.passed, r.failed.len()), (1, 0), "{:?}", r.failed);
    }

    /// A correlation test lists one file per Path under `path`. Validation
    /// checks every element; replay reports the multi-path test explicitly
    /// instead of silently checking only the first file.
    #[test]
    fn validate_declared_tests_checks_every_path_of_a_list() {
        let tmp = fresh_tmp("regressiondata-check-test-path-list");
        let list_info = format!(
            "id: {ROOT_ID}\ndescription: N/A\ndate: 2025-12-25\nauthor: t\n\
             rules:\n    - id: {ENTRY_ID}\n\
             test_cases:\n    - name: Positive Detection Test\n      type: json\n      match_count: 1\n\
             \x20     path:\n          - {ENTRY_REL}/a.json\n          - {ENTRY_REL}/b.json\n"
        );
        let (regression, _sigma_root, dir) = setup_entry(&tmp, &list_info, &["a.json", "b.json"]);
        let info = regression.get_info(0).unwrap();
        assert_eq!(validate_declared_tests(info, &dir), Vec::<String>::new());
        assert!(info.test_cases[0].path.is_multi());

        // One missing element must fail, naming its position.
        fs::remove_file(dir.join("b.json")).unwrap();
        let errors = validate_declared_tests(info, &dir);
        assert_eq!(errors.len(), 1);
        assert!(
            errors[0].contains("path[1]") && errors[0].contains("b.json"),
            "got: {errors:?}"
        );
        fs::remove_dir_all(&tmp).unwrap();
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
