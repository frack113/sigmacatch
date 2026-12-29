// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Validation of one `info.yml` entry: references, declared files, replay.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde_json::Value as JsonValue;
use sigma_regression::indent::{canonical_indent, yaml_lines};
use sigmacatch_core::regression::DataFormat;
use sigmacatch_core::regression::info::InfoYml;
use sigmacatch_core::regression::logtype::{LogType, is_sigma_spec_type};
use sigmacatch_core::rule::{SigmaRule, SigmahqRules};
use sigmacatch_detection::{DetectionEngine, NamedYaml, count_raw_json_matches};
use sigmacatch_output_regression::SigmahqRegression;
use uuid::Uuid;

use crate::report::{CaseCount, CheckFail, EntryResult};
use crate::sample::{
    extend_counted, json_values_to_events, parse_json_sample, parse_log_sample,
    validate_json_auxiliary,
};

/// Shared state one entry replay reads: the rule set under test (the subset the
/// engine was built from), that engine, the ids the replay can attribute a hit
/// to, and the raw `info.yml` texts so the layout check costs no second read.
pub(crate) struct Replay<'a> {
    pub(crate) rules: &'a SigmahqRules,
    pub(crate) engine: &'a DetectionEngine,
    pub(crate) loaded: &'a HashSet<Uuid>,
    pub(crate) correlation_ids: &'a HashSet<Uuid>,
    pub(crate) raw_info: &'a HashMap<PathBuf, String>,
}

/// Validate one regression entry against the engine. Pure with respect to
/// shared state: nothing is printed, the caller reports the result.
pub(crate) fn check_entry(
    idx: usize,
    regression: &SigmahqRegression,
    replay: &Replay<'_>,
) -> EntryResult {
    let rules = replay.rules;
    let engine = replay.engine;
    let loaded = replay.loaded;
    let correlation_ids = replay.correlation_ids;
    let mut r = EntryResult::default();
    let entry = match regression.get_entry(idx) {
        Some(e) => e,
        None => {
            r.total += 1;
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
    if let Some(indent_err) = validate_yaml_indentation(idx, regression, replay.raw_info) {
        r.total += 1;
        r.failed.push(CheckFail {
            rule_name: entry.rule_name.clone(),
            error: indent_err,
        });
        return r;
    }

    // An entry with no test case at all (`cisco_cli_dot1x_disabled` upstream)
    // has nothing to replay: the upstream runner skips it, so this tool skips
    // it too — one skipped check, so the file reports as SKIP — and the caller
    // warns once instead of failing a file the upstream CI passes.
    if regression
        .get_info(idx)
        .is_some_and(|i| i.test_cases.is_empty())
    {
        r.total += 1;
        r.skipped += 1;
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

    // Every declared sample must resolve — not only the first one:
    // `RegressionEntry` carries no sample path (only the format derived from
    // the first case), and the replay loops over `info.test_cases`.
    let errs = validate_declared_tests(info, info_dir);
    if !errs.is_empty() {
        r.total += 1;
        r.failed.push(CheckFail {
            rule_name: entry.rule_name.clone(),
            error: errs.join("; "),
        });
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
            match sigmacatch_core::regression::resolve_declared_path(info_dir, declared) {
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
                LogType::Evtx => {
                    match sigmacatch_core::evtx_reader::parse_evtx_bytes_replay(&raw) {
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
                    }
                }
                LogType::Log => extend_counted(
                    &mut events,
                    parse_log_sample(&raw, data_path, &case.provider),
                ),
                // A JSON sample is held to the same layout as the auxiliary
                // export and parsed in the same pass: one read, one parse.
                LogType::Json => match parse_json_sample(&raw, data_path) {
                    Ok(values) if !transforms.is_empty() => extend_counted(&mut documents, values),
                    Ok(values) => {
                        extend_counted(&mut events, json_values_to_events(values, &case.provider))
                    }
                    Err(err) => {
                        r.total += 1;
                        r.failed.push(CheckFail {
                            rule_name: entry.rule_name.clone(),
                            error: format!("{label}: {err}"),
                        });
                        sample_failed = true;
                        break;
                    }
                },
                LogType::Raw => {
                    r.skipped += 1;
                    r.total += 1;
                    raw_skipped = true;
                    break;
                }
            };

            if produced == 0 {
                r.total += 1;
                r.failed.push(CheckFail {
                    rule_name: entry.rule_name.clone(),
                    error: format!("{label}: EMPTY — no events produced from {declared}"),
                });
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
                let failure = verdict(
                    &label,
                    rule.id,
                    hits,
                    case.match_count,
                    produced,
                    &matched.join(", "),
                );
                r.cases.push(CaseCount {
                    test: label.clone(),
                    rule_id: rule.id,
                    hits,
                    expected: case.match_count,
                    passed: failure.is_none(),
                });
                match failure {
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

        // A correlation sees the events in time order: merge every file's
        // records into one chronological stream, ordered by the same time the
        // correlation engine sees (stable sort: equal timestamps keep file and
        // line order). A plain detection is per-event and order-independent, so
        // it skips the sort and the per-event alert payloads: the engine counts
        // hits per rule id, one bounded chunk of events at a time.
        let counts = if is_correlation {
            events.sort_by_cached_key(|event| event.replay_event_time(reference_secs));
            let tested: HashSet<Uuid> = info
                .rules
                .iter()
                .map(|r| r.id)
                .filter(|id| correlation_ids.contains(id))
                .collect();
            let mut counts: HashMap<Uuid, usize> = HashMap::new();
            for alert in engine.evaluate_with_correlations(&events, reference_secs, &tested) {
                *counts.entry(alert.rule_id).or_default() += 1;
            }
            counts
        } else {
            engine.count_matches(&events)
        };
        let produced: usize = counts.values().sum();
        let matched = matched_count_ids(&counts);
        for rule in &info.rules {
            if !loaded.contains(&rule.id) {
                // `validate_references` already failed this id; replaying it
                // would report one defect twice.
                continue;
            }
            r.total += 1;
            let hits = counts.get(&rule.id).copied().unwrap_or(0);
            let failure = verdict(&label, rule.id, hits, case.match_count, produced, &matched);
            r.cases.push(CaseCount {
                test: label.clone(),
                rule_id: rule.id,
                hits,
                expected: case.match_count,
                passed: failure.is_none(),
            });
            match failure {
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
pub(crate) fn verdict(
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
pub(crate) struct Transforms<'a> {
    pub(crate) pipelines: &'a [String],
    pub(crate) filters: &'a [String],
}

impl Transforms<'_> {
    fn is_empty(&self) -> bool {
        self.pipelines.is_empty() && self.filters.is_empty()
    }
}

pub(crate) fn declared_transforms<'a>(
    info: &'a InfoYml,
    case: &'a sigmacatch_core::regression::info::TestCase,
) -> Transforms<'a> {
    Transforms {
        pipelines: case.pipelines.as_deref().unwrap_or(&info.pipelines),
        filters: case.filters.as_deref().unwrap_or(&[]),
    }
}

/// Count the matches of `rules` over the raw `documents`, compiled with only
/// the declared pipelines and filters, read from the repository.
pub(crate) fn replay_raw_json(
    info_dir: &Path,
    transforms: &Transforms<'_>,
    rules: Vec<SigmaRule>,
    documents: &[JsonValue],
) -> Result<std::collections::HashMap<Uuid, usize>, String> {
    let read = |kind: &str, declared: &String| -> Result<String, String> {
        let path = sigmacatch_core::regression::resolve_declared_path(info_dir, declared)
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
pub(crate) fn structural_problem(path: &Path, logtype: LogType) -> Option<String> {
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
pub(crate) fn resolve_case_logtype(declared: &str, path: &Path, fallback: LogType) -> LogType {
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

/// Comma-separated ids of the rules that matched, for failure reports.
pub(crate) fn matched_count_ids(counts: &HashMap<Uuid, usize>) -> String {
    let mut ids: Vec<String> = counts
        .iter()
        .filter(|(_, n)| **n > 0)
        .map(|(id, _)| id.to_string())
        .collect();
    ids.sort_unstable();
    ids.join(", ")
}

/// Reference failures between rules and regression entries.
pub(crate) struct ReferenceValidation {
    /// `rules[].id` values no loaded rule answers to.
    pub(crate) missing_rule: Vec<CheckFail>,
    /// The `info.yml` naming each entry of `missing_rule`, index for index.
    pub(crate) missing_rule_files: Vec<PathBuf>,
}

/// Validate the id references that replaced the rule-side
/// `regression_tests_path` in SigmaHQ/sigma#6471.
///
/// An `info.yml` names the rule(s) it tests by `id`; every one of those ids
/// must resolve to a loaded rule, or the entry can never be attributed. The
/// reverse direction is deliberately not checked: whether every `test`/`stable`
/// rule has an entry is a coverage audit of the corpus, not a validation of
/// the entries present.
pub(crate) fn validate_references(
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

/// Count the declared `type` values that the SigmaHQ regression spec does not
/// accept, keyed by type.
///
/// sigmacatch records line-oriented Linux data as `log` and only reads legacy
/// `raw` entries (never generated). Both are sigmacatch extensions: `log`
/// entries validate and replay here, `raw` entries are accepted and counted as
/// skipped, and the upstream runner skips them both as an unknown test type.
/// Grouping by type keeps a Linux run — hundreds of `log` entries — down to
/// one warning line instead of burying the real failures.
pub(crate) fn out_of_spec_types(regression: &SigmahqRegression) -> BTreeMap<&str, usize> {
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
/// `RegressionEntry` carries no sample path — only the format derived from the
/// first test case — so the upstream `type: json` + `pipelines` second entry
/// used to be parsed and then never looked at: a `path` that does not resolve,
/// a data file that never landed, or a pipeline that is missing all passed
/// unnoticed here, while the upstream runner fails the test. Report them with
/// an explicit message instead of letting `sigma convert` fail later with an
/// unrelated error.
///
/// Paths resolve relative to the `info.yml` directory, then to each of its
/// ancestors — the upstream runner's `get_absolute_path` walk, which is what
/// makes a sigma-root-relative `regression_data/pipelines/x.yml` work from a
/// rule directory.
pub(crate) fn validate_declared_tests(info: &InfoYml, info_dir: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    for (i, test) in info.test_cases.iter().enumerate() {
        let multi = test.path.is_multi();
        for (j, declared) in test.path.paths().iter().enumerate() {
            let where_ = if multi {
                format!("test[{i}] path[{j}]")
            } else {
                format!("test[{i}]")
            };
            let data = sigmacatch_core::regression::resolve_declared_path(info_dir, declared);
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
                if sigmacatch_core::regression::resolve_declared_path(info_dir, file).is_none() {
                    errors.push(format!("test[{i}] {kind}[{j}] not found: {file}"));
                }
            }
        }
    }
    errors
}

/// Pair each declared path with the content read from it.
pub(crate) fn named_yaml<'a>(labels: &'a [String], texts: &'a [String]) -> Vec<NamedYaml<'a>> {
    labels
        .iter()
        .zip(texts)
        .map(|(label, yaml)| NamedYaml { label, yaml })
        .collect()
}

pub(crate) fn validate_yaml_indentation(
    idx: usize,
    regression: &SigmahqRegression,
    raw_info: &HashMap<PathBuf, String>,
) -> Option<String> {
    let info_path = regression.get_info_path(idx)?;
    // The loader already read this file once and parsed the model from this
    // exact text, so the pair is coherent. A caller that built the regression
    // index another way gets a fresh read and parse instead of a stale model.
    let reread;
    let reparsed;
    let (raw, info): (&str, &InfoYml) = match raw_info.get(info_path) {
        Some(raw) => (raw.as_str(), regression.get_info(idx)?),
        None => {
            let path = sigmacatch_core::regression::long_path(info_path);
            reread = match std::fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => return Some(format!("cannot read {}: {e}", info_path.display())),
            };
            reparsed = match InfoYml::parse(&reread) {
                Ok(i) => i,
                Err(e) => return Some(format!("cannot parse {}: {e}", info_path.display())),
            };
            (reread.as_str(), &reparsed)
        }
    };
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let canonical = match info.canonical_yaml() {
        Ok(c) => c,
        Err(e) => return Some(format!("cannot canonicalize {}: {e}", info_path.display())),
    };

    for (template, indent) in yaml_lines(raw) {
        // A pre-6471 file names the same two blocks differently; its lines
        // are still held to the canonical layout of the 6471 key they load
        // into, so the compatibility path validates indentation too.
        let template = match template {
            (key, false) if key == "rule_metadata" => ("rules".to_string(), false),
            (key, false) if key == "regression_tests_info" => ("test_cases".to_string(), false),
            other => other,
        };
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
