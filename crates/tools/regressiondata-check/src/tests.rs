// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Unit tests of the checker, against temporary Sigma roots.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use sigmacatch_core::regression::logtype::LogType;
use sigmacatch_core::rule::SigmahqRules;
use sigmacatch_detection::DetectionEngine;
use sigmacatch_output_regression::SigmahqRegression;
use std::fs;
use uuid::Uuid;

use crate::args::VERSION;
use crate::entry::{
    Replay, check_entry, out_of_spec_types, resolve_case_logtype, structural_problem,
    validate_declared_tests, validate_references, validate_yaml_indentation,
};
use crate::report::{
    CheckFail, EntryResult, RunSummary, SUMMARY_MAX_FAILURES, console_report, display_path,
    github_annotation, report_files, step_summary,
};
use crate::sample::{
    parse_auditd_lines, parse_json_events, validate_json_auxiliary, validate_json_file,
};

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
        valid: 3,
        total_files: 4,
        failed: &failed,
        failed_files: &files,
        skipped_files: 1,
        warnings: 2,
    });
    assert!(md.starts_with(&format!("## regressiondata-check {VERSION}\n")));
    assert!(
        md.contains("3/4 Pass (75.0%) — 1 failed, 1 skipped, 2 warnings"),
        "{md}"
    );
    assert!(md.contains("| 3 | 4 | 1 | 2 |"), "{md}");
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
        valid: 0,
        total_files: 0,
        failed: &failed,
        failed_files: &files,
        skipped_files: 0,
        warnings: 0,
    });
    assert_eq!(md.matches("| e |").count(), SUMMARY_MAX_FAILURES);
    assert!(md.contains("…and 5 more"), "{md}");
}

#[test]
fn console_report_lists_only_failures_unless_full_report_is_set() {
    let candidates = vec![
        "regression_data/a/info.yml".to_string(),
        "regression_data/b/info.yml".to_string(),
        "regression_data/c/info.yml".to_string(),
    ];
    let failed = vec![
        CheckFail {
            rule_name: "r".to_string(),
            error: "first error".to_string(),
        },
        CheckFail {
            rule_name: "r".to_string(),
            error: "second error".to_string(),
        },
    ];
    let files = vec![
        Some("regression_data/b/info.yml".to_string()),
        Some("regression_data/b/info.yml".to_string()),
    ];
    let skipped = [("regression_data/c/info.yml".to_string(), 1)]
        .into_iter()
        .collect();
    let files = report_files(&candidates, &failed, &files, &skipped);
    assert_eq!(
        files
            .iter()
            .map(|f| (f.path.as_str(), f.status, f.errors.len()))
            .collect::<Vec<_>>(),
        vec![
            ("regression_data/a/info.yml", "VALID", 0),
            ("regression_data/b/info.yml", "FAIL", 2),
            ("regression_data/c/info.yml", "SKIP", 0),
        ]
    );

    let short = console_report(&files, false, 0);
    assert!(
        short.contains("2/3 Pass (66.7%) — 1 failed, 1 skipped"),
        "{short}"
    );
    assert!(
        short.contains("| regression_data/b/info.yml | FAIL | first error |"),
        "{short}"
    );
    assert!(
        short.contains("| regression_data/b/info.yml | FAIL | second error |"),
        "{short}"
    );
    assert!(!short.contains("VALID"), "{short}");
    assert!(!short.contains("SKIP"), "{short}");

    let full = console_report(&files, true, 1);
    assert!(
        full.contains("2/3 Pass (66.7%) — 1 failed, 1 skipped, 1 warning"),
        "{full}"
    );
    assert!(
        full.contains("| regression_data/a/info.yml | VALID |  |"),
        "{full}"
    );
    assert!(
        full.contains("| regression_data/c/info.yml | SKIP |  |"),
        "{full}"
    );
    // One row per error, in candidate order.
    assert!(full.find("first error").unwrap() < full.find("second error").unwrap());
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
fn setup_match_count(tmp: &Path, match_count: Option<usize>) -> (SigmahqRules, SigmahqRegression) {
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
    check_entry_with(rules, regression, &engine, &loaded, &HashSet::new())
}

/// Entry 0 through a `Replay` context, without the raw `info.yml` map (the
/// layout check reads the file when the map is absent).
fn check_entry_with(
    rules: &SigmahqRules,
    regression: &SigmahqRegression,
    engine: &DetectionEngine,
    loaded: &HashSet<Uuid>,
    correlation_ids: &HashSet<Uuid>,
) -> EntryResult {
    let raw_info = HashMap::new();
    let replay = Replay {
        rules,
        engine,
        loaded,
        correlation_ids,
        raw_info: &raw_info,
    };
    check_entry(0, regression, &replay)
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
    let regression = SigmahqRegression::new_from_path(&sigma_root.join("regression_data")).unwrap();
    (rules, regression)
}

fn check_correlation_entry(rules: &SigmahqRules, regression: &SigmahqRegression) -> EntryResult {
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
    check_entry_with(rules, regression, &engine, &loaded, &correlation_ids)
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
    let regression = SigmahqRegression::new_from_path(&sigma_root.join("regression_data")).unwrap();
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
    let regression = SigmahqRegression::new_from_path(&sigma_root.join("regression_data")).unwrap();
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
    let regression = SigmahqRegression::new_from_path(&sigma_root.join("regression_data")).unwrap();
    let (engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();
    assert!(failed.is_empty());
    let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
    let mut loaded: HashSet<Uuid> = rules
        .iter()
        .filter_map(|rule| rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()))
        .collect();
    loaded.insert(corr_id);
    let correlation_ids: HashSet<Uuid> = [corr_id].into_iter().collect();

    let r = check_entry_with(&rules, &regression, &engine, &loaded, &correlation_ids);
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
    let regression = SigmahqRegression::new_from_path(&sigma_root.join("regression_data")).unwrap();
    let (engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();
    assert!(failed.is_empty());
    let corr_id = Uuid::parse_str("88888888-8888-4888-8888-888888888888").unwrap();
    let loaded: HashSet<Uuid> = std::iter::once(corr_id).collect();
    let correlation_ids = loaded.clone();

    let r = check_entry_with(&rules, &regression, &engine, &loaded, &correlation_ids);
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
    let regression = SigmahqRegression::new_from_path(&sigma_root.join("regression_data")).unwrap();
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
/// checks every element; replay merges every path's records in event-time
/// order instead of checking only the first file.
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
        sigmacatch_core::regression::resolve_declared_path(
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
        sigmacatch_core::regression::resolve_declared_path(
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
    let err = validate_yaml_indentation(0, &regression, &HashMap::new())
        .expect("+0 pipelines must be rejected");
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
    assert_eq!(
        validate_yaml_indentation(0, &regression, &HashMap::new()),
        None
    );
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
    file.set_len(sigmacatch_core::regression::MAX_DATA_BLOB_SIZE as u64 + 1)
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
    let err =
        validate_json_auxiliary(0, rule_id, &regression).expect("multiple newlines should fail");
    assert!(err.contains("multiple trailing newlines"), "got: {err}");

    fs::write(&good, b"{\"k\":\"v\"\n").unwrap();
    let err = validate_json_auxiliary(0, rule_id, &regression).expect("invalid JSON should fail");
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
        validate_yaml_indentation(0, &regression, &HashMap::new()),
        None,
        "4-space indent with comments must pass"
    );

    // 2-space / 0-indent style (serde default): must fail.
    let bad = "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\nrules:\n- id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ntest_cases:\n- name: test\n  type: json\n  path: x.json\n";
    fs::write(&path, bad).unwrap();
    let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();
    let err = validate_yaml_indentation(0, &regression, &HashMap::new())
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
    let execve = b"type=EXECVE msg=audit(1788080493.486:1867): argc=2 a0=\"passwd\" a1=\"-S\"\n";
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
        .find(|e| e.event_json["type"] == "EXECVE")
        .expect("EXECVE event present");
    assert_eq!(
        *execve_event.event_raw, raw,
        "the event carries its audit event"
    );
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

/// A macOS Endpoint Security sample is replayed as `product: macos`, with the
/// category of its `EventType` rebuilt the way the live collector injects it.
#[test]
fn json_macos_samples_inject_product_and_event_type_category() {
    let raw = br#"{"Provider":"sigmacatch-endpoint-security","EventType":"exec","UtcTime":"2026-12-20 06:20:01.000","Image":"/bin/echo","CommandLine":"/bin/echo mr_macos_avg_probe","User":"frack113","ProcessId":4201}"#;

    let events = parse_json_events(raw, "sigmacatch-endpoint-security");
    let json = &events[0].event_json;
    assert_eq!(json["product"], "macos");
    assert_eq!(json["category"], "process_creation");

    // Without the declared provider, the sample's own Provider classifies it.
    let events = parse_json_events(raw, "");
    assert_eq!(events[0].event_json["product"], "macos");
    assert_eq!(events[0].event_json["category"], "process_creation");

    // A kind with no taxonomy category fails open: product, no category.
    let events = parse_json_events(
        br#"{"Provider":"sigmacatch-endpoint-security","EventType":"setuid","User":"frack113"}"#,
        "sigmacatch-endpoint-security",
    );
    assert_eq!(events[0].event_json["product"], "macos");
    assert!(events[0].event_json.get("category").is_none());
}

/// The production path hands the layout check the loader's raw text: the check
/// uses it instead of reading the file again.
#[test]
fn validate_yaml_indentation_uses_the_loaded_raw_text() {
    let tmp = fresh_tmp("regressiondata-check-test-yaml-indent-raw");
    let reg_dir = tmp.join("sigma").join("regression_data");
    let dir = reg_dir.join("rules").join("test");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("info.yml");
    let good = "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\nrules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ntest_cases:\n    - name: test\n      type: json\n      path: x.json\n";
    fs::write(&path, good).unwrap();
    let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();
    let mut raw_info = HashMap::new();
    raw_info.insert(path.clone(), good.to_string());
    assert_eq!(validate_yaml_indentation(0, &regression, &raw_info), None);

    let bad = good.replace("\n    - id:", "\n- id:");
    fs::write(&path, &bad).unwrap();
    let regression = SigmahqRegression::new_from_path(&reg_dir).unwrap();
    raw_info.insert(path.clone(), bad);
    let err = validate_yaml_indentation(0, &regression, &raw_info)
        .expect("non-conformant indentation should fail from the loaded text");
    assert!(err.contains("indentation"), "got: {err}");
    fs::remove_dir_all(&tmp).unwrap();
}
