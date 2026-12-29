// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Unit tests of the checker, against temporary Sigma roots.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use rsigma_parser::SigmaRule;
use serde_json::json;
use sigmacatch_core::rule::parse_sigma_yaml;

use crate::args::{Format, Options, Target};
use crate::explain::{Evidence, MatchedField, from_explanation};
use crate::index::CandidateIndex;
use crate::report::{EntryReport, Hit, LogsourceSummary, Report, RuleInfo, markdown};

fn write_file(path: &Path, content: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn parse_rules(yaml: &str) -> Vec<SigmaRule> {
    parse_sigma_yaml(yaml).unwrap().rules
}

const PROPOSED_RULE: &str = "title: Proposed Cmd Rule\n\
id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\n\
status: test\n\
level: medium\n\
logsource:\n    product: windows\n\
detection:\n    selection:\n        event_id: 1\n        image_path|endswith: '\\cmd.exe'\n    condition: selection\n";

const OVERLAP_RULE: &str = "title: Existing Cmd Rule\n\
id: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb\n\
status: test\n\
level: high\n\
logsource:\n    product: windows\n\
detection:\n    selection:\n        event_id: 1\n    condition: selection\n";

const UNRELATED_RULE: &str = "title: Linux Event\n\
id: cccccccc-cccc-4ccc-9ccc-cccccccccccc\n\
status: test\n\
level: low\n\
logsource:\n    product: linux\n\
detection:\n    selection:\n        event_id: 1\n    condition: selection\n";

const SAMPLE_EVENT: &str =
    "{\"event_id\": 1, \"image_path\": \"C:\\\\Windows\\\\System32\\\\cmd.exe\"}\n";

fn proposed_info() -> String {
    "id: dddddddd-dddd-4ddd-9ddd-dddddddddddd\n\
     description: N/A\ndate: 2026-01-01\nauthor: test\n\
     rules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\n\
     test_cases:\n    - name: Positive Detection Test\n      type: json\n      match_count: 1\n      \
     path: regression_data/rules/win/proposed_sample/aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa.json\n"
        .to_string()
}

fn overlap_info() -> String {
    "id: eeeeeeee-eeee-4eee-9eee-eeeeeeeeeeee\n\
     description: N/A\ndate: 2026-01-01\nauthor: test\n\
     rules:\n    - id: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb\n\
     test_cases:\n    - name: Positive Detection Test\n      type: json\n      match_count: 1\n      \
     path: regression_data/rules/win/existing_sample/bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb.json\n"
        .to_string()
}

/// Build a sigma root with two reportable corpus rules (overlap + unrelated),
/// the proposed rule file outside the corpus, and two regression entries: the
/// proposed rule's own sample and the overlap rule's sample.
fn scenario(tmp: &Path) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let sigma = tmp.join("sigma");
    write_file(&sigma.join("rules/win/rule_overlap.yml"), OVERLAP_RULE);
    write_file(
        &sigma.join("rules/linux/rule_unrelated.yml"),
        UNRELATED_RULE,
    );
    write_file(
        &sigma.join(
            "regression_data/rules/win/proposed_sample/aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa.json",
        ),
        SAMPLE_EVENT,
    );
    write_file(
        &sigma.join("regression_data/rules/win/proposed_sample/info.yml"),
        &proposed_info(),
    );
    write_file(
        &sigma.join(
            "regression_data/rules/win/existing_sample/bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb.json",
        ),
        SAMPLE_EVENT,
    );
    write_file(
        &sigma.join("regression_data/rules/win/existing_sample/info.yml"),
        &overlap_info(),
    );
    let proposed = tmp.join("pr/new_rule.yml");
    write_file(&proposed, PROPOSED_RULE);
    let pr_entry = sigma.join("regression_data/rules/win/proposed_sample");
    (sigma, proposed, pr_entry)
}

fn options(sigma: &Path, proposed: &Path, pr_entry: Option<&Path>) -> Options {
    Options {
        target: Target::RuleFile(proposed.to_path_buf()),
        regression_data: pr_entry.map(Path::to_path_buf),
        corpus: sigma.to_path_buf(),
        format: Format::Json,
        max_events: 1000,
    }
}

fn options_for_id(sigma: &Path, id: &str) -> Options {
    Options {
        target: Target::RuleId(id.parse().unwrap()),
        regression_data: None,
        corpus: sigma.to_path_buf(),
        format: Format::Json,
        max_events: 1000,
    }
}

fn options_all_entries(sigma: &Path) -> Options {
    Options {
        target: Target::AllEntries,
        regression_data: None,
        corpus: sigma.to_path_buf(),
        format: Format::Json,
        max_events: 1000,
    }
}

#[test]
fn index_selects_candidates_by_logsource_field_and_value() {
    let rules = parse_rules(&format!(
        "{PROPOSED_RULE}\n---\n{OVERLAP_RULE}\n---\n{UNRELATED_RULE}"
    ));
    let index = CandidateIndex::new(&rules);
    assert_eq!(rules.len(), 3);

    let windows_event = json!({
        "product": "windows",
        "event_id": 1,
        "image_path": "C:\\Windows\\System32\\cmd.exe"
    });
    assert_eq!(index.candidates(&windows_event), vec![0, 1]);

    let linux_event = json!({"product": "linux", "event_id": 1});
    assert_eq!(index.candidates(&linux_event), vec![2]);

    // A logsource conflict prunes even when the value token is present: the
    // windows rule is out, only the always-candidate linux rule remains.
    let conflicting = json!({"product": "linux", "image_path": "C:\\cmd.exe"});
    assert_eq!(index.candidates(&conflicting), vec![2]);
}

#[test]
fn index_keeps_unindexable_rules_as_always_candidates() {
    // A regex value cannot be tokenized, and `selection or not filter` can
    // hold through a negation alone: both rules must never be pruned.
    let yaml = "title: Regex Rule\n\
id: 11111111-1111-4111-9111-111111111111\n\
status: test\n\
logsource:\n    product: windows\n\
detection:\n    selection:\n        command_line|re: 'foo.*bar'\n    condition: selection\n\
---\n\
title: Negation Rule\n\
id: 22222222-2222-4222-9222-222222222222\n\
status: test\n\
logsource:\n    product: windows\n\
detection:\n    selection:\n        image_path: 'cmd.exe'\n    filter:\n        user: 'SYSTEM'\n    condition: selection or not filter\n";
    let rules = parse_rules(yaml);
    let index = CandidateIndex::new(&rules);
    let event = json!({"product": "windows", "image_path": "C:\\other.exe"});
    assert_eq!(index.candidates(&event), vec![0, 1]);
}

#[test]
fn explain_keeps_only_matched_branches() {
    let explanation = json!({
        "rule_title": "t",
        "matched": true,
        "conditions": [
            {
                "type": "selection",
                "name": "selection",
                "matched": true,
                "detection": {
                    "type": "all_of",
                    "matched": true,
                    "items": [
                        {"field": "EventID", "pattern": "1", "actual": 1, "matched": true, "reason": "matched"},
                        {"field": "Image", "pattern": "cmd", "actual": "C:\\cmd.exe", "matched": true, "reason": "matched"}
                    ]
                }
            },
            {
                "type": "selection",
                "name": "filter",
                "matched": false,
                "detection": {
                    "type": "all_of",
                    "matched": false,
                    "items": [
                        {"field": "User", "pattern": "SYSTEM", "actual": "admin", "matched": false, "reason": "value_mismatch"}
                    ]
                }
            }
        ]
    });
    let evidence = from_explanation(&explanation);
    assert_eq!(evidence.selections, vec!["selection".to_string()]);
    assert_eq!(
        evidence.matched_fields,
        vec![
            MatchedField {
                field: "EventID".to_string(),
                pattern: Some("1".to_string()),
                actual: Some("1".to_string()),
            },
            MatchedField {
                field: "Image".to_string(),
                pattern: Some("cmd".to_string()),
                actual: Some("C:\\cmd.exe".to_string()),
            },
        ]
    );
}

#[test]
fn markdown_renders_hits_without_a_verdict() {
    let rule = RuleInfo {
        id: "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa".parse().unwrap(),
        title: "Proposed Cmd Rule".to_string(),
        level: Some("medium".to_string()),
        logsource: LogsourceSummary {
            category: None,
            product: Some("windows".to_string()),
            service: None,
        },
        path: Some("pr/new_rule.yml".to_string()),
    };
    let report = Report {
        tool: "overlapdata-check",
        version: "9.9.9",
        mode: "overlap",
        under_test: vec![RuleInfo {
            title: "Proposed Cmd Rule".to_string(),
            ..rule.clone()
        }],
        corpus: "sigma".to_string(),
        corpus_rules: 2,
        max_events: 1000,
        entries: vec![EntryReport {
            direction: "pr_sample",
            regression_data: "regression_data/rules/win/proposed_sample".to_string(),
            total_events: 6,
            replayed_events: 6,
            hits: vec![Hit {
                rule,
                role: "overlap",
                hits: 5,
                events: 6,
                coverage: "5/6".to_string(),
                evidence: Evidence {
                    selections: vec!["selection".to_string()],
                    matched_fields: vec![MatchedField {
                        field: "EventID".to_string(),
                        pattern: Some("1".to_string()),
                        actual: Some("1".to_string()),
                    }],
                },
            }],
        }],
        warnings: Vec::new(),
    };
    let md = markdown(&report);
    assert!(
        md.contains(
            "| `aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa` | medium | windows | 5/6 | overlap |"
        ),
        "{md}"
    );
    assert!(md.contains("selections: `selection`"), "{md}");
    assert!(md.contains("`EventID` = `1` (pattern `1`)"), "{md}");
    assert!(!md.contains("PASS"), "{md}");
    assert!(!md.contains("FAIL"), "{md}");
    assert!(!md.contains("verdict"), "{md}");
}

#[test]
fn analyze_reports_both_axes_and_skips_unrelated_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let (sigma, proposed, pr_entry) = scenario(tmp.path());
    let report = crate::analyze(&options(&sigma, &proposed, Some(&pr_entry))).unwrap();

    assert_eq!(
        report.corpus_rules, 2,
        "the proposed rule is not a corpus rule"
    );
    assert_eq!(report.entries.len(), 2, "{:#?}", report.entries);

    let pr = &report.entries[0];
    assert_eq!(pr.direction, "pr_sample");
    assert_eq!(pr.total_events, 1);
    assert_eq!(pr.replayed_events, 1);
    assert_eq!(pr.hits.len(), 2, "{:#?}", pr.hits);
    assert_eq!(pr.hits[0].role, "under_test");
    assert_eq!(
        pr.hits[0].rule.id.to_string(),
        "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa"
    );
    assert_eq!(pr.hits[1].role, "overlap");
    assert_eq!(
        pr.hits[1].rule.id.to_string(),
        "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb"
    );
    let overlap = &pr.hits[1];
    assert_eq!(overlap.coverage, "1/1");
    assert_eq!(overlap.rule.level.as_deref(), Some("high"));
    assert_eq!(overlap.evidence.selections, vec!["selection".to_string()]);

    let corpus = &report.entries[1];
    assert_eq!(corpus.direction, "corpus_sample");
    assert!(
        corpus.regression_data.ends_with("existing_sample"),
        "{}",
        corpus.regression_data
    );
    assert_eq!(corpus.hits.len(), 1);
    assert_eq!(corpus.hits[0].role, "under_test");
    assert_eq!(
        corpus.hits[0].rule.id.to_string(),
        "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa"
    );
}

#[test]
fn analyze_without_sample_still_runs_the_corpus_axis() {
    let tmp = tempfile::tempdir().unwrap();
    let (sigma, proposed, _pr_entry) = scenario(tmp.path());
    let report = crate::analyze(&options(&sigma, &proposed, None)).unwrap();
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].direction, "corpus_sample");
}

#[test]
fn max_events_caps_the_replay_and_keeps_the_total() {
    let tmp = tempfile::tempdir().unwrap();
    let (sigma, proposed, pr_entry) = scenario(tmp.path());
    // Two events in the PR sample, one of which matches; cap at one event.
    write_file(
        &sigma.join(
            "regression_data/rules/win/proposed_sample/aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa.json",
        ),
        &format!("{SAMPLE_EVENT}{SAMPLE_EVENT}"),
    );
    let mut opts = options(&sigma, &proposed, Some(&pr_entry));
    opts.max_events = 1;
    let report = crate::analyze(&opts).unwrap();
    let pr = &report.entries[0];
    assert_eq!(pr.total_events, 2);
    assert_eq!(pr.replayed_events, 1);
    assert_eq!(pr.hits[0].coverage, "1/1");
}

#[test]
fn root_level_pipelines_fallback_applies_and_case_level_overrides_it() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    write_file(
        &sigma.join("regression_data/pipelines/root.yml"),
        "name: root\n",
    );
    write_file(
        &sigma.join("regression_data/pipelines/case.yml"),
        "name: case\n",
    );
    let info_dir = sigma.join("regression_data/rules/win/raw_sample");
    write_file(
        &info_dir.join("info.yml"),
        "id: ffffffff-ffff-4fff-9fff-ffffffffffff\n\
         description: N/A\ndate: 2026-01-01\nauthor: test\n\
         pipelines:\n    - regression_data/pipelines/root.yml\n\
         rules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\n\
         test_cases:\n\
         \x20   - name: fallback\n      type: json\n      match_count: 1\n      \
         path: regression_data/rules/win/raw_sample/fallback.json\n\
         \x20   - name: override\n      type: json\n      match_count: 1\n      \
         pipelines:\n          - regression_data/pipelines/case.yml\n      \
         path: regression_data/rules/win/raw_sample/override.json\n",
    );
    write_file(&info_dir.join("fallback.json"), "{\"event_id\": 1}\n");
    write_file(
        &info_dir.join("override.json"),
        "{\"event_id\": 1}\n{\"event_id\": 2}\n",
    );

    let info_path = info_dir.join("info.yml");
    let info = sigma_regression::InfoYml::load(&info_path).unwrap();
    let sample = crate::sample::load_entry(&info_path, &info, 1000).unwrap();
    assert!(sample.events.is_empty());
    let raw = sample
        .raw
        .as_ref()
        .expect("declared pipelines route JSON cases to raw documents");
    assert_eq!(sample.total_events, 3);
    assert_eq!(raw.len(), 3);
    assert_eq!(raw.groups.len(), 2);
    assert_eq!(raw.groups[0].transforms.pipelines[0].1, "name: root\n");
    assert_eq!(raw.groups[0].documents.len(), 1);
    assert_eq!(raw.groups[1].transforms.pipelines[0].1, "name: case\n");
    assert_eq!(raw.groups[1].documents.len(), 2);
}

#[test]
fn analyze_resolves_a_corpus_rule_by_id() {
    let tmp = tempfile::tempdir().unwrap();
    let (sigma, _proposed, _pr_entry) = scenario(tmp.path());
    // Rule B lives in the corpus; resolving it by id replays it against the
    // other regression entries (its own entry is skipped).
    let report = crate::analyze(&options_for_id(
        &sigma,
        "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb",
    ))
    .unwrap();
    assert_eq!(report.under_test.len(), 1);
    assert_eq!(
        report.under_test[0].id.to_string(),
        "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb"
    );
    assert_eq!(
        report.corpus_rules, 1,
        "the target rule is not a corpus candidate"
    );
    assert_eq!(report.entries.len(), 1, "{:#?}", report.entries);
    let entry = &report.entries[0];
    assert_eq!(entry.direction, "corpus_sample");
    assert!(entry.regression_data.ends_with("proposed_sample"));
    assert_eq!(entry.hits[0].role, "under_test");
    assert_eq!(
        entry.hits[0].rule.id.to_string(),
        "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb"
    );
}

#[test]
fn analyze_all_entries_lists_every_rules_match_per_sample() {
    let tmp = tempfile::tempdir().unwrap();
    let (sigma, _proposed, _pr_entry) = scenario(tmp.path());
    let report = crate::analyze(&options_all_entries(&sigma)).unwrap();
    assert_eq!(report.mode, "all_entries");
    assert!(report.under_test.is_empty());
    assert_eq!(report.corpus_rules, 2);
    assert_eq!(report.entries.len(), 2, "{:#?}", report.entries);
    for entry in &report.entries {
        assert_eq!(entry.direction, "corpus_entry");
        assert!(
            entry
                .hits
                .iter()
                .all(|hit| hit.hits == 1 && hit.coverage == "1/1"),
            "{:#?}",
            entry.hits
        );
        assert!(
            entry
                .hits
                .iter()
                .any(|hit| hit.rule.id.to_string() == "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb"),
            "rule B matches both samples"
        );
    }
    let existing = report
        .entries
        .iter()
        .find(|entry| entry.regression_data.ends_with("existing_sample"))
        .expect("existing_sample entry");
    assert_eq!(existing.hits[0].role, "under_test", "the entry's own rule");
    let proposed = report
        .entries
        .iter()
        .find(|entry| entry.regression_data.ends_with("proposed_sample"))
        .expect("proposed_sample entry");
    assert_eq!(proposed.hits[0].role, "match", "rule B is extra here");
}

#[test]
fn rule_without_id_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (sigma, _proposed, _pr_entry) = scenario(tmp.path());
    let no_id = tmp.path().join("pr/no_id.yml");
    write_file(
        &no_id,
        "title: No Id\nlogsource:\n    product: windows\ndetection:\n    selection:\n        event_id: 1\n    condition: selection\n",
    );
    let err = crate::analyze(&options(&sigma, &no_id, None)).unwrap_err();
    assert!(err.to_string().contains("has no id"), "{err}");
}

#[test]
fn raw_json_counts_are_reported_without_evidence() {
    // Sanity: Tally::into_hits keeps counts and attributes the role.
    let mut metas = HashMap::new();
    let id = "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa".parse().unwrap();
    metas.insert(
        id,
        RuleInfo {
            id,
            title: "Proposed".to_string(),
            level: None,
            logsource: LogsourceSummary::default(),
            path: None,
        },
    );
    let mut tally = crate::Tally::default();
    tally.add_counts([(id, 2usize)]);
    let hits = tally.into_hits(&metas, &[id], 4, "overlap");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].coverage, "2/4");
    assert_eq!(hits[0].role, "under_test");
    assert!(hits[0].evidence.matched_fields.is_empty());
}

/// A rule carrying an unresolved `|expand` placeholder is skipped by the
/// lenient engine: reported as a skip (not a compile failure), and when the
/// skipped rule is the one under test the analysis errors instead of claiming
/// it matched nothing.
#[test]
fn unresolved_expand_placeholder_is_reported_as_a_skip() {
    let tmp = std::env::temp_dir().join("overlapdata-check-test-placeholder");
    let _ = fs::remove_dir_all(&tmp);
    let (sigma, proposed, pr_entry) = scenario(&tmp);

    let placeholder = "title: Placeholder Rule\n\
        id: ffffffff-ffff-4fff-9fff-ffffffffffff\n\
        status: test\n\
        level: low\n\
        logsource:\n    product: windows\n\
        detection:\n    selection:\n        event_id: 1\n        \
        user|expand: '%Administrators%'\n    condition: selection\n";
    write_file(&sigma.join("rules/win/rule_placeholder.yml"), placeholder);

    // A corpus rule skipped for its placeholder: a skip warning, and the rest
    // of the analysis still runs.
    let report = crate::analyze(&options(&sigma, &proposed, Some(&pr_entry))).unwrap();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("candidate rule(s) were skipped")),
        "{:?}",
        report.warnings
    );
    let report = crate::analyze(&options_all_entries(&sigma)).unwrap();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("corpus rule(s) were skipped")),
        "{:?}",
        report.warnings
    );

    // The proposed rule itself skipped: an error naming it, not a candidate
    // warning followed by "matched none".
    write_file(&proposed, placeholder);
    let err = crate::analyze(&options(&sigma, &proposed, Some(&pr_entry))).unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("rule under test was skipped") && text.contains("Placeholder Rule"),
        "got: {text}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// Replay samples load detection-only events: no raw views retained.
#[test]
fn loaded_samples_are_detection_only_events() {
    let tmp = std::env::temp_dir().join("overlapdata-check-test-replay-view");
    let _ = fs::remove_dir_all(&tmp);
    let (sigma, _proposed, _pr_entry) = scenario(&tmp);
    let info_path = sigma.join("regression_data/rules/win/existing_sample/info.yml");
    let info = sigma_regression::InfoYml::load(&info_path).unwrap();
    let sample = crate::sample::load_entry(&info_path, &info, 100).unwrap();
    assert!(!sample.events.is_empty());
    for event in &sample.events {
        assert!(event.event_raw.is_empty());
        assert_eq!(*event.event_json_raw, serde_json::Value::Null);
        assert!(event.event_json_raw_all.is_none());
    }
    let _ = fs::remove_dir_all(&tmp);
}
