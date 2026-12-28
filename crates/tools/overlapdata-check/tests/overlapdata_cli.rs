// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Integration tests for the `overlapdata-check` CLI binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_overlapdata-check");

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

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("spawn overlapdata-check")
}

fn write_file(path: &Path, content: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

struct Fixture {
    _root: tempfile::TempDir,
    sigma: PathBuf,
    proposed: PathBuf,
    pr_entry: PathBuf,
}

fn fixture() -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let sigma = root.path().join("sigma");
    write_file(&sigma.join("rules/win/rule_overlap.yml"), OVERLAP_RULE);
    write_file(
        &sigma.join("rules/linux/rule_unrelated.yml"),
        UNRELATED_RULE,
    );

    let proposed_entry = sigma.join("regression_data/rules/win/proposed_sample");
    write_file(
        &proposed_entry.join("aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa.json"),
        SAMPLE_EVENT,
    );
    write_file(
        &proposed_entry.join("info.yml"),
        "id: dddddddd-dddd-4ddd-9ddd-dddddddddddd\n\
         description: N/A\ndate: 2026-01-01\nauthor: test\n\
         rules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\n\
         test_cases:\n    - name: Positive Detection Test\n      type: json\n      match_count: 1\n      \
         path: regression_data/rules/win/proposed_sample/aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa.json\n",
    );

    let existing_entry = sigma.join("regression_data/rules/win/existing_sample");
    write_file(
        &existing_entry.join("bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb.json"),
        SAMPLE_EVENT,
    );
    write_file(
        &existing_entry.join("info.yml"),
        "id: eeeeeeee-eeee-4eee-9eee-eeeeeeeeeeee\n\
         description: N/A\ndate: 2026-01-01\nauthor: test\n\
         rules:\n    - id: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb\n\
         test_cases:\n    - name: Positive Detection Test\n      type: json\n      match_count: 1\n      \
         path: regression_data/rules/win/existing_sample/bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb.json\n",
    );

    let proposed = root.path().join("pr/new_rule.yml");
    write_file(&proposed, PROPOSED_RULE);
    Fixture {
        _root: root,
        sigma,
        proposed,
        pr_entry: proposed_entry,
    }
}

fn as_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

#[test]
fn help_lists_the_options_and_the_evidence_contract() {
    let out = run(&["--help"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--rule <FILE>"), "got: {stdout}");
    assert!(stdout.contains("--rule-id <UUID>"), "got: {stdout}");
    assert!(stdout.contains("--all-entries"), "got: {stdout}");
    assert!(stdout.contains("--regression-data <PATH>"), "got: {stdout}");
    assert!(stdout.contains("--corpus <DIR>"), "got: {stdout}");
    assert!(
        stdout.contains("evidence, never a verdict"),
        "got: {stdout}"
    );
}

#[test]
fn missing_target_is_a_usage_error() {
    let out = run(&[]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Missing target: --rule <FILE>, --rule-id <UUID> or --all-entries"),
        "got: {stderr}"
    );
}

#[test]
fn conflicting_targets_and_all_entries_with_data_are_usage_errors() {
    let fixture = fixture();
    let out = run(&[
        "--rule",
        as_str(&fixture.proposed),
        "--all-entries",
        "--corpus",
        as_str(&fixture.sigma),
    ]);
    assert_eq!(out.status.code(), Some(2));

    let out = run(&[
        "--all-entries",
        "--regression-data",
        as_str(&fixture.pr_entry),
        "--corpus",
        as_str(&fixture.sigma),
    ]);
    assert_eq!(out.status.code(), Some(2));

    let out = run(&[
        "--rule-id",
        "not-a-uuid",
        "--corpus",
        as_str(&fixture.sigma),
    ]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn rule_id_resolves_the_rule_from_the_corpus() {
    let fixture = fixture();
    let out = run(&[
        "--rule-id",
        "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb",
        "--corpus",
        as_str(&fixture.sigma),
        "--format",
        "json",
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be one JSON payload");
    assert_eq!(payload["mode"], "overlap");
    assert_eq!(
        payload["under_test"][0]["id"],
        "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb"
    );
    let entries = payload["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{payload:#}");
    assert_eq!(entries[0]["direction"], "corpus_sample");
    assert_eq!(
        entries[0]["hits"][0]["rule"]["id"],
        "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb"
    );
}

#[test]
fn all_entries_lists_matches_for_every_sample() {
    let fixture = fixture();
    let out = run(&[
        "--all-entries",
        "--corpus",
        as_str(&fixture.sigma),
        "--format",
        "json",
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be one JSON payload");
    assert_eq!(payload["mode"], "all_entries");
    let entries = payload["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "{payload:#}");
    for entry in entries {
        assert_eq!(entry["direction"], "corpus_entry");
        let hits = entry["hits"].as_array().unwrap();
        assert_eq!(hits.len(), 1, "{entry:#}");
        assert_eq!(
            hits[0]["rule"]["id"],
            "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb"
        );
        let path = entry["regression_data"].as_str().unwrap();
        let expected_role = if path.ends_with("existing_sample") {
            "under_test"
        } else {
            "match"
        };
        assert_eq!(hits[0]["role"], expected_role, "{entry:#}");
    }
}

#[test]
fn invalid_format_and_max_events_are_usage_errors() {
    let fixture = fixture();
    let out = run(&[
        "--rule",
        as_str(&fixture.proposed),
        "--corpus",
        as_str(&fixture.sigma),
        "--format",
        "xml",
    ]);
    assert_eq!(out.status.code(), Some(2));

    let out = run(&[
        "--rule",
        as_str(&fixture.proposed),
        "--corpus",
        as_str(&fixture.sigma),
        "--max-events",
        "0",
    ]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn json_output_reports_both_axes() {
    let fixture = fixture();
    let out = run(&[
        "--rule",
        as_str(&fixture.proposed),
        "--regression-data",
        as_str(&fixture.pr_entry),
        "--corpus",
        as_str(&fixture.sigma),
        "--format",
        "json",
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be one JSON payload");
    assert_eq!(payload["tool"], "overlapdata-check");
    let entries = payload["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "{payload:#}");

    let pr = &entries[0];
    assert_eq!(pr["direction"], "pr_sample");
    let hits = pr["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0]["role"], "under_test");
    assert_eq!(
        hits[0]["rule"]["id"],
        "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa"
    );
    assert_eq!(hits[1]["role"], "overlap");
    assert_eq!(
        hits[1]["rule"]["id"],
        "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb"
    );
    assert_eq!(hits[1]["rule"]["level"], "high");
    assert_eq!(hits[1]["coverage"], "1/1");
    assert_eq!(hits[1]["selections"], serde_json::json!(["selection"]));

    let corpus = &entries[1];
    assert_eq!(corpus["direction"], "corpus_sample");
    assert_eq!(corpus["hits"].as_array().unwrap().len(), 1);
    assert_eq!(
        corpus["hits"][0]["rule"]["id"],
        "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa"
    );
}

#[test]
fn markdown_output_lists_the_overlap_table() {
    let fixture = fixture();
    let out = run(&[
        "--rule",
        as_str(&fixture.proposed),
        "--regression-data",
        as_str(&fixture.pr_entry),
        "--corpus",
        as_str(&fixture.sigma),
    ]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("# overlapdata-check"), "{stdout}");
    assert!(
        stdout.contains(
            "| `bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb` | high | windows | 1/1 | overlap |"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("pr_sample") || stdout.contains("rule sample against corpus"),
        "{stdout}"
    );
    assert!(!stdout.contains("verdict"), "{stdout}");
}

#[test]
fn missing_corpus_exits_one() {
    let fixture = fixture();
    let out = run(&[
        "--rule",
        as_str(&fixture.proposed),
        "--corpus",
        as_str(&fixture.sigma.join("does-not-exist")),
    ]);
    assert_eq!(out.status.code(), Some(1));
}
