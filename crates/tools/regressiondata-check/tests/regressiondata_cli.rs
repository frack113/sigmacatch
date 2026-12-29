// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Integration tests for the `regressiondata-check` CLI binary.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_regressiondata-check");

const INFO_YML: &str = "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\nrules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ntest_cases:\n    - name: test\n      type: json\n      path: dummy.json\n";

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("spawn regressiondata-check")
}

fn make_sigma_root(dir: &std::path::Path) -> PathBuf {
    let sigma = dir.join("sigma");
    fs::create_dir_all(sigma.join("rules")).unwrap();
    let info_dir = sigma.join("regression_data").join("rules").join("fixture");
    fs::create_dir_all(&info_dir).unwrap();
    fs::write(info_dir.join("info.yml"), INFO_YML).unwrap();
    sigma
}

#[test]
fn missing_path_value_exits_1_with_help() {
    let out = run(&["--path"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("Missing value for --path"), "got: {err}");
    assert!(
        err.contains("--path <DIR>"),
        "expected full help, got: {err}"
    );
}

#[test]
fn help_lists_path_option() {
    let out = run(&["--help"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--path <DIR>"), "got: {stdout}");
    assert!(stdout.contains("default: ./sigma"), "got: {stdout}");
    assert!(stdout.contains("--hir-cache <FILE>"), "got: {stdout}");
}

#[test]
fn path_option_loads_regression_from_given_root() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-pathload");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = make_sigma_root(&tmp);

    let out = run(&["--path", sigma.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The tmp fixture's entry is the only one naming `dummy.json`; if the binary
    // had fallen back to ./sigma the output would not mention it.
    assert!(
        stdout.contains("test[0] path not found: dummy.json"),
        "expected the tmp root's entry, got:\n{stdout}"
    );
    assert!(
        !stdout.contains("No regression entries found"),
        "the tmp entry must be loaded, got:\n{stdout}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn path_option_missing_value_flag_rejected() {
    // A flag-like value must not be silently consumed as a directory.
    let out = run(&["--path", "--json"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("Invalid value for --path"),
        "expected flag value rejected, got: {err}"
    );
}

/// A pre-6471 entry is read through its legacy key names: the run validates it
/// to a pass, warns once about the key names, and — the tool is read-only —
/// leaves the file byte-identical in its own shape.
#[test]
fn legacy_info_yml_is_validated_and_never_rewritten() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-legacy");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = tmp.join("sigma");
    let info_dir = sigma.join("regression_data").join("rules").join("fixture");
    fs::create_dir_all(&info_dir).unwrap();
    fs::create_dir_all(sigma.join("rules")).unwrap();
    fs::write(
        sigma.join("rules").join("fixture_rule.yml"),
        "title: Fixture Rule\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nstatus: test\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    event_id: 1\n  condition: selection\n",
    )
    .unwrap();
    let legacy = "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\nrule_metadata:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\n      title: Test Rule\nregression_tests_info:\n    - name: test\n      type: json\n      match_count: 1\n      path: a.json\n";
    let info = info_dir.join("info.yml");
    fs::write(&info, legacy).unwrap();
    fs::write(info_dir.join("a.json"), "{\"event_id\": 1}\n").unwrap();

    let out = run(&["--path", sigma.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "the legacy entry must be validated to a pass, got:\n{stdout}{stderr}"
    );
    assert_eq!(
        fs::read_to_string(&info).unwrap(),
        legacy,
        "a validation run must never rewrite an entry"
    );
    assert!(
        stdout.contains("1/1 Pass"),
        "the entry must be validated, got:\n{stdout}{stderr}"
    );
    assert!(
        stderr.contains("pre-6471") && stderr.contains("rule_metadata"),
        "the legacy key names must be reported once, got: {stderr}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// Every removed or misspelled flag must fail, not "succeed" while doing
/// nothing: the lint/normalization flags are gone, the run is read-only, and
/// the CI output is the default rather than an opt-in.
#[test]
fn unknown_and_removed_flags_exit_non_zero() {
    for flag in [
        "--fix",
        "--lint",
        "--ci",
        "--ci-jsonl",
        "--ignore-validation",
        "--ignore",
        "--github",
        "--lnit",
    ] {
        let out = run(&[flag]);
        assert_eq!(out.status.code(), Some(2), "{flag} must not exit 0");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(&format!("Unknown argument: {flag}")),
            "{flag} must be rejected as unknown, got: {err}"
        );
    }
}

/// By default the table lists only failing info.yml files; `--full-report`
/// adds the passing ones. A missing sample is a hard failure.
#[test]
fn failure_table_and_full_report() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-table");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = tmp.join("sigma");
    fs::create_dir_all(sigma.join("rules")).unwrap();
    fs::write(
        sigma.join("rules").join("fixture_rule.yml"),
        "title: Fixture Rule\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nstatus: test\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    event_id: 1\n  condition: selection\n",
    )
    .unwrap();
    let good = sigma.join("regression_data").join("rules").join("good");
    fs::create_dir_all(&good).unwrap();
    fs::write(good.join("info.yml"), INFO_YML).unwrap();
    fs::write(good.join("dummy.json"), "{\"event_id\": 1}\n").unwrap();
    let bad = sigma.join("regression_data").join("rules").join("bad");
    fs::create_dir_all(&bad).unwrap();
    fs::write(bad.join("info.yml"), INFO_YML).unwrap();
    // The sample `bad/info.yml` declares (`dummy.json`) is absent.

    let out = run(&["--path", sigma.to_str().unwrap()]);
    assert!(!out.status.success(), "a missing sample must fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("1/2 Pass (50.0%) — 1 failed, 0 skipped"),
        "{stdout}"
    );
    // Normalise the Windows separator so the path substring is platform-neutral.
    let table = stdout.replace('\\', "/");
    assert!(
        table.contains("rules/bad/info.yml | FAIL | test[0] path not found: dummy.json |"),
        "the failure table must name the file and its error, got:\n{stdout}"
    );
    assert!(
        !stdout.contains("| VALID |"),
        "default table lists failures only"
    );

    let out = run(&["--full-report", "--path", sigma.to_str().unwrap()]);
    assert!(!out.status.success(), "a missing sample must still fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("| VALID |  |"),
        "full report must list passing files"
    );
    assert!(
        stdout.contains("| FAIL |"),
        "full report must list failures too"
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// `--json` replaces the console stream: stdout carries the JSON payload
/// alone, so a CI step can pipe it straight into `jq` without stripping the
/// console report or the summary first.
#[test]
fn json_mode_outputs_pure_json_on_stdout() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-json-purity");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = tmp.join("sigma");
    fs::create_dir_all(sigma.join("rules")).unwrap();
    fs::write(
        sigma.join("rules").join("fixture_rule.yml"),
        "title: Fixture Rule\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nstatus: test\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    event_id: 1\n  condition: selection\n",
    )
    .unwrap();
    let info_dir = sigma.join("regression_data").join("rules").join("fixture");
    fs::create_dir_all(&info_dir).unwrap();
    fs::write(
        info_dir.join("info.yml"),
        "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\nrules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ntest_cases:\n    - name: test\n      type: json\n      path: fixture.json\n",
    )
    .unwrap();
    fs::write(info_dir.join("fixture.json"), "{\"event_id\": 1}\n").unwrap();

    let out = run(&["--json", "--path", sigma.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "the fixture must pass, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.trim_start().starts_with('{'),
        "stdout must be the JSON payload alone, got:\n{stdout}"
    );
    assert!(
        !stdout.contains("[1/") && !stdout.contains("===="),
        "no console stream or summary may mix into --json stdout, got:\n{stdout}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// Coverage is out of scope: the tool validates the entries that exist, it
/// does not hunt for the `test`/`stable` rules no entry names. An uncovered
/// stable rule must not fail the run.
#[test]
fn an_uncovered_stable_rule_does_not_fail_the_run() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-coverage");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = make_sigma_root(&tmp);
    fs::create_dir_all(sigma.join("rules")).unwrap();
    fs::write(
        sigma
            .join("regression_data")
            .join("rules")
            .join("fixture")
            .join("dummy.json"),
        "{\"event_id\": 1}\n",
    )
    .unwrap();
    // The entry names one rule; a second `stable` rule nothing names is simply
    // not this tool's business.
    fs::write(
        sigma.join("rules").join("covered.yml"),
        "title: Covered\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nstatus: test\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    event_id: 1\n  condition: selection\n",
    )
    .unwrap();
    fs::write(
        sigma.join("rules").join("uncovered.yml"),
        "title: Uncovered\nid: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb\nstatus: stable\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    EventID: 2\n  condition: selection\n",
    )
    .unwrap();

    let out = run(&["--path", sigma.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "an uncovered stable rule must not fail the run: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("bbbbbbbb"),
        "coverage must not appear in the output at all: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn version_prints_the_package_version() {
    for flag in ["--version", "-V"] {
        let out = run(&[flag]);
        assert!(out.status.success(), "{flag} must exit 0");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            format!("regressiondata-check {}", env!("CARGO_PKG_VERSION"))
        );
    }
}

#[test]
fn json_and_full_report_are_exclusive() {
    let out = run(&["--json", "--full-report"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be combined"));
}

/// An empty corpus fails in every mode, and `--json` still prints a payload
/// a consumer can parse.
#[test]
fn an_empty_corpus_fails_with_a_json_payload() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-empty");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = tmp.join("sigma");
    fs::create_dir_all(sigma.join("rules")).unwrap();

    let out = run(&["--json", "--path", sigma.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let payload: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be one JSON payload");
    assert_eq!(payload["total"], 0);
    assert_eq!(payload["version"], env!("CARGO_PKG_VERSION"));
    assert!(
        payload["error"]
            .as_str()
            .unwrap()
            .contains("No regression entries")
    );

    let out = run(&["--path", sigma.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("::error title=regressiondata-check::"),
        "got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// The default console output points each failure at its `info.yml` and
/// appends the summary to `$GITHUB_STEP_SUMMARY`.
#[test]
fn default_output_annotates_the_info_yml_and_writes_the_summary() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-github");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = make_sigma_root(&tmp);
    let summary = tmp.join("summary.md");

    let out = Command::new(BIN)
        .args(["--path", sigma.to_str().unwrap()])
        .env("GITHUB_STEP_SUMMARY", &summary)
        .output()
        .expect("spawn regressiondata-check");
    assert_eq!(out.status.code(), Some(1), "the missing sample must fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let info = sigma
        .join("regression_data")
        .join("rules")
        .join("fixture")
        .join("info.yml");
    // Annotation properties escape `:` and `,` (a Windows drive is `C%3A`).
    let file = info
        .display()
        .to_string()
        .replace('%', "%25")
        .replace(':', "%3A")
        .replace(',', "%2C");
    assert!(
        stdout.contains(&format!("::error file={file},title=")),
        "got:\n{stdout}"
    );
    let md = fs::read_to_string(&summary).expect("the summary must be written");
    assert!(md.contains("## regressiondata-check"), "{md}");
    assert!(md.contains("### Failures"), "{md}");
    let _ = fs::remove_dir_all(&tmp);
}

/// A self-contained root carries the `config.yaml` it was captured with: its
/// `placeholders:` resolve the `|expand` rules on replay. Without it the rule
/// is rejected (an unresolved placeholder) and its entry fails; a malformed
/// block fails the run and names the file. The values come from a CSV lookup
/// table, relative to `config.yaml`.
#[test]
fn placeholders_come_from_the_root_config_yaml() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-placeholders");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = tmp.join("sigma");
    fs::create_dir_all(sigma.join("rules")).unwrap();
    fs::write(
        sigma.join("rules").join("expand.yml"),
        "title: Expand\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nstatus: test\nlevel: low\n\
         logsource:\n  product: windows\ndetection:\n  selection:\n    event_id: 1\n\
         \x20   user|expand: '%Administrators%'\n  condition: selection\n",
    )
    .unwrap();
    let info_dir = sigma.join("regression_data").join("rules").join("fixture");
    fs::create_dir_all(&info_dir).unwrap();
    fs::write(
        info_dir.join("info.yml"),
        "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\n\
         rules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ntest_cases:\n    - name: test\n\
         \x20     type: json\n      path: fixture.json\n",
    )
    .unwrap();
    fs::write(
        info_dir.join("fixture.json"),
        "{\"event_id\": 1, \"user\": \"root\"}\n",
    )
    .unwrap();
    let root = sigma.to_str().unwrap();

    let out = run(&["--path", root]);
    assert!(
        !out.status.success(),
        "an unresolved placeholder must fail the entry: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    fs::create_dir_all(sigma.join("lookups")).unwrap();
    fs::write(
        sigma.join("lookups").join("administrators.csv"),
        "account\nadmin\nroot\n",
    )
    .unwrap();
    fs::write(
        sigma.join("config.yaml"),
        "git:\n  offline: true\nplaceholders:\n  Administrators:\n    file: lookups/administrators.csv\n",
    )
    .unwrap();
    let out = run(&["--path", root]);
    assert!(
        out.status.success(),
        "the configured placeholder must resolve: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("1 placeholder variable(s)"));

    fs::write(
        sigma.join("config.yaml"),
        "placeholders:\n  Administrators: []\n",
    )
    .unwrap();
    let out = run(&["--path", root]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("config.yaml") && stderr.contains("lists no values"),
        "{stderr}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// An `info.yml` that `load_all` cannot parse must be counted in `X` and shown
/// as a failure, never dropped from both Y and X (which would pass the CI).
#[test]
fn unparsable_info_yml_is_counted_as_a_failure() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-unparsable");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = tmp.join("sigma");
    fs::create_dir_all(sigma.join("rules")).unwrap();
    fs::write(
        sigma.join("rules").join("fixture_rule.yml"),
        "title: Fixture Rule\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nstatus: test\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    event_id: 1\n  condition: selection\n",
    )
    .unwrap();
    let info_dir = sigma.join("regression_data").join("rules").join("fixture");
    fs::create_dir_all(&info_dir).unwrap();
    fs::write(info_dir.join("info.yml"), INFO_YML).unwrap();
    fs::write(info_dir.join("dummy.json"), "{\"event_id\": 1}\n").unwrap();
    let broken_dir = sigma.join("regression_data").join("rules").join("broken");
    fs::create_dir_all(&broken_dir).unwrap();
    fs::write(broken_dir.join("info.yml"), "not: [valid: yaml\n").unwrap();

    let out = run(&["--path", sigma.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("1/2 Pass (50.0%) — 1 failed"), "{stdout}");
    assert!(stdout.contains("| FAIL | invalid info.yml"), "{stdout}");
    assert!(stdout.contains("::error file="), "{stdout}");

    let out = run(&["--json", "--path", sigma.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let payload: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be one JSON payload");
    assert_eq!(payload["total_files"], 2);
    assert_eq!(payload["valid_files"], 1);
    assert_eq!(payload["failed_count"], 1);
    let file = payload["failed"][0]["file"]
        .as_str()
        .unwrap()
        .replace('\\', "/");
    assert!(file.ends_with("broken/info.yml"), "got: {file}");
    let _ = fs::remove_dir_all(&tmp);
}

const MATCH_RULE_YML: &str = "title: Fixture Rule\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nstatus: test\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    event_id: 1\n  condition: selection\n";

/// A one-rule, one-entry, passing fixture under `root/sigma`: the rule id is
/// `aaaaaaaa-…`, the sample is `data.json` holding one matching event.
fn make_passing_fixture(tmp: &std::path::Path) -> PathBuf {
    let sigma = tmp.join("sigma");
    fs::create_dir_all(sigma.join("rules")).unwrap();
    fs::write(sigma.join("rules").join("fixture_rule.yml"), MATCH_RULE_YML).unwrap();
    let info_dir = sigma.join("regression_data").join("rules").join("fixture");
    fs::create_dir_all(&info_dir).unwrap();
    fs::write(
        info_dir.join("info.yml"),
        "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\nrules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ntest_cases:\n    - name: test\n      type: json\n      match_count: 1\n      path: data.json\n",
    )
    .unwrap();
    fs::write(info_dir.join("data.json"), "{\"event_id\": 1}\n").unwrap();
    sigma
}

/// `--rules` restricts the loaded rule set to the named directories, resolved
/// against `--path` and repeatable: the upstream workflow's `--rules-paths
/// rules rules-emerging-threats rules-threat-hunting` is reproduced exactly.
#[test]
fn rules_option_restricts_the_loaded_rule_set() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-rules");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = tmp.join("sigma");
    fs::create_dir_all(sigma.join("rules")).unwrap();
    fs::create_dir_all(sigma.join("rules-extra")).unwrap();
    fs::write(
        sigma.join("rules").join("base_rule.yml"),
        "title: Base Rule\nid: cccccccc-cccc-4ccc-9ccc-cccccccccccc\nstatus: test\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    event_id: 3\n  condition: selection\n",
    )
    .unwrap();
    fs::write(
        sigma.join("rules-extra").join("extra_rule.yml"),
        "title: Extra Rule\nid: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb\nstatus: test\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    event_id: 1\n  condition: selection\n",
    )
    .unwrap();
    let info_dir = sigma.join("regression_data").join("rules").join("extra");
    fs::create_dir_all(&info_dir).unwrap();
    fs::write(
        info_dir.join("info.yml"),
        "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\nrules:\n    - id: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb\ntest_cases:\n    - name: test\n      type: json\n      match_count: 1\n      path: data.json\n",
    )
    .unwrap();
    fs::write(info_dir.join("data.json"), "{\"event_id\": 1}\n").unwrap();
    let root = sigma.to_str().unwrap();

    // Default: every `rules*` directory, so `rules-extra` is loaded.
    let out = run(&["--path", root]);
    assert!(
        out.status.success(),
        "the default run loads rules-extra: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // `--rules rules` excludes it: the entry's rule is not in the loaded set.
    let out = run(&["--path", root, "--rules", "rules"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "--rules must leave the rule out"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not in the loaded rule set"),
        "got: {stderr}"
    );

    // Naming both directories restores the rule; the option is repeatable.
    let out = run(&["--path", root, "--rules", "rules", "--rules", "rules-extra"]);
    assert!(
        out.status.success(),
        "both rule directories must load: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn rules_option_rejects_a_missing_or_unknown_value() {
    let out = run(&["--rules"]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("Missing value for --rules") && err.contains("--rules <DIR>"),
        "got: {err}"
    );

    let out = run(&["--rules", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Invalid value for --rules"),
        "got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let tmp = std::env::temp_dir().join("regressiondata-check-cli-rules-missing");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = make_passing_fixture(&tmp);
    let out = run(&["--path", sigma.to_str().unwrap(), "--rules", "no-such-dir"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--rules: not a directory"),
        "got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// `--hir-cache` writes the compiled rule subset on a cold run and warm-starts
/// the engine on the next one; a missing or flag-like value is refused.
#[test]
fn hir_cache_option_warm_starts_and_rejects_bad_values() {
    let out = run(&["--hir-cache"]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("Missing value for --hir-cache") && err.contains("--hir-cache <FILE>"),
        "got: {err}"
    );

    let out = run(&["--hir-cache", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Invalid value for --hir-cache"),
        "got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let tmp = std::env::temp_dir().join("regressiondata-check-cli-hir-cache");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = make_passing_fixture(&tmp);
    let cache = tmp.join("engine.hir");
    let cache_arg = cache.to_str().unwrap();
    let root = sigma.to_str().unwrap();

    let out = run(&["--path", root, "--hir-cache", cache_arg]);
    assert!(
        out.status.success(),
        "the cold run must pass: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(cache.is_file(), "the cold run writes the cache file");
    let warm_before = fs::metadata(&cache).unwrap().modified().unwrap();

    let out = run(&["--path", root, "--hir-cache", cache_arg]);
    assert!(
        out.status.success(),
        "the warm run must validate the same entry: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("1/1 Pass"),
        "got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        fs::metadata(&cache).unwrap().modified().unwrap(),
        warm_before,
        "the warm run must read the cache, not recompile and rewrite it"
    );

    // Editing a referenced rule rotates the key: the next run recompiles and
    // sees the edited rule (here: the rule no longer matches the sample).
    let rule_path = sigma.join("rules").join("fixture_rule.yml");
    let edited = fs::read_to_string(&rule_path)
        .unwrap()
        .replace("event_id: 1", "event_id: 2");
    fs::write(&rule_path, edited).unwrap();
    let out = run(&["--path", root, "--hir-cache", cache_arg]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "the edited rule must not match: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("RULE NOT MATCHED"),
        "got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_ne!(
        fs::metadata(&cache).unwrap().modified().unwrap(),
        warm_before,
        "the cache is rewritten for the edited rule set"
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// A correlation entry is replayed against the rule subset: its base rules and
/// the correlation travel with it even though no entry names the base rules,
/// and an unreferenced rule stays out of the engine.
#[test]
fn correlation_entry_passes_through_the_rule_subset() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-subset-corr");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = tmp.join("sigma");
    fs::create_dir_all(sigma.join("rules")).unwrap();
    fs::write(
        sigma.join("rules").join("base.yml"),
        "title: Base\nid: 11111111-1111-4111-8111-111111111111\nstatus: stable\n\
         level: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    \
         event_id: 1\n  condition: selection\n",
    )
    .unwrap();
    fs::write(
        sigma.join("rules").join("corr.yml"),
        "title: Burst\nid: 55555555-5555-4555-8555-555555555555\nstatus: experimental\n\
         correlation:\n  type: event_count\n  rules:\n    - \
         11111111-1111-4111-8111-111111111111\n  timespan: 5m\n  condition:\n    gte: 2\n",
    )
    .unwrap();
    // Unreferenced by any entry: must not reach the engine.
    fs::write(
        sigma.join("rules").join("unused.yml"),
        "title: Unused\nid: 22222222-2222-4222-8222-222222222222\nstatus: test\nlevel: low\n\
         logsource:\n  product: windows\ndetection:\n  selection:\n    event_id: 1\n  \
         condition: selection\n",
    )
    .unwrap();
    let info_dir = sigma.join("regression_data").join("rules").join("corr");
    fs::create_dir_all(&info_dir).unwrap();
    fs::write(
        info_dir.join("info.yml"),
        "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\n\
         author: test\nrules:\n    - id: 55555555-5555-4555-8555-555555555555\n\
         test_cases:\n    - name: test\n      type: json\n      match_count: 1\n      \
         path: regression_data/rules/corr/a.json\n",
    )
    .unwrap();
    fs::write(
        info_dir.join("a.json"),
        "{\"event_id\": 1, \"UtcTime\": \"2026-01-01 00:00:01.000\"}\n\
         {\"event_id\": 1, \"UtcTime\": \"2026-01-01 00:00:02.000\"}\n",
    )
    .unwrap();

    let out = run(&["--path", sigma.to_str().unwrap(), "--json"]);
    assert!(
        out.status.success(),
        "the correlation must still replay on its subset: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be one JSON payload");
    assert_eq!(payload["passed"], 1, "{payload}");
    assert_eq!(payload["failed_count"], 0, "{payload}");
    let _ = fs::remove_dir_all(&tmp);
}

/// An entry with no `test_cases` (`cisco_cli_dot1x_disabled` upstream) is
/// skipped with a warning, as the upstream runner does, instead of failing a
/// file the upstream CI passes.
#[test]
fn entry_without_test_cases_is_skipped_with_a_warning() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-empty-cases");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = tmp.join("sigma");
    fs::create_dir_all(sigma.join("rules")).unwrap();
    fs::write(sigma.join("rules").join("fixture_rule.yml"), MATCH_RULE_YML).unwrap();
    let info_dir = sigma.join("regression_data").join("rules").join("empty");
    fs::create_dir_all(&info_dir).unwrap();
    fs::write(
        info_dir.join("info.yml"),
        "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\nrules:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\n",
    )
    .unwrap();

    let out = run(&["--path", sigma.to_str().unwrap()]);
    // Normalise the Windows separator so the path substring is platform-neutral.
    let stderr = String::from_utf8_lossy(&out.stderr).replace('\\', "/");
    let stdout = String::from_utf8_lossy(&out.stdout).replace('\\', "/");
    assert!(
        out.status.success(),
        "the empty entry must not fail the run: {stdout}{stderr}"
    );
    assert!(
        stdout.contains("1/1 Pass") && stdout.contains("0 failed, 1 skipped"),
        "got:\n{stdout}"
    );
    assert!(
        stderr.contains("declare no test_cases") && stderr.contains("rules/empty/info.yml"),
        "the skipped entry must be named in a warning, got: {stderr}"
    );

    let out = run(&["--full-report", "--path", sigma.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&out.stdout).replace('\\', "/");
    assert!(
        stdout.contains("rules/empty/info.yml | SKIP |"),
        "full report must show the entry as SKIP, got:\n{stdout}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// `--json` reports the hit count of every (test case, rule) check, passing or
/// failing, so a count mismatch is diagnosable from the numbers alone.
#[test]
fn json_payload_carries_per_test_case_counts() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-counts");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = make_passing_fixture(&tmp);

    let out = run(&["--json", "--path", sigma.to_str().unwrap()]);
    assert!(out.status.success());
    let payload: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be one JSON payload");
    let cases = payload["test_cases"]
        .as_array()
        .expect("the payload must carry the per-test-case counts");
    assert_eq!(cases.len(), 1, "one (test case, rule) check: {cases:?}");
    let case = &cases[0];
    assert_eq!(case["test"], "test[0] test");
    assert_eq!(case["rule_id"], "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa");
    assert_eq!(case["hits"], 1);
    assert_eq!(case["expected"], 1);
    assert_eq!(case["passed"], true);
    assert!(
        case["file"]
            .as_str()
            .unwrap()
            .replace('\\', "/")
            .ends_with("rules/fixture/info.yml"),
        "got: {case}"
    );

    // A mismatch still carries both numbers (here: declared 2, got 1).
    let info = sigma
        .join("regression_data")
        .join("rules")
        .join("fixture")
        .join("info.yml");
    let bumped = fs::read_to_string(&info)
        .unwrap()
        .replace("match_count: 1", "match_count: 2");
    fs::write(&info, bumped).unwrap();
    let out = run(&["--json", "--path", sigma.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let payload: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be one JSON payload");
    let case = &payload["test_cases"][0];
    assert_eq!(case["hits"], 1);
    assert_eq!(case["expected"], 2);
    assert_eq!(case["passed"], false);
    let _ = fs::remove_dir_all(&tmp);
}
