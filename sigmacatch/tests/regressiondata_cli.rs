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

#[test]
fn lint_with_path_normalizes_files_in_given_root() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-fixpath");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = make_sigma_root(&tmp);
    let json_dir = sigma.join("regression_data").join("rules").join("fixture");
    let json_path = json_dir.join("aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa.json");
    fs::write(&json_path, b"{\"k\":\"v\"}").unwrap(); // no trailing newline

    let out = run(&["--lint", "--path", sigma.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = fs::read(&json_path).unwrap();
    assert_eq!(bytes, b"{\"k\":\"v\"}\n", "expected trailing newline added");
    let _ = fs::remove_dir_all(&tmp);
}

/// A pre-6471 entry is invalid, not converted: the run names the unknown key and
/// `--lint` leaves the file byte-identical instead of "normalizing" a structure
/// it cannot place.
#[test]
fn legacy_info_yml_is_invalid_and_never_rewritten() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-legacy");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = tmp.join("sigma");
    let info_dir = sigma.join("regression_data").join("rules").join("fixture");
    fs::create_dir_all(&info_dir).unwrap();
    fs::create_dir_all(sigma.join("rules")).unwrap();
    fs::write(
        sigma.join("rules").join("fixture_rule.yml"),
        "title: Fixture Rule\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nstatus: test\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    EventID: 1\n  condition: selection\n",
    )
    .unwrap();
    let legacy = "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\ndescription: test\ndate: 2026-01-01\nauthor: test\nrule_metadata:\n    - id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\n      title: Test Rule\nregression_tests_info:\n    - name: test\n      type: json\n      path: a.json\n";
    let info = info_dir.join("info.yml");
    fs::write(&info, legacy).unwrap();

    let out = run(&["--lint", "--path", sigma.to_str().unwrap()]);
    assert_eq!(
        fs::read_to_string(&info).unwrap(),
        legacy,
        "--lint must not touch an entry it cannot parse"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid info.yml") && stderr.contains("unknown field `rule_metadata`"),
        "expected the parse error to name the unknown field, got: {stderr}"
    );

    // The validation run reports the rule as without tests rather than silently
    // skipping the entry.
    let out = run(&["--path", sigma.to_str().unwrap()]);
    assert!(!out.status.success(), "an invalid entry must fail the run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid info.yml")
            && stderr.contains("unknown field `rule_metadata`")
            && stderr.contains("No regression entries found"),
        "got: {stderr}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// The removed flag and any typo must fail, not "succeed" while normalizing
/// nothing.
#[test]
fn unknown_and_renamed_flags_exit_non_zero() {
    let out = run(&["--fix"]);
    assert_eq!(out.status.code(), Some(2), "--fix must not exit 0");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("renamed --lint"),
        "the error must name the replacement, got: {err}"
    );

    let out = run(&["--lnit"]);
    assert_eq!(out.status.code(), Some(2), "a typo must not exit 0");
    assert!(String::from_utf8_lossy(&out.stderr).contains("Unknown argument: --lnit"));
}

/// `--ignore` still covers the case it documents: an entry whose sample is not
/// on disk (a partial clone) is skipped instead of failing the run.
#[test]
fn ignore_covers_a_missing_sample() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-ignore-missing");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = tmp.join("sigma");
    fs::create_dir_all(sigma.join("rules")).unwrap();
    fs::write(
        sigma.join("rules").join("fixture_rule.yml"),
        "title: Fixture Rule\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nstatus: test\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    EventID: 1\n  condition: selection\n",
    )
    .unwrap();
    let info_dir = sigma.join("regression_data").join("rules").join("fixture");
    fs::create_dir_all(&info_dir).unwrap();
    fs::write(info_dir.join("info.yml"), INFO_YML).unwrap();
    // The sample INFO_YML declares (`dummy.json`) is deliberately absent.

    let out = run(&["--path", sigma.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "a missing sample must fail by default"
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("path not found"));

    let out = run(&["--ignore", "--path", sigma.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "--ignore must skip the entry, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("[IGNORE]"),
        "got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// The upstream runner's flag, with the upstream meaning: its CI passes
/// `--ignore-validation`, because a real checkout has uncovered `test`/`stable`
/// rules. A dangling id stays a failure under the flag.
#[test]
fn ignore_validation_downgrades_coverage_to_a_warning() {
    let tmp = std::env::temp_dir().join("regressiondata-check-cli-coverage");
    let _ = fs::remove_dir_all(&tmp);
    let sigma = make_sigma_root(&tmp);
    fs::create_dir_all(sigma.join("rules")).unwrap();
    // The entry's own sample is ignored below, so only the coverage check is in
    // play: one referenced rule, one `stable` rule nothing names.
    fs::write(
        sigma.join("rules").join("covered.yml"),
        "title: Covered\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nstatus: test\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    EventID: 1\n  condition: selection\n",
    )
    .unwrap();
    fs::write(
        sigma.join("rules").join("uncovered.yml"),
        "title: Uncovered\nid: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb\nstatus: stable\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    EventID: 2\n  condition: selection\n",
    )
    .unwrap();

    let out = run(&["--ignore", "--path", sigma.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "an uncovered stable rule fails by default: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("[FAIL] rule bbbbbbbb"));

    let out = run(&[
        "--ignore",
        "--ignore-validation",
        "--path",
        sigma.to_str().unwrap(),
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "the flag must clear the coverage failure; stderr: {stderr}"
    );
    assert!(
        stderr.contains("[WARN] rule bbbbbbbb"),
        "the uncovered rule must still be reported, got: {stderr}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Warnings:        1"),
        "the warning is counted in the summary: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = fs::remove_dir_all(&tmp);
}
