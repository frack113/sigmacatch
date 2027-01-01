// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! CLI diagnostics contract for the `sigmacatch` binary (AD-5): the
//! `check-filter` and `list-rules` subcommands run against a `config.yaml` +
//! local `sigma` rules dir with no collector, no network, no git.
//!
//! The binary is the only place the full dispatch chain
//! (`main.rs` → `cli::dispatch` → `Config::load` → filter ground-truth) is
//! exercised end to end.

use std::io::Write;
use std::path::Path;
use std::process::Command;

fn run_in(cwd: &Path, args: &[&str]) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_sigmacatch"))
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("binary must run");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.code().unwrap_or(-1), text)
}

/// An unknown source is rejected by the Linux dispatch before any config or
/// source lookup, so a typo cannot silently run the default set.
#[cfg(all(
    target_os = "linux",
    any(
        feature = "auditd",
        feature = "builtin",
        feature = "sysmon",
        feature = "ebpf"
    )
))]
#[test]
fn unknown_linux_input_is_rejected_before_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (code, text) = run_in(dir.path(), &["--inputs", "journald"]);
    assert_ne!(code, 0, "unknown input must fail: {text}");
    assert!(text.contains("unknown Linux input `journald`"), "{text}");
}

/// `--inputs` only applies to the live Linux collectors; combining it with the
/// one-shot EVTX pass is rejected before any config or source lookup.
#[test]
fn inputs_and_evtx_are_mutually_exclusive() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (code, text) = run_in(dir.path(), &["--evtx", "/tmp", "--inputs", "auditd"]);
    assert_ne!(code, 0, "conflict must fail: {text}");
    assert!(
        text.contains("--inputs cannot be combined with --evtx"),
        "{text}"
    );
}

/// Write a config.yaml whose sigma repo is the relative `sigma` dir and whose
/// git section bypasses every network precondition.
fn write_config(cwd: &Path) {
    let yaml = "git:\n  author: check-test\n  email: check-test@example.com\n  sigma_repo_path: sigma\n  offline: true\nfilter:\n  product: windows\n";
    std::fs::write(cwd.join("config.yaml"), yaml).expect("write config.yaml");
}

/// A fixture covering every filter dimension the ground-truth tests exercise:
/// product (windows/linux/macos), status (stable/test/experimental/deprecated),
/// level (critical/medium/low/informational) and author list membership.
fn write_rules(cwd: &Path) {
    let rules_dir = cwd.join("sigma").join("rules");
    std::fs::create_dir_all(&rules_dir).expect("mkdir sigma/rules");

    let rules = [
        (
            "test_stable_critical.yml",
            r#"title: Windows Stable Critical
id: 11111111-1111-4111-8111-111111111111
status: stable
description: fixture
author: frack113, Elastic
date: 2026-01-01
level: critical
tags:
  - attack.credential-access
  - attack.t1003.003
  - attack.ds0005
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 1
  condition: selection
"#,
        ),
        (
            "test_linux_medium.yml",
            r#"title: Linux Test Medium
id: 22222222-2222-4222-8222-222222222222
status: test
description: fixture
author: Florian Roth
date: 2026-01-01
level: medium
logsource:
  product: linux
  service: sshd
detection:
  keywords:
    - 'Corrupted MAC on input'
  condition: keywords
"#,
        ),
        (
            "test_macos_low.yml",
            r#"title: MacOS Experimental
id: 33333333-3333-4333-8333-333333333333
status: experimental
description: fixture
author: macos-guy
date: 2026-01-01
level: low
logsource:
  product: macos
  service: process_creation
detection:
  selection:
    CommandLine: 'anything'
  condition: selection
"#,
        ),
        (
            "test_windows_deprecated.yml",
            r#"title: Windows Deprecated
id: 44444444-4444-4444-8444-444444444444
status: deprecated
description: fixture
author: other
date: 2026-01-01
level: informational
logsource:
  product: windows
  service: powershell
detection:
  selection:
    CommandLine: 'Invoke-Mimikatz'
  condition: selection
"#,
        ),
    ];
    for (name, body) in rules {
        let path = rules_dir.join(name);
        let mut file =
            std::fs::File::create(&path).unwrap_or_else(|e| panic!("create {name}: {e}"));
        file.write_all(body.trim_start().as_bytes())
            .expect("write rule");
    }
}

fn fixture() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_config(tmp.path());
    write_rules(tmp.path());
    tmp
}

#[test]
fn check_filter_help_needs_no_config() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (code, out) = run_in(tmp.path(), &["--check-filter", "--help"]);
    assert_eq!(code, 0, "help must exit 0: {}", out);
    assert!(
        out.contains("validate filter dimensions"),
        "help must describe check-filter: {out}"
    );
}

#[test]
fn list_rules_help_needs_no_config() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (code, out) = run_in(tmp.path(), &["--list-rules", "--help"]);
    assert_eq!(code, 0, "help must exit 0: {}", out);
    assert!(out.contains("list all loaded rules"), "help text: {out}");
}

#[test]
fn top_level_help_falls_through_to_parse_args() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (code, out) = run_in(tmp.path(), &["--help"]);
    assert_eq!(code, 0, "top-level --help must exit 0: {out}");
    assert!(out.contains("USAGE"), "main help text: {out}");
}

#[test]
fn unknown_flag_falls_through_to_parse_args() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (code, out) = run_in(tmp.path(), &["--no-such-flag"]);
    assert_eq!(code, 1, "unknown flag must exit 1: {out}");
    assert!(out.contains("unknown flag"), "{out}");
}

#[test]
fn evtx_missing_value_is_a_parse_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (code, out) = run_in(tmp.path(), &["--evtx"]);
    assert_eq!(code, 1, "--evtx without value must exit 1: {out}");
    assert!(out.contains("requires a value"), "{out}");
}

/// `run_in` with arguments that need not be valid UTF-8.
#[cfg(unix)]
fn run_in_os(cwd: &Path, args: &[std::ffi::OsString]) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_sigmacatch"))
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("binary must run");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.code().unwrap_or(-1), text)
}

#[cfg(unix)]
fn argv(list: &[&str]) -> Vec<std::ffi::OsString> {
    list.iter().map(std::ffi::OsString::from).collect()
}

/// A non-UTF-8 argument is reported like a rejected one, not by a panic
/// (which would exit 101) before any parsing.
#[cfg(unix)]
#[test]
fn non_utf8_argument_is_an_error_not_a_panic() {
    use std::os::unix::ffi::OsStringExt;
    let non_utf8_path = std::ffi::OsString::from_vec(vec![b'/', 0xff, b'x']);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut args = argv(&["--verbose"]);
    args.push(non_utf8_path.clone());
    let (code, out) = run_in_os(tmp.path(), &args);
    assert_eq!(code, 1, "non-UTF-8 argument must exit 1: {out}");
    assert!(!out.contains("panicked"), "{out}");
    assert!(out.contains("is not valid UTF-8"), "{out}");

    // As the argument of a subcommand it is unknown, not a panic either.
    let mut args = argv(&["list-rules"]);
    args.push(non_utf8_path.clone());
    let (code, out) = run_in_os(tmp.path(), &args);
    assert_eq!(code, 1, "unknown subcommand argument must exit 1: {out}");
    assert!(!out.contains("panicked"), "{out}");
    assert!(out.contains("Unknown argument"), "{out}");
}

/// A non-UTF-8 path is a valid `--evtx` value.
#[cfg(all(unix, feature = "evtx"))]
#[test]
fn non_utf8_evtx_path_is_forwarded() {
    use std::os::unix::ffi::OsStringExt;
    let tmp = fixture();
    let evtx_dir = tmp
        .path()
        .join("logs")
        .join(std::ffi::OsString::from_vec(vec![0xff]));
    std::fs::create_dir_all(&evtx_dir).expect("mkdir logs");
    let sample =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../common/core/tests/fixtures/sample.evtx");
    std::fs::copy(&sample, evtx_dir.join("sample.evtx")).expect("copy sample.evtx");

    let mut args = argv(&["--evtx"]);
    args.push(evtx_dir.into_os_string());
    args.push(std::ffi::OsString::from("--dry-run"));
    let (code, out) = run_in_os(tmp.path(), &args);
    assert_eq!(code, 0, "evtx dry-run must pass: {out}");
    assert!(out.contains("Found 1 EVTX file(s)"), "{out}");
    assert!(out.contains("Dry-run OK"), "{out}");
}

/// A value flag given twice is rejected instead of keeping the last value.
#[test]
fn repeated_value_flag_is_rejected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (code, out) = run_in(tmp.path(), &["--evtx", "a", "--evtx", "b"]);
    assert_eq!(code, 1, "repeated --evtx must exit 1: {out}");
    assert!(out.contains("`--evtx` is given more than once"), "{out}");
}

/// An empty author in `config.yaml` is refused with the message that asks
/// for a GitHub username. `list-rules` loads the config with the full
/// validation of a run, whatever the inputs compiled in or the privileges
/// of the host, unlike a bare collector run.
#[test]
fn empty_author_is_rejected_with_the_username_message() {
    let tmp = fixture();
    std::fs::write(
        tmp.path().join("config.yaml"),
        "git:\n  author: \"\"\n  email: user@example.com\n  sigma_repo_path: sigma\n",
    )
    .expect("write config.yaml");

    let (code, out) = run_in(tmp.path(), &["list-rules"]);
    assert_eq!(code, 1, "empty author must fail: {out}");
    assert!(out.contains("'git.author' is required"), "{out}");
    assert!(out.contains("GitHub username"), "{out}");
}

/// With the `evtx` input compiled in, `--evtx <dir>` reaches the collector:
/// the path is scanned (the file count names that directory) and `--dry-run`
/// validates the rules without building the collector.
#[cfg(feature = "evtx")]
#[test]
fn evtx_directory_is_forwarded_to_the_collector_on_dry_run() {
    let tmp = fixture();
    let evtx_dir = tmp.path().join("logs");
    std::fs::create_dir_all(&evtx_dir).expect("mkdir logs");
    let sample =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../common/core/tests/fixtures/sample.evtx");
    std::fs::copy(&sample, evtx_dir.join("sample.evtx")).expect("copy sample.evtx");

    let (code, out) = run_in(
        tmp.path(),
        &["--evtx", evtx_dir.to_str().unwrap(), "--dry-run"],
    );
    assert_eq!(code, 0, "evtx dry-run must pass: {out}");
    assert!(
        out.contains(&format!("Found 1 EVTX file(s) in {}", evtx_dir.display())),
        "the --evtx path must be forwarded: {out}"
    );
    assert!(out.contains("Dry-run OK"), "{out}");
}

#[cfg(not(feature = "evtx"))]
#[test]
fn evtx_requested_but_not_compiled_in() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (code, out) = run_in(tmp.path(), &["--evtx", "/nonexistent/file.evtx"]);
    assert_eq!(code, 1, "unbuilt evtx input must bail: {out}");
    assert!(out.contains("not compiled in"), "{out}");
}

#[test]
fn check_filter_matches_ground_truth() {
    let tmp = fixture();
    let (code, out) = run_in(tmp.path(), &["--check-filter", "--json"]);
    assert_eq!(code, 0, "check-filter must pass on fixture: {out}");
    assert!(
        out.contains("\"total_failed\": 0"),
        "no test may fail: {out}"
    );
    assert!(
        out.contains("\"total_passed\": 7"),
        "all 7 standard filter tests run: {out}"
    );
}

#[test]
fn list_rules_prints_fixture_under_default_windows_filter() {
    let tmp = fixture();
    let (code, out) = run_in(tmp.path(), &["--list-rules", "--json"]);
    assert_eq!(code, 0, "list-rules must exit 0: {out}");
    assert!(out.contains("Windows Stable Critical"), "{out}");
    assert!(out.contains("Windows Deprecated"), "{out}");
    assert!(
        !out.contains("MacOS Experimental") && !out.contains("Linux Test Medium"),
        "default filter product=windows keeps only windows rules: {out}"
    );
}

#[test]
fn check_filter_bare_runs_human_summary() {
    let tmp = fixture();
    let (code, out) = run_in(tmp.path(), &["--check-filter"]);
    assert_eq!(code, 0, "human output must exit 0: {out}");
    assert!(
        out.contains("Passed: 7") && out.contains("Failed: 0"),
        "{out}"
    );
    assert!(out.contains("Loaded 4 total rules from sigma"), "{out}");
}

#[test]
fn list_rules_coverage_human() {
    let tmp = fixture();
    let (code, out) = run_in(tmp.path(), &["--list-rules", "--coverage"]);
    assert_eq!(code, 0, "coverage must exit 0: {out}");
    assert!(out.contains("Loaded 2 rule(s)"), "{out}");
    assert!(
        out.contains("2 rule(s) without regression data"),
        "coverage summary line: {out}"
    );
}

/// Coverage counts committed data in every format, not only `.evtx`: a `.log`
/// entry covers its rule and leaves only the uncovered rule in the audit.
#[test]
fn list_rules_coverage_counts_log_entries() {
    let tmp = fixture();
    let entry_dir = tmp
        .path()
        .join("sigma/regression_data/rules/windows/builtin/logon");
    std::fs::create_dir_all(&entry_dir).expect("mkdir regression entry");
    std::fs::write(
        entry_dir.join("info.yml"),
        "id: 55555555-5555-4555-8555-555555555555\ndescription: N/A\ndate: 2026-12-20\nauthor: sigmacatch\nrules:\n    - id: 11111111-1111-4111-8111-111111111111\ntest_cases:\n    - name: Positive Detection Test\n      type: log\n      provider: linux-auditd\n      match_count: 1\n      path: regression_data/rules/windows/builtin/logon/sample.log\n",
    )
    .expect("write info.yml");
    std::fs::write(entry_dir.join("sample.log"), "type=SYSCALL msg=audit(1):\n")
        .expect("write sample.log");

    let (code, out) = run_in(tmp.path(), &["--list-rules", "--json", "--coverage"]);
    assert_eq!(code, 0, "coverage must exit 0: {out}");
    assert!(out.contains("\"with_data\": 1"), "log entry counts: {out}");
    assert!(out.contains("\"without_data\": 1"), "{out}");
    let without = out
        .split("\"rules_without_data\"")
        .nth(1)
        .unwrap_or_default();
    assert!(
        without.contains("Windows Deprecated") && !without.contains("Windows Stable Critical"),
        "only the uncovered rule is reported: {out}"
    );
}

#[test]
fn list_rules_bare_runs_human_listing() {
    let tmp = fixture();
    let (code, out) = run_in(tmp.path(), &["--list-rules"]);
    assert_eq!(code, 0, "bare list-rules must run, not print help: {out}");
    assert!(out.contains("Windows Stable Critical"), "{out}");
    assert!(out.contains("Loaded 2 rule(s)"), "{out}");
}

#[test]
fn list_rules_skips_non_technique_attack_ids_and_keeps_tactic_case() {
    let tmp = fixture();
    let (code, out) = run_in(tmp.path(), &["--list-rules", "--json"]);
    assert_eq!(code, 0, "list-rules must exit 0: {out}");
    assert!(out.contains("\"T1003.003\""), "{out}");
    assert!(out.contains("\"credential-access\""), "{out}");
    assert!(
        !out.contains("ds0005"),
        "data sources are not techniques or tactics: {out}"
    );
    assert!(
        !out.contains("CredenTial"),
        "tactic tags must not have every 't' uppercased: {out}"
    );
    assert!(
        out.contains("https://attack.mitre.org/techniques/T1003.003/credential-access/"),
        "{out}"
    );
}
