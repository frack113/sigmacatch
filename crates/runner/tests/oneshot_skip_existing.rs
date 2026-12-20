// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Existing-regression skip (`run_with_cli`, AD-5): when every loaded rule
//! already has regression data (parseable `info.yml` + non-empty data file)
//! and `--all-rules` is not set, the rule list empties out and the pipeline
//! bails with "0 rules loaded" before any collection starts.
//!
//! This file is its own process (single test) because `logging::init` installs
//! a global tracing subscriber and the pipeline resolves `config.yaml` and
//! `logs/` against the process cwd (`set_current_dir`).

#![cfg(target_os = "linux")]

mod common;
use common::{FakeKind, SSHD_RULE_ID, sink_factory, sshd_event, write_sigma_root};

use std::path::PathBuf;

use sigmacatch_core::config::CliArgs;
use sigmacatch_runner::run_with_cli;

#[tokio::test]
async fn all_rules_have_existing_regression_data_bails_without_collecting() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sigma = write_sigma_root(tmp.path(), "", "");

    // Pre-existing regression data for the only rule: a parseable info.yml
    // (rules[0].id = the rule id) plus a non-empty data file. The directory
    // mirrors the rule's relative path (rules/sshd), matching the layout the
    // runner itself writes.
    let data_dir = sigma.join("regression_data").join("rules").join("sshd");
    std::fs::create_dir_all(&data_dir).expect("mkdir regression_data/rules/sshd");
    std::fs::write(
        data_dir.join("info.yml"),
        format!(
            "id: 00000000-1111-4222-8333-444455556666\ndescription: pre-existing fixture\ndate: \"2026-09-19\"\nauthor: runner-test\nrules:\n    - id: {SSHD_RULE_ID}\n"
        ),
    )
    .expect("write info.yml");
    let data_file = data_dir.join(format!("{SSHD_RULE_ID}.log"));
    std::fs::write(&data_file, "Aug 23 10:00:03 fixture sshd[1]: existing\n")
        .expect("write existing data file");

    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    // No --all-rules: the existing regression data must exclude the rule.
    let cli = CliArgs {
        max_runs: None,
        ..CliArgs::default()
    };
    let kind = FakeKind::new("oneshot-skip-existing")
        .with_event(sshd_event())
        .one_shot();
    let error = run_with_cli(&kind, cli, PathBuf::from("config.yaml"), sink_factory())
        .await
        .expect_err("pipeline must bail when every rule already has regression data");
    let message = error.to_string();
    assert!(
        message.contains("0 rules loaded"),
        "expected the 0-rules bail, got: {message}"
    );
    assert_eq!(kind.built_with(), None, "no collector may be built");

    // The run must not have appended fresh data next to the fixture.
    let content = std::fs::read_to_string(&data_file).expect("read data file");
    assert_eq!(
        content, "Aug 23 10:00:03 fixture sshd[1]: existing\n",
        "pre-existing data file must stay untouched"
    );
}
