// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! A run whose generation task panics (`run_with_cli`): the run ends with an
//! error instead of a clean exit, and the final diagnostics record says why.
//!
//! This file is its own process (single test) because `logging::init` installs
//! a global tracing subscriber and the pipeline resolves `config.yaml`, `logs/`
//! and the stop-file against the process cwd (`set_current_dir`).

#![cfg(target_os = "linux")]

mod common;
use common::{
    FakeKind, Finish, SSHD_RULE_ID, find_file, panicking_sink_factory, sshd_event, write_sigma_root,
};

use std::path::PathBuf;
use std::time::Duration;

use sigmacatch_core::config::CliArgs;
use sigmacatch_runner::run_with_cli;

#[tokio::test(start_paused = true)]
async fn a_generation_panic_fails_the_run_and_is_reported_in_the_diagnostics() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sigma = write_sigma_root(tmp.path(), "", "");
    std::fs::create_dir_all(sigma.join("regression_data")).expect("mkdir regression_data");

    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    // The event matches the rule, so the first generation opens a cycle, in
    // which the sink panics.
    let kind = FakeKind::new("generation-panic")
        .with_event(sshd_event())
        .finishing(Finish::AwaitStop);
    let cli = CliArgs {
        diagnostics: true,
        ..CliArgs::default()
    };
    let task = tokio::spawn(async move {
        run_with_cli(
            &kind,
            cli,
            PathBuf::from("config.yaml"),
            panicking_sink_factory(),
        )
        .await
    });
    let error = tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .expect("a run whose generation panicked must end")
        .expect("run task must complete")
        .expect_err("a generation panic must fail the run");
    assert!(
        error.to_string().contains("generation task panicked"),
        "unexpected error: {error}"
    );

    // Nothing could be written: the data of the run is lost, and the final
    // diagnostics record says so.
    let written = find_file(
        &sigma.join("regression_data"),
        &format!("{SSHD_RULE_ID}.log"),
    );
    assert!(
        written.is_none(),
        "no regression data may be written: {written:?}"
    );
    let path = tmp.path().join("logs").join("diagnostics.jsonl");
    let content = std::fs::read_to_string(&path).expect("the diagnostics file must exist");
    let final_record: serde_json::Value = content
        .lines()
        .map(|line| serde_json::from_str(line).expect("one JSON object per line"))
        .find(|record: &serde_json::Value| record["kind"] == "final")
        .expect("a final record must be written");
    assert!(
        final_record["failure"]
            .as_str()
            .is_some_and(|failure| failure.contains("generation task panicked")),
        "{final_record}"
    );
}
