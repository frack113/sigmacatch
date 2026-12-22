// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! A live run whose collector fails (`run_with_cli`, AD-6): the collector
//! sends one matching event, then returns an error. Nothing can produce events
//! anymore, so the run stops with that error instead of idling on the open
//! channel, and the final flush still writes the event it had received.
//!
//! This file is its own process (single test) because `logging::init` installs
//! a global tracing subscriber and the pipeline resolves `config.yaml`, `logs/`
//! and the stop-file against the process cwd (`set_current_dir`).

#![cfg(target_os = "linux")]

mod common;
use common::{FakeKind, Finish, sink_factory, sshd_data_file, sshd_event, write_sigma_root};

use std::path::PathBuf;
use std::time::Duration;

use sigmacatch_core::config::CliArgs;
use sigmacatch_runner::run_with_cli;

#[tokio::test]
async fn live_collector_failure_ends_the_run_with_an_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sigma = write_sigma_root(tmp.path(), "", "");
    let regression_dir = sigma.join("regression_data");
    std::fs::create_dir_all(&regression_dir).expect("mkdir regression_data");

    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    let kind = FakeKind::new("live-failure")
        .with_event(sshd_event())
        .finishing(Finish::Fail);
    let cli = CliArgs {
        max_runs: None,
        ..CliArgs::default()
    };
    let task = tokio::spawn(async move {
        run_with_cli(&kind, cli, PathBuf::from("config.yaml"), sink_factory()).await
    });

    let error = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("a live run whose collector failed must not idle")
        .expect("run task must complete")
        .expect_err("a failed collector must fail the run");
    assert!(
        error
            .to_string()
            .contains("collector finished with an error"),
        "unexpected error: {error}"
    );

    let data = sshd_data_file(&regression_dir);
    assert!(
        data.exists(),
        "the final flush must still write the .log data file: {data:?}"
    );
}
