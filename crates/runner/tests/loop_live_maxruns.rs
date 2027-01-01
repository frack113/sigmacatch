// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Live interval cycle (`run_with_cli`, AD-6): a live collector sends one
//! matching event and returns (the main task's sender clone keeps the channel
//! open), so the live 30-second generation interval fires, generates the
//! batch, uploads it (offline: commit skipped) and the `--max-runs 1` limit
//! stops the loop — no stop file involved.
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

// Paused time: the runtime auto-advances to the 30-second interval tick, so
// the test does not wait a real cycle.
#[tokio::test(start_paused = true)]
async fn live_max_runs_interval_cycle_generates_uploads_and_exits() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sigma = write_sigma_root(tmp.path(), "", "");
    std::fs::create_dir_all(sigma.join("regression_data")).expect("mkdir regression_data");

    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    // A live input that holds its channel until the runner asks it to stop: one
    // that returns ends the run at once.
    let kind = FakeKind::new("live-maxruns")
        .with_event(sshd_event())
        .finishing(Finish::AwaitStop);
    let cli = CliArgs {
        max_runs: Some(1),
        ..CliArgs::default()
    };
    let task = tokio::spawn(async move {
        run_with_cli(&kind, cli, PathBuf::from("config.yaml"), sink_factory()).await
    });

    tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .expect("live max-runs run must not hang")
        .expect("run task must complete")
        .expect("live max-runs pipeline must finish");

    // Keep the process alive one more stop-file poller tick so the background
    // poller observes the shutdown flag (set by the max-runs limit, not the
    // stop file) and exits through its own break path.
    tokio::time::sleep(Duration::from_millis(700)).await;

    let data = sshd_data_file(&sigma.join("regression_data"));
    assert!(
        data.exists(),
        "the .log data file must sit next to info.yml: {data:?}"
    );
}
