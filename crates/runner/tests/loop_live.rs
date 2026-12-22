// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Live shared-pipeline loop (`run_with_cli`, AD-6): a live collector sends
//! one matching event and stays open (the main task keeps a sender clone); a
//! bloom of the configured stop-file triggers the graceful shutdown → drain →
//! final flush → offline upload. Live mode still logs final flush errors
//! instead of propagating them (`propagate_final_flush_error`); a collector
//! that fails ends the run with an error (`loop_live_failure.rs`).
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
async fn live_loop_stop_file_triggers_drain_flush_and_offline_upload() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let stop_file = tmp.path().join("stop");
    let sigma = write_sigma_root(
        tmp.path(),
        "  working_branch: sigmacatch/live-test\n",
        &format!("stop_file: {}\n", stop_file.display()),
    );
    let regression_dir = sigma.join("regression_data");
    std::fs::create_dir_all(&regression_dir).expect("mkdir regression_data");

    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    let kind = FakeKind::new("live-test")
        .with_event(sshd_event())
        .finishing(Finish::AwaitStop);
    let task = tokio::spawn(async move {
        let cli = CliArgs {
            max_runs: None,
            ..CliArgs::default()
        };
        run_with_cli(&kind, cli, PathBuf::from("config.yaml"), sink_factory()).await
    });

    // Let the pipeline spin up (collector task, stop-file poller), then bloom
    // the stop file. The poller runs every 500 ms, so shutdown lands quickly.
    tokio::time::sleep(Duration::from_millis(800)).await;
    std::fs::write(&stop_file, "stop").expect("write stop file");

    task.await
        .expect("run task must complete")
        .expect("live pipeline must finish");

    let data = sshd_data_file(&regression_dir);
    assert!(
        data.exists(),
        "the .log data file must sit next to info.yml: {data:?}"
    );
}
