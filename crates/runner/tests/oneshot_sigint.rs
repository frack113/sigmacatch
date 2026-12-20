// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Ctrl-C shutdown (`run_with_cli`): a one-shot collector holds its channel
//! open until the runner signals shutdown. The test sends SIGINT to its own
//! process: the spawned ctrl-C handler reacts (log + shutdown signal) and the
//! one-shot loop's shutdown arm breaks out; the final flush then generates +
//! uploads (offline: commit skipped) the buffered event.
//!
//! This file is its own process (single test) because `logging::init` installs
//! a global tracing subscriber, the pipeline resolves `config.yaml` and
//! `logs/` against the process cwd (`set_current_dir`), and the test signals
//! the process itself.

#![cfg(target_os = "linux")]

mod common;
use common::{FakeKind, Finish, sink_factory, sshd_data_file, sshd_event, write_sigma_root};

use std::path::PathBuf;
use std::time::Duration;

use sigmacatch_core::config::CliArgs;
use sigmacatch_runner::run_with_cli;

#[tokio::test]
async fn sigint_triggers_ctrl_c_handler_and_oneshot_shutdown_arm() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sigma = write_sigma_root(tmp.path(), "", "");
    std::fs::create_dir_all(sigma.join("regression_data")).expect("mkdir regression_data");

    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    let kind = FakeKind::new("oneshot-sigint")
        .with_event(sshd_event())
        .finishing(Finish::AwaitStop)
        .one_shot();
    let cli = CliArgs {
        max_runs: None,
        ..CliArgs::default()
    };
    let run_task = tokio::spawn(async move {
        run_with_cli(&kind, cli, PathBuf::from("config.yaml"), sink_factory()).await
    });

    // Give the pipeline a moment to load the rules and arm its handlers,
    // then deliver SIGINT to this process: the spawned ctrl-C handler must
    // react and shut the one-shot loop down gracefully.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    std::process::Command::new("sh")
        .args(["-c", &format!("kill -INT {}", std::process::id())])
        .status()
        .expect("kill -INT must be deliverable");

    tokio::time::timeout(Duration::from_secs(20), run_task)
        .await
        .expect("SIGINT shutdown must not hang")
        .expect("run task must complete")
        .expect("one-shot run must finish cleanly after SIGINT");

    let data = sshd_data_file(&sigma.join("regression_data"));
    assert!(
        data.exists(),
        "the final flush must write the .log data file: {data:?}"
    );
}
