// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! One-shot interval cycle (`run_with_cli`, AD-6): a collector that keeps its
//! channel open (until the runner signals shutdown) so the one-shot 30-second
//! generation interval actually fires. The cycle generates + uploads (offline:
//! commit skipped) and the `--max-runs 1` limit stops the loop.
//!
//! This file is its own process (single test) because `logging::init` installs
//! a global tracing subscriber and the pipeline resolves `config.yaml` and
//! `logs/` against the process cwd (`set_current_dir`).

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
async fn oneshot_max_runs_interval_cycle_generates_uploads_and_exits() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sigma = write_sigma_root(tmp.path(), "", "");
    std::fs::create_dir_all(sigma.join("regression_data")).expect("mkdir regression_data");

    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    let cli = CliArgs {
        max_runs: Some(1),
        ..CliArgs::default()
    };
    let kind = FakeKind::new("oneshot-maxruns")
        .with_event(sshd_event())
        .finishing(Finish::AwaitStop)
        .one_shot();
    tokio::time::timeout(
        Duration::from_secs(60),
        run_with_cli(&kind, cli, PathBuf::from("config.yaml"), sink_factory()),
    )
    .await
    .expect("one-shot max-runs run must not hang")
    .expect("one-shot max-runs pipeline must finish");

    let data = sshd_data_file(&sigma.join("regression_data"));
    assert!(
        data.exists(),
        "the .log data file must sit next to info.yml: {data:?}"
    );
}
