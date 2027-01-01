// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! A live run whose collector returns (`run_with_cli`): no source is left to
//! produce events, so the run ends instead of idling cycle after cycle on the
//! channel the caller keeps open.
//!
//! This file is its own process (single test) because `logging::init` installs
//! a global tracing subscriber and the pipeline resolves `config.yaml`, `logs/`
//! and the stop-file against the process cwd (`set_current_dir`).

#![cfg(target_os = "linux")]

mod common;
use common::{FakeKind, sink_factory, write_sigma_root};

use std::path::PathBuf;
use std::time::Duration;

use sigmacatch_core::config::CliArgs;
use sigmacatch_runner::run_with_cli;

#[tokio::test]
async fn a_live_collector_that_returns_ends_the_run() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_sigma_root(tmp.path(), "", "");
    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    // No `max_runs`: only the end of the collector can end this run.
    let kind = FakeKind::new("live-end").finishing(common::Finish::Return);
    let cli = CliArgs::default();
    let task = tokio::spawn(async move {
        run_with_cli(&kind, cli, PathBuf::from("config.yaml"), sink_factory()).await
    });
    tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("a live run whose collector returned must not idle")
        .expect("run task must complete")
        .expect("the run ends cleanly");
}
