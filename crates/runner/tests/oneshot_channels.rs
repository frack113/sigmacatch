// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Channel resolution (`run_with_cli`, AD-4): a kind whose `channels()`
//! returns `Some(non-empty)` exercises the resolved-channel branch — the
//! runner hands the resolved list to `build()` and the collector collects
//! those channels; the one-shot flow then generates and uploads (offline:
//! commit skipped) the regression data.
//!
//! This file is its own process (single test) because `logging::init` installs
//! a global tracing subscriber and the pipeline resolves `config.yaml` and
//! `logs/` against the process cwd (`set_current_dir`).

#![cfg(target_os = "linux")]

mod common;
use common::{FakeKind, sink_factory, sshd_data_file, sshd_event, write_sigma_root};

use std::path::PathBuf;

use sigmacatch_core::config::CliArgs;
use sigmacatch_runner::run_with_cli;

#[tokio::test]
async fn resolved_channels_reach_the_collector_and_data_is_written() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sigma = write_sigma_root(tmp.path(), "", "");
    std::fs::create_dir_all(sigma.join("regression_data")).expect("mkdir regression_data");

    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    let kind = FakeKind::new("oneshot-channels")
        .with_event(sshd_event())
        .resolving(vec!["sshd".to_string()])
        .one_shot();
    let cli = CliArgs {
        max_runs: None,
        ..CliArgs::default()
    };
    run_with_cli(&kind, cli, PathBuf::from("config.yaml"), sink_factory())
        .await
        .expect("one-shot pipeline with resolved channels must run");

    assert_eq!(
        kind.built_with(),
        Some(vec!["sshd".to_string()]),
        "build() must receive the channels resolved by channels()"
    );
    let data = sshd_data_file(&sigma.join("regression_data"));
    assert!(
        data.exists(),
        "the .log data file must sit next to info.yml: {data:?}"
    );
}
