// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Empty channel resolution (`run_with_cli`, AD-4): a kind whose `channels()`
//! returns `Some` of an *empty* list takes the early-return branch — the
//! runner warns "0 channels resolved" and finishes without building a
//! collector or writing any regression data.
//!
//! This file is its own process (single test) because `logging::init` installs
//! a global tracing subscriber and the pipeline resolves `config.yaml` and
//! `logs/` against the process cwd (`set_current_dir`).

#![cfg(target_os = "linux")]

mod common;
use common::{FakeKind, sink_factory, write_sigma_root};

use std::path::PathBuf;

use sigmacatch_core::config::CliArgs;
use sigmacatch_runner::run_with_cli;

#[tokio::test]
async fn empty_resolved_channels_stop_the_run_before_building_a_collector() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sigma = write_sigma_root(tmp.path(), "", "");

    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    let kind = FakeKind::new("oneshot-empty-channels")
        .resolving(Vec::new())
        .one_shot();
    let cli = CliArgs {
        max_runs: None,
        ..CliArgs::default()
    };
    run_with_cli(&kind, cli, PathBuf::from("config.yaml"), sink_factory())
        .await
        .expect("empty resolved channels must end the run with Ok(())");

    assert_eq!(
        kind.built_with(),
        None,
        "build() must not be called when channels() resolves to an empty list"
    );
    let regression_root = sigma.join("regression_data");
    assert!(
        !regression_root.exists(),
        "no regression data must be written: {regression_root:?}"
    );
}
