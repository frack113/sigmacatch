// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Dry-run via the API (`run_with_cli` + `CliArgs.dry_run`): the rules are
//! loaded and the engine is built, but no regression data is written and no
//! git operation is performed (`--dry-run` semantics).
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
async fn dry_run_loads_rules_and_writes_nothing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // No `regression_data` dir on purpose: dry-run must not create it.
    let sigma = write_sigma_root(tmp.path(), "", "");

    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    let cli = CliArgs {
        dry_run: true,
        ..CliArgs::default()
    };
    let kind = FakeKind::new("dry-run");
    run_with_cli(&kind, cli, PathBuf::from("config.yaml"), sink_factory())
        .await
        .expect("dry-run must succeed");

    assert_eq!(
        kind.built_with(),
        None,
        "dry-run must not build a collector"
    );
    let regression_root = sigma.join("regression_data");
    assert!(
        !regression_root.exists(),
        "dry-run must not create regression_data: {regression_root:?}"
    );
}
