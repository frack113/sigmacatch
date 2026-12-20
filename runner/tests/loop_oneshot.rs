// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! One-shot shared-pipeline loop (`run_with_cli`, AD-6): a collector emits a
//! matching event and drops its sender → the channel closes → the loop
//! drains, generates the regression batch in the final flush and uploads it
//! (offline: commit skipped, files left on disk).
//!
//! This file is its own process (single test) because `logging::init` installs
//! a global tracing subscriber and the pipeline resolves `config.yaml`, `logs/`
//! and `custom_channels.yaml` against the process cwd (`set_current_dir`).

#![cfg(target_os = "linux")]

mod common;
use common::{FakeKind, sink_factory, sshd_data_file, sshd_event, write_sigma_root};

use std::path::PathBuf;

use sigmacatch_core::config::CliArgs;
use sigmacatch_runner::run_with_cli;

#[tokio::test]
async fn oneshot_loop_offline_generates_and_uploads_batch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ssh_key = tmp.path().join("id_ed25519");
    std::fs::write(&ssh_key, "dummy").expect("write dummy ssh key");
    // SSH transport with a signing key and no working branch: exercises the
    // ssh bootstrap branch and the default `sigmacatch/<YYYYMMDD>` branch name.
    let sigma = write_sigma_root(
        tmp.path(),
        &format!("  ssh_key_path: {}\n", ssh_key.display()),
        "",
    );
    std::fs::create_dir_all(sigma.join("regression_data")).expect("mkdir regression_data");

    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    let cli = CliArgs {
        all_rules: true,
        ..CliArgs::default()
    };
    let kind = FakeKind::new("oneshot-test")
        .with_event(sshd_event())
        .one_shot();
    run_with_cli(&kind, cli, PathBuf::from("config.yaml"), sink_factory())
        .await
        .expect("one-shot pipeline must run end to end offline");

    let data = sshd_data_file(&sigma.join("regression_data"));
    assert!(
        data.exists(),
        "the .log data file must sit next to info.yml: {data:?}"
    );
}
