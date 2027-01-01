// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! A run whose regression data cannot be pushed (`run_with_cli`): the data
//! stays on disk and the run ends with an error naming its rules, instead of
//! ending well as if the data had reached the fork.
//!
//! This file is its own process (single test) because `logging::init` installs
//! a global tracing subscriber and the pipeline resolves `config.yaml`, `logs/`
//! and the stop-file against the process cwd (`set_current_dir`).

#![cfg(target_os = "linux")]

mod common;
use common::{FakeKind, SSHD_RULE_ID, find_file, sink_factory, sshd_event};

use std::path::{Path, PathBuf};
use std::process::Command;

use sigmacatch_core::config::CliArgs;
use sigmacatch_runner::run_with_cli;

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .status()
        .expect("git must run");
    assert!(status.success(), "git {args:?} in {}", dir.display());
}

/// A bare repository holding the rule on `main`: the upstream the run clones.
fn upstream(dir: &Path) -> PathBuf {
    let work = dir.join("upstream-work");
    std::fs::create_dir_all(work.join("rules")).unwrap();
    std::fs::write(work.join("rules/sshd.yml"), common::SSHD_RULE).unwrap();
    git(&work, &["init", "-b", "main"]);
    git(&work, &["add", "."]);
    git(
        &work,
        &[
            "-c",
            "user.name=up",
            "-c",
            "user.email=up@example.com",
            "commit",
            "-m",
            "rules",
        ],
    );
    let bare = dir.join("upstream.git");
    git(
        dir,
        &[
            "clone",
            "--bare",
            work.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    std::fs::remove_dir_all(&work).unwrap();
    bare
}

#[tokio::test(start_paused = true)]
async fn data_that_cannot_be_pushed_fails_the_run_and_stays_on_disk() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let upstream = upstream(tmp.path());
    // The fork refuses every push: the run's commit is rolled back and the data
    // stays unsent.
    let fork = tmp.path().join("fork.git");
    git(
        tmp.path(),
        &["init", "--bare", "-b", "main", fork.to_str().unwrap()],
    );
    let hooks = fork.join("hooks");
    std::fs::create_dir_all(&hooks).unwrap();
    let hook = hooks.join("pre-receive");
    std::fs::write(
        &hook,
        "#!/bin/sh\necho refused by the test fork >&2\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&hook, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();

    let key = tmp.path().join("id_sigmacatch");
    let status = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "runner-test", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen must run: the commits are signed");
    assert!(status.success());

    let sigma = tmp.path().join("sigma");
    git(
        tmp.path(),
        &["clone", upstream.to_str().unwrap(), sigma.to_str().unwrap()],
    );

    let config = format!(
        "git:\n  author: runner-test\n  email: runner-test@example.com\n  sigma_repo_path: {}\n  \
         sigma_repo_url: {}\n  fork_repo_url: {}\n  offline: false\n  contrib: true\n  \
         ssh_key_path: {}\n  working_branch: sigmacatch/unsent-test\n  shallow_clone: false\n  \
         sparse_checkout: false\nfilter:\n  product: linux\n",
        sigma.display(),
        upstream.display(),
        fork.display(),
        key.display(),
    );
    std::fs::write(tmp.path().join("config.yaml"), config).unwrap();
    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    let kind = FakeKind::new("unsent-data")
        .with_event(sshd_event())
        .one_shot();
    // One live cycle: its upload fails on the fork, the final flush retries it
    // and fails the same way.
    let error = run_with_cli(
        &kind,
        CliArgs {
            max_runs: Some(1),
            ..CliArgs::default()
        },
        PathBuf::from("config.yaml"),
        sink_factory(),
    )
    .await
    .expect_err("a run whose data could not be pushed must fail");
    let message = format!("{error:#}");
    assert!(
        message.contains("was not committed or pushed") && message.contains(SSHD_RULE_ID),
        "the error must name the rule: {message}"
    );

    // The data is on disk, under the rule's entry: a later upload sends it.
    let written = find_file(
        &sigma.join("regression_data"),
        &format!("{SSHD_RULE_ID}.log"),
    );
    assert!(written.expect("the data file must stay on disk").exists());

    // Nothing reached the fork.
    let branches = Command::new("git")
        .args(["-C", fork.to_str().unwrap(), "branch", "--list"])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .expect("git must run");
    assert!(
        String::from_utf8_lossy(&branches.stdout).trim().is_empty(),
        "the fork must hold no branch"
    );
}
