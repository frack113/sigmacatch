// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Dry-run via the API (`runner::run_with_cli` + `CliArgs.dry_run`): the
//! rules are loaded and the engine is built, but no regression data is
//! written and no git operation is performed (`--dry-run` semantics).
//!
//! This file is its own process (single test) because `logging::init` installs
//! a global tracing subscriber and the pipeline resolves `config.yaml` and
//! `logs/` against the process cwd (`set_current_dir`).

#![cfg(all(target_os = "linux", feature = "builtin"))]

mod common;
use common::SSHD_RULE;

use std::collections::HashMap;
use std::path::PathBuf;

use async_trait::async_trait;
use sigmacatch::config::CliArgs;
use sigmacatch::orchestrators::syslog;
use sigmacatch::regression::DataFormat;
use sigmacatch::runner::run_with_cli;
use sigmacatch::types::CollectorKind;
use sigmacatch::types::{Event, EventProducer, ProducerError};
use tokio::sync::{mpsc, watch};

/// Dry-run never builds a collector: a minimal kind whose producer is never
/// started.
struct NoCollectorKind;

impl CollectorKind for NoCollectorKind {
    fn name(&self) -> &'static str {
        "dry-run"
    }
    fn mode(&self) -> String {
        "test".to_string()
    }
    fn channels(
        &self,
        _resolver: &dyn sigmacatch::types::ChannelResolver,
        _custom_map: &HashMap<String, String>,
    ) -> Option<Vec<String>> {
        None
    }
    fn build(&self, _channels: &[String]) -> anyhow::Result<Box<dyn EventProducer>> {
        Ok(Box::new(NoopProducer))
    }
    fn regression_format(&self) -> DataFormat {
        DataFormat::Log
    }
}

struct NoopProducer;

#[async_trait]
impl EventProducer for NoopProducer {
    async fn run(
        self: Box<Self>,
        _tx: mpsc::Sender<Event>,
        _stop: watch::Receiver<bool>,
    ) -> Result<(), ProducerError> {
        Ok(())
    }
}

#[tokio::test]
async fn dry_run_loads_rules_and_writes_nothing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    std::fs::create_dir_all(&rules_dir).expect("mkdir sigma/rules");
    std::fs::write(rules_dir.join("sshd.yml"), SSHD_RULE).expect("write rule");

    // No `regression_data` dir on purpose: dry-run must not create it.
    let config_yaml = format!(
        "git:\n  author: runner-test\n  email: runner-test@example.com\n  sigma_repo_path: {}\n  offline: true\nfilter:\n  product: linux\n",
        sigma.display()
    );
    std::fs::write(tmp.path().join("config.yaml"), config_yaml).expect("write config.yaml");

    // Fixture: parse one syslog line only to exercise the fixture pipeline
    // import; the event is never sent in dry-run mode.
    let _ = syslog::parse_line(
        b"Aug 23 10:00:03 sigmacatch-linux sshd[123]: fatal: Corrupted MAC on input from 192.168.122.1",
    )
    .expect("fixture line must parse");

    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    let cli = CliArgs {
        dry_run: true,
        ..CliArgs::default()
    };
    run_with_cli(
        &NoCollectorKind,
        cli,
        PathBuf::from("config.yaml"),
        sigmacatch::output_factory::regression_sink_factory(),
    )
    .await
    .expect("dry-run must succeed");

    let regression_root = tmp.path().join("sigma").join("regression_data");
    assert!(
        !regression_root.exists(),
        "dry-run must not create regression_data: {regression_root:?}"
    );
}
