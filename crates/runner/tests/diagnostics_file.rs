// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! `--diagnostics` (`run_with_cli`): one JSONL file at `logs/diagnostics.jsonl`
//! with a `session` header, one `cycle` object per generation cycle and a
//! `final` object after the final flush — same shape as a cycle.
//!
//! This file is its own process (single test) because `logging::init` installs
//! a global tracing subscriber and the pipeline resolves `config.yaml`,
//! `logs/` and the stop-file against the process cwd (`set_current_dir`).

#![cfg(target_os = "linux")]

mod common;
use common::{FakeKind, Finish, sink_factory, sshd_data_file, sshd_event, write_sigma_root};

use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;
use sigmacatch_core::config::CliArgs;
use sigmacatch_runner::run_with_cli;

#[tokio::test(start_paused = true)]
async fn diagnostics_file_records_session_cycle_and_final() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sigma = write_sigma_root(tmp.path(), "", "");
    std::fs::create_dir_all(sigma.join("regression_data")).expect("mkdir regression_data");

    std::env::set_current_dir(tmp.path()).expect("chdir tempdir");

    // A live input that holds its channel until the runner asks it to stop: one
    // that returns ends the run at once.
    let kind = FakeKind::new("diag-run")
        .with_event(sshd_event())
        .finishing(Finish::AwaitStop);
    let cli = CliArgs {
        max_runs: Some(1),
        diagnostics: true,
        ..CliArgs::default()
    };
    let task = tokio::spawn(async move {
        run_with_cli(&kind, cli, PathBuf::from("config.yaml"), sink_factory()).await
    });
    tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .expect("run must not hang")
        .expect("run task must complete")
        .expect("run must succeed");

    // The cycle must have generated the .log data file too.
    let data = sshd_data_file(&sigma.join("regression_data"));
    assert!(
        data.exists(),
        "the .log data file must be written: {data:?}"
    );

    let path = tmp.path().join("logs").join("diagnostics.jsonl");
    let content = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("diagnostics file {} must exist: {e}", path.display()));
    let records: Vec<Value> = content
        .lines()
        .map(|line| serde_json::from_str(line).expect("one JSON object per line"))
        .collect();
    assert!(
        records.len() >= 3,
        "session + cycle + final at least, got: {records:?}"
    );

    let header = &records[0];
    assert_eq!(header["schema"], 1);
    assert_eq!(header["kind"], "session");
    assert_eq!(header["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(header["collector"], "diag-run");
    // The fake input is not a fan-in and measures nothing: the runner reports
    // the collector itself, unmeasured.
    assert_eq!(
        header["sources"],
        serde_json::json!(["diag-run"]),
        "got: {header}"
    );
    assert_eq!(header["rules"]["loaded"], 1);
    assert_eq!(header["rules"]["candidates"], 1);
    assert_eq!(header["rules"]["existing_skipped"], 0);
    assert_eq!(header["rules"]["filtered"], 0);
    assert_eq!(header["rules"]["parse_failed"], 0);
    assert_eq!(header["rules"]["engine_skipped"], 0);
    assert_eq!(header["rules"]["correlations_loaded"], 0);

    let cycle = records
        .iter()
        .find(|record| record["kind"] == "cycle")
        .unwrap_or_else(|| panic!("a cycle record must be written: {records:?}"));
    assert_eq!(cycle["schema"], 1);
    assert_eq!(cycle["cycle"], 1);
    assert_eq!(cycle["interval_ms"], 30_000);
    assert!(cycle["generation_ms"].as_u64().is_some());
    assert_eq!(cycle["events"]["received"], 1);
    assert_eq!(cycle["events"]["processed"], 1);
    assert_eq!(cycle["events"]["dropped"], 0);
    assert_eq!(cycle["events"]["alerts_generated"], 1);
    assert_eq!(cycle["rules"]["matched"], 1);
    assert_eq!(cycle["rules"]["retired"], 1);
    assert!(cycle["rules"]["active"].as_u64().is_some());
    assert!(
        cycle["regression"]["files_written"].as_u64().unwrap_or(0) >= 1,
        "the cycle wrote regression files: {cycle}"
    );
    // Peak RSS is a real positive number; CPU is cumulative milliseconds.
    assert!(cycle["process"]["rss_peak_bytes"].as_u64().unwrap_or(0) > 0);
    assert!(cycle["process"]["cpu_user_ms"].as_u64().is_some());
    assert!(cycle["process"]["cpu_sys_ms"].as_u64().is_some());
    assert_eq!(
        cycle["sources"],
        serde_json::json!([{"name": "diag-run", "measurable": false}]),
        "an unmeasured source reports no counter: {cycle}"
    );

    // The last object is the `final` one, written after the final flush, with
    // the same shape as a cycle object.
    let last = records.last().unwrap();
    assert_eq!(last["kind"], "final", "got: {last}");
    assert_eq!(last["schema"], 1);
    for key in cycle.as_object().unwrap().keys() {
        assert!(last.get(key).is_some(), "final object is missing {key}");
    }
    assert_eq!(last["events"]["received"], 1);
    assert_eq!(last["events"]["processed"], 1);
}
