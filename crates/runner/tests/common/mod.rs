// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Fixtures shared by the runner integration tests: one Sigma rule, the
//! syslog line it matches, and one configurable fake input.
#![allow(dead_code)] // not every test binary uses every item

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sigmacatch_core::regression::{DataFormat, RegressionSink, RegressionSinkFactory};
use sigmacatch_core::types::{ChannelResolver, CollectorKind, Event, EventProducer, ProducerError};
use sigmacatch_output_regression::SinkFactory;
use tokio::sync::{mpsc, watch};

pub const SSHD_RULE_ID: &str = "e76b413a-83d0-4b94-8e4c-85db4a5b8bdc";

pub const SSHD_RULE: &str = r#"title: Suspicious OpenSSH Daemon Error
id: e76b413a-83d0-4b94-8e4c-85db4a5b8bdc
status: test
description: Detects suspicious SSH / SSHD error messages that indicate a fatal or suspicious error that could be caused by exploiting attempts
references:
    - https://github.com/openssh/openssh-portable/blob/c483a5c0fb8e8b8915fad85c5f6113386a4341ca/ssherr.c
author: Florian Roth (Nextron Systems)
date: 2017-06-30
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    product: linux
    service: sshd
detection:
    keywords:
        - 'Corrupted MAC on input'
        - 'bad client public DH value'
    condition: keywords
falsepositives:
    - Unknown
level: medium
"#;

pub const SSHD_LINE: &[u8] =
    b"Aug 23 10:00:03 sigmacatch-linux sshd[123]: fatal: Corrupted MAC on input from 192.168.122.1";

/// The event the syslog input emits for [`SSHD_LINE`]; [`SSHD_RULE`] matches it.
pub fn sshd_event() -> Event {
    let mut events = sigmacatch_core::syslog_reader::parse_syslog_lines(SSHD_LINE, None)
        .expect("fixture line must parse");
    assert_eq!(events.len(), 1, "one line, one event");
    events.remove(0)
}

/// The regression sink the `sigmacatch` binary injects.
pub fn sink_factory() -> &'static dyn RegressionSinkFactory {
    static FACTORY: SinkFactory = SinkFactory;
    &FACTORY
}

/// A Sigma root at `<dir>/sigma` holding [`SSHD_RULE`] (no
/// `regression_data/`), plus an offline `<dir>/config.yaml` pointing at it.
/// `git_extra` is appended to the `git:` section (two-space indented lines)
/// and `top_extra` to the end of the file.
pub fn write_sigma_root(dir: &Path, git_extra: &str, top_extra: &str) -> PathBuf {
    let sigma = dir.join("sigma");
    let rules_dir = sigma.join("rules");
    std::fs::create_dir_all(&rules_dir).expect("mkdir sigma/rules");
    std::fs::write(rules_dir.join("sshd.yml"), SSHD_RULE).expect("write rule");
    let config_yaml = format!(
        "git:\n  author: runner-test\n  email: runner-test@example.com\n  sigma_repo_path: {}\n  offline: true\n{git_extra}filter:\n  product: linux\n{top_extra}",
        sigma.display()
    );
    std::fs::write(dir.join("config.yaml"), config_yaml).expect("write config.yaml");
    sigma
}

/// Path of the `.log` data file written next to the first `info.yml` under
/// `regression_root`; panics when no `info.yml` was written.
pub fn sshd_data_file(regression_root: &Path) -> PathBuf {
    let info = find_file(regression_root, "info.yml").expect("an info.yml must be written");
    info.parent()
        .expect("info.yml parent")
        .join(format!("{SSHD_RULE_ID}.log"))
}

/// Depth-first search for the first file named `name` under `dir`.
pub fn find_file(dir: &Path, name: &str) -> Option<PathBuf> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = std::fs::read_dir(&d).ok()?;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if entry.file_name() == name {
                return Some(p);
            }
        }
    }
    None
}

/// How the fake producer ends after sending its event.
#[derive(Debug, Clone, Copy)]
pub enum Finish {
    /// Return `Ok` at once: the channel closes.
    Return,
    /// Return an error at once (a live run logs it, stops the loop and fails
    /// the run).
    Fail,
    /// Hold the channel open until the runner asks for shutdown.
    AwaitStop,
}

/// A fake input: sends at most one event, then ends as [`Finish`] says.
pub struct FakeKind {
    name: &'static str,
    event: Option<Event>,
    finish: Finish,
    live: bool,
    channels: Option<Vec<String>>,
    built_with: Arc<Mutex<Option<Vec<String>>>>,
}

impl FakeKind {
    /// A live input (the trait default) that sends nothing and returns.
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            event: None,
            finish: Finish::Return,
            live: true,
            channels: None,
            built_with: Arc::default(),
        }
    }

    pub fn with_event(mut self, event: Event) -> Self {
        self.event = Some(event);
        self
    }

    pub fn finishing(mut self, finish: Finish) -> Self {
        self.finish = finish;
        self
    }

    /// One-shot mode (`live_capture() == false`).
    pub fn one_shot(mut self) -> Self {
        self.live = false;
        self
    }

    /// What `channels()` resolves to (`None`: no channel resolution).
    pub fn resolving(mut self, channels: Vec<String>) -> Self {
        self.channels = Some(channels);
        self
    }

    /// The channel list `build()` received; `None` if it was never called.
    pub fn built_with(&self) -> Option<Vec<String>> {
        self.built_with.lock().expect("built_with mutex").clone()
    }
}

impl CollectorKind for FakeKind {
    fn name(&self) -> &'static str {
        self.name
    }

    fn mode(&self) -> String {
        "test".to_string()
    }

    fn channels(
        &self,
        _resolver: &dyn ChannelResolver,
        _custom_map: &HashMap<String, String>,
    ) -> Option<Vec<String>> {
        self.channels.clone()
    }

    fn build(&self, channels: &[String]) -> anyhow::Result<Box<dyn EventProducer>> {
        *self.built_with.lock().expect("built_with mutex") = Some(channels.to_vec());
        Ok(Box::new(FakeProducer {
            event: self.event.clone(),
            finish: self.finish,
        }))
    }

    fn regression_format(&self) -> DataFormat {
        DataFormat::Log
    }

    fn live_capture(&self) -> bool {
        self.live
    }
}

struct FakeProducer {
    event: Option<Event>,
    finish: Finish,
}

#[async_trait]
impl EventProducer for FakeProducer {
    async fn run(
        self: Box<Self>,
        tx: mpsc::Sender<Event>,
        stop: watch::Receiver<bool>,
    ) -> Result<(), ProducerError> {
        if let Some(event) = self.event {
            tx.send(event).await.expect("channel stays open");
        }
        match self.finish {
            Finish::Return => Ok(()),
            Finish::Fail => Err(ProducerError::Message(
                "collector finished with an error".to_string(),
            )),
            Finish::AwaitStop => {
                // `tx` lives until here, so the loop cannot end on a closed
                // channel before the stop request.
                while !*stop.borrow() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Ok(())
            }
        }
    }
}

/// A regression sink that behaves like the real one, except that opening a
/// cycle panics: the generation task then fails inside `process_and_generate`.
struct PanickingSink(Box<dyn RegressionSink>);

impl RegressionSink for PanickingSink {
    fn set_author(&mut self, author: String) {
        self.0.set_author(author);
    }

    fn set_max_failed_cycles(&mut self, cycles: u32) {
        self.0.set_max_failed_cycles(cycles);
    }

    fn set_format(&mut self, format: DataFormat) {
        self.0.set_format(format);
    }

    fn set_add_json_output(&mut self, enabled: bool) {
        self.0.set_add_json_output(enabled);
    }

    fn active_rule_ids(&self) -> Vec<uuid::Uuid> {
        self.0.active_rule_ids()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn begin_cycle(&mut self) {
        panic!("the generation was asked to fail");
    }

    fn add(&mut self, alert: &sigmacatch_core::types::Alert) -> Option<Vec<String>> {
        self.0.add(alert)
    }

    fn take_blocked(&mut self) -> Vec<uuid::Uuid> {
        self.0.take_blocked()
    }
}

/// A factory whose sink panics when a generation opens a cycle.
pub fn panicking_sink_factory() -> &'static dyn RegressionSinkFactory {
    static FACTORY: PanickingFactory = PanickingFactory;
    &FACTORY
}

struct PanickingFactory;

impl RegressionSinkFactory for PanickingFactory {
    fn build(&self, path: &Path) -> anyhow::Result<Box<dyn RegressionSink>> {
        Ok(Box::new(PanickingSink(sink_factory().build(path)?)))
    }
}
