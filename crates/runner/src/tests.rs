// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

use super::*;
use crate::drive::send_with;
use async_trait::async_trait;
use sigmacatch_core::regression::DataFormat;
use sigmacatch_core::types::{Alert, ChannelResolver, Event, EventProducer, ProducerError};
use std::collections::HashMap;
use tempfile::tempdir;
use tokio::sync::mpsc;

#[derive(Default)]
struct TestSink;

impl RegressionSink for TestSink {
    fn set_author(&mut self, _author: String) {}
    fn set_max_failed_cycles(&mut self, _cycles: u32) {}
    fn set_format(&mut self, _format: DataFormat) {}
    fn set_add_json_output(&mut self, _enabled: bool) {}
    fn active_rule_ids(&self) -> Vec<Uuid> {
        Vec::new()
    }
    fn is_empty(&self) -> bool {
        true
    }
    fn begin_cycle(&mut self) {}
    fn add(&mut self, _alert: &Alert) -> Option<Vec<String>> {
        None
    }
    fn take_blocked(&mut self) -> Vec<Uuid> {
        Vec::new()
    }
}

struct TestFactory;

impl RegressionSinkFactory for TestFactory {
    fn build(&self, _path: &Path) -> Result<Box<dyn RegressionSink>> {
        Ok(Box::new(TestSink))
    }
}

/// sigma/rules/linux/builtin/sshd/lnx_sshd_susp_ssh.yml (keyword list kept
/// verbatim; unused keywords trimmed to keep the fixture readable).
const SSHD_RULE: &str = r#"title: Suspicious OpenSSH Daemon Error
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

fn make_rule_dir() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    std::fs::create_dir_all(&rules_dir).unwrap();
    std::fs::write(rules_dir.join("rule.yml"), SSHD_RULE).unwrap();
    (tmp, sigma)
}

struct DummyKind;

struct DummyProducer;

#[async_trait]
impl EventProducer for DummyProducer {
    async fn run(
        self: Box<Self>,
        _tx: mpsc::Sender<Event>,
        _stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), ProducerError> {
        Ok(())
    }
}

impl CollectorKind for DummyKind {
    fn name(&self) -> &'static str {
        "dummy"
    }
    fn mode(&self) -> String {
        "test".to_string()
    }
    fn channels(
        &self,
        _resolver: &dyn ChannelResolver,
        _custom_map: &HashMap<String, String>,
    ) -> Option<Vec<String>> {
        Some(Vec::new())
    }
    fn build(&self, _channels: &[String]) -> Result<Box<dyn EventProducer>> {
        Ok(Box::new(DummyProducer))
    }
}

/// Defaults are the contract for the Windows (Evtx/live) and one-shot
/// (Evtx/one-shot) collectors: wrong values here silently corrupt the
/// contribution format or the final-flush exit code.
#[test]
fn collector_kind_defaults() {
    let (_tmp, sigma) = make_rule_dir();
    let rules = SigmahqRules::new_from_path(&sigma).unwrap();
    let engine = DetectionEngine::new(&rules).unwrap();
    let custom = HashMap::new();

    let kind = DummyKind;
    assert_eq!(kind.name(), "dummy");
    assert_eq!(kind.mode(), "test");
    assert_eq!(
        kind.channels(&engine, &custom),
        Some(Vec::<String>::new()),
        "dummy channels resolve to nothing to collect"
    );
    assert_eq!(kind.regression_format(), DataFormat::Evtx);
    assert!(kind.live_capture());
    assert!(!kind.propagate_final_flush_error());
}

/// Issue #322: without contrib the default working branch is one branch
/// from one day to the next, so the local commits accumulate on it; with
/// contrib it stays one dated branch per pull request, and a configured name
/// always wins.
#[test]
fn working_branch_name_is_stable_without_contrib() {
    let mut config = Config::default();
    assert_eq!(working_branch_name(&config), "sigmacatch/local");

    config.git.contrib = Some(true);
    let dated = working_branch_name(&config);
    assert!(
        dated.starts_with("sigmacatch/")
            && dated.len() == "sigmacatch/".len() + 8
            && dated["sigmacatch/".len()..]
                .chars()
                .all(|c| c.is_ascii_digit()),
        "a dated branch with contrib: {dated}"
    );

    config.git.contrib = None;
    config.git.working_branch = Some(" feature/x ".to_string());
    assert_eq!(working_branch_name(&config), "feature/x");
}

#[test]
fn upload_regression_empty_batches_is_noop() {
    let mut pushed = false;
    let (status, uncommitted) =
        upload_regression(&SigmaRepo::new(), Vec::new(), &mut pushed, "br", &|| false).unwrap();
    assert_eq!(status, PushStatus::CommittedOnly);
    assert!(uncommitted.is_empty());
    assert!(!pushed);
}

/// Issue #317: the "pushed" line and status follow a push that succeeded,
/// never an upload that merely returned — a local commit (contrib disabled),
/// a stop, nothing to commit. An offline upload commits nothing and reports
/// no push either.
#[test]
fn upload_regression_reports_a_push_only_after_one() {
    let mut repo = SigmaRepo::new();
    repo.set_git_operations(false, true);
    // No working branch: the upload fails before any commit, as with a
    // repository that has no `.git`.
    let mut pushed = false;
    assert!(
        upload_regression(
            &repo,
            vec![(Uuid::new_v4(), vec!["a".to_string()])],
            &mut pushed,
            "br",
            &|| false,
        )
        .is_err()
    );
    assert!(!pushed);

    let tmp = tempdir().unwrap();
    repo.set_repo_path(tmp.path().to_path_buf());
    repo.set_git_operations(true, true);
    let (status, uncommitted) = upload_regression(
        &repo,
        vec![(Uuid::new_v4(), vec!["a".to_string()])],
        &mut pushed,
        "br",
        &|| false,
    )
    .unwrap();
    assert_eq!(status, PushStatus::CommittedOnly);
    assert!(uncommitted.is_empty());
    assert!(
        !pushed,
        "no push happened, so the branch is not reported pushed"
    );
}

#[tokio::test]
async fn run_dry_validates_rules_without_writing() {
    let (_tmp, sigma) = make_rule_dir();
    let mut config = Config::default();
    config.git.sigma_repo_path = sigma.display().to_string();
    config.filter.product = "linux".to_string();

    run_dry(&config).expect("linux sshd rule must pass dry-run");

    let mut too_restrictive = Config::default();
    too_restrictive.git.sigma_repo_path = sigma.display().to_string();
    too_restrictive.filter.product = "windows".to_string();
    assert!(
        run_dry(&too_restrictive).is_err(),
        "0 rules loaded after filtering must bail"
    );
}

/// A rule the placeholder policy rejects is skipped, not fatal — the
/// dry-run must still pass and report it (#129).
#[tokio::test]
async fn run_dry_tolerates_unresolved_placeholder_rule() {
    let (_tmp, sigma) = make_rule_dir();
    std::fs::write(
        sigma.join("rules").join("placeholder.yml"),
        r#"title: ADCS CDC Chase Certificate Request
id: cccccccc-cccc-4ccc-9ccc-cccccccccccc
status: test
author: Test
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4886
    Attributes|contains: 'cdc:'
  filter_main_known_cdcs:
    Attributes|contains|expand: '%known_cdcs%'
  condition: selection and not 1 of filter_main_*
"#,
    )
    .unwrap();

    let mut config = Config::default();
    config.git.sigma_repo_path = sigma.display().to_string();

    run_dry(&config).expect("a placeholder rejection must not fail the dry-run");
}

/// Correlation regression files are written but must never enter the PR
/// batches; a captured correlation is retired and unlocks its base rules.
#[test]
fn process_and_generate_excludes_correlation_from_batches() {
    #[derive(Default)]
    struct CorrSink;
    impl RegressionSink for CorrSink {
        fn set_author(&mut self, _author: String) {}
        fn set_max_failed_cycles(&mut self, _cycles: u32) {}
        fn set_format(&mut self, _format: DataFormat) {}
        fn set_add_json_output(&mut self, _enabled: bool) {}
        fn active_rule_ids(&self) -> Vec<Uuid> {
            Vec::new()
        }
        fn is_empty(&self) -> bool {
            false
        }
        fn begin_cycle(&mut self) {}
        fn add(&mut self, alert: &Alert) -> Option<Vec<String>> {
            if alert.is_correlation() {
                Some(vec!["info.yml".to_string()])
            } else {
                None
            }
        }
        fn take_blocked(&mut self) -> Vec<Uuid> {
            Vec::new()
        }
    }

    let tmp = tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    std::fs::create_dir_all(&rules_dir).unwrap();
    std::fs::write(
        rules_dir.join("base.yml"),
        r#"title: Base
id: 11111111-1111-1111-1111-111111111111
status: stable
level: low
logsource:
  product: windows
detection:
  selection:
    EventID: 1
  condition: selection
"#,
    )
    .unwrap();
    std::fs::write(
        rules_dir.join("corr.yml"),
        r#"title: Corr
id: 55555555-5555-5555-5555-555555555555
status: experimental
correlation:
  type: event_count
  rules:
    - 11111111-1111-1111-1111-111111111111
  timespan: 5m
  condition:
    gte: 2
"#,
    )
    .unwrap();
    let rules = SigmahqRules::new_from_path_with_correlations(
        &sigma,
        sigmacatch_core::rule::CorrelationLoadConfig {
            enabled: true,
            max_timespan_secs: 900,
            event_count_max: 100,
        },
    )
    .unwrap();
    let engine = DetectionEngine::new_with_correlation_options(
        &rules,
        None,
        &sigmacatch_core::config::EngineConfig::default(),
        &std::collections::BTreeMap::new(),
        CorrelationOptions::default(),
    )
    .unwrap();
    let base_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
    assert!(engine.is_locked_rule(&base_id));

    let mut pipeline = Pipeline {
        engine,
        rules,
        regression: Box::new(CorrSink),
    };
    for sec in 1..=2 {
        let xml = format!(
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}}"/>
    <EventID>1</EventID>
    <TimeCreated SystemTime="2026-01-01T00:00:0{sec}Z"/>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <Computer>localhost</Computer>
  </System>
  <EventData><Data Name="Image">C:\Windows\System32\cmd.exe</Data></EventData>
</Event>"#
        );
        pipeline
            .engine
            .put_event(Event::from_xml(&xml).expect("synthetic XML parses"));
    }

    let (pipeline, generation) = process_and_generate(pipeline);
    let batches = generation.batches;
    assert!(
        batches.is_empty(),
        "correlation files must be excluded from the PR batches"
    );
    assert_eq!(
        generation.local_files,
        ["info.yml".to_string()],
        "the correlation files are handed out to be kept on disk (issue #316)"
    );
    assert_eq!(generation.outcome.files_written, 1);
    assert!(pipeline.rules.correlations().is_empty());
    assert!(!pipeline.engine.is_locked_rule(&base_id));
    assert!(!pipeline.engine.is_locked_rule(&corr_id));
}

/// Sink writing every detection alert (and reporting it retired), and
/// either capturing or blocking every correlation.
struct RetiringSink {
    block_correlations: bool,
    retired: HashSet<Uuid>,
    blocked: Vec<Uuid>,
}

impl RegressionSink for RetiringSink {
    fn set_author(&mut self, _author: String) {}
    fn set_max_failed_cycles(&mut self, _cycles: u32) {}
    fn set_format(&mut self, _format: DataFormat) {}
    fn set_add_json_output(&mut self, _enabled: bool) {}
    fn active_rule_ids(&self) -> Vec<Uuid> {
        Vec::new()
    }
    fn is_empty(&self) -> bool {
        false
    }
    fn begin_cycle(&mut self) {}
    fn add(&mut self, alert: &Alert) -> Option<Vec<String>> {
        if self.retired.contains(&alert.rule_id) {
            return None;
        }
        if alert.is_correlation() && self.block_correlations {
            self.blocked.push(alert.rule_id);
            self.retired.insert(alert.rule_id);
            return None;
        }
        self.retired.insert(alert.rule_id);
        Some(vec![format!("{}/info.yml", alert.rule_id)])
    }
    fn take_blocked(&mut self) -> Vec<Uuid> {
        std::mem::take(&mut self.blocked)
    }
    fn is_retired(&self, id: &Uuid) -> bool {
        self.retired.contains(id)
    }
}

/// Base rule `1111…` and an event_count ≥ 3 correlation `5555…` over it.
fn correlation_pipeline(block_correlations: bool) -> (tempfile::TempDir, Pipeline) {
    let tmp = tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    std::fs::create_dir_all(&rules_dir).unwrap();
    std::fs::write(
        rules_dir.join("base.yml"),
        "title: Base\nid: 11111111-1111-1111-1111-111111111111\nstatus: stable\nlevel: low\n\
             logsource:\n  product: windows\ndetection:\n  selection:\n    EventID: 1\n  \
             condition: selection\n",
    )
    .unwrap();
    std::fs::write(
        rules_dir.join("corr.yml"),
        "title: Corr\nid: 55555555-5555-5555-5555-555555555555\nstatus: experimental\n\
             correlation:\n  type: event_count\n  rules:\n    - \
             11111111-1111-1111-1111-111111111111\n  timespan: 5m\n  condition:\n    gte: 3\n",
    )
    .unwrap();
    let rules = SigmahqRules::new_from_path_with_correlations(
        &tmp.path().join("sigma"),
        sigmacatch_core::rule::CorrelationLoadConfig {
            enabled: true,
            max_timespan_secs: 900,
            event_count_max: 100,
        },
    )
    .unwrap();
    let engine = DetectionEngine::new_with_correlation_options(
        &rules,
        None,
        &sigmacatch_core::config::EngineConfig::default(),
        &std::collections::BTreeMap::new(),
        CorrelationOptions::default(),
    )
    .unwrap();
    let pipeline = Pipeline {
        engine,
        rules,
        regression: Box::new(RetiringSink {
            block_correlations,
            retired: HashSet::new(),
            blocked: Vec::new(),
        }),
    };
    (tmp, pipeline)
}

fn put_sysmon_events(pipeline: &mut Pipeline, seconds: std::ops::RangeInclusive<u32>) {
    for sec in seconds {
        let xml = format!(
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}}"/>
    <EventID>1</EventID>
    <TimeCreated SystemTime="2026-01-01T00:00:{sec:02}Z"/>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <Computer>localhost</Computer>
  </System>
  <EventData><Data Name="Image">C:\Windows\System32\cmd.exe</Data></EventData>
</Event>"#
        );
        pipeline
            .engine
            .put_event(Event::from_xml(&xml).expect("synthetic XML parses"));
    }
}

/// A base rule whose own entry is written stays in the engine while its
/// correlation is uncaptured, and is retired once the capture unlocks it.
#[test]
fn process_and_generate_retires_a_written_base_rule_after_the_capture() {
    let base_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let (_tmp, mut pipeline) = correlation_pipeline(false);

    put_sysmon_events(&mut pipeline, 1..=2);
    let (mut pipeline, generation) = process_and_generate(pipeline);
    let batches = generation.batches;
    assert_eq!(batches.len(), 1, "the base rule's own entry is batched");
    assert_eq!(batches[0].0, base_id);
    assert!(pipeline.rules.get(&base_id).is_some(), "kept: still locked");
    assert!(pipeline.engine.is_locked_rule(&base_id));

    put_sysmon_events(&mut pipeline, 3..=3);
    let (pipeline, generation) = process_and_generate(pipeline);
    let batches = generation.batches;
    assert!(batches.is_empty(), "the correlation is never batched");
    assert!(pipeline.rules.correlations().is_empty());
    assert!(
        pipeline.rules.get(&base_id).is_none(),
        "unlocked and already written: retired"
    );
}

/// A blocked correlation releases its base rules like a captured one.
#[test]
fn process_and_generate_blocked_correlation_releases_its_base_rule() {
    let base_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let (_tmp, mut pipeline) = correlation_pipeline(true);

    put_sysmon_events(&mut pipeline, 1..=3);
    let (pipeline, _) = process_and_generate(pipeline);
    assert!(pipeline.rules.correlations().is_empty());
    assert!(!pipeline.engine.is_locked_rule(&base_id));
    assert!(pipeline.rules.get(&base_id).is_none());
}

#[tokio::test]
async fn bootstrap_repo_regression_offline_resolves_branch() {
    let (_tmp, sigma) = make_rule_dir();
    std::fs::create_dir_all(sigma.join("regression_data")).unwrap();

    let mut config = Config::default();
    config.git.sigma_repo_path = sigma.display().to_string();
    config.git.author = "runner-test".to_string();
    config.git.email = "runner-test@example.com".to_string();
    config.git.offline = Some(true);
    config.git.working_branch = Some("sigmacatch/runner-test".to_string());

    let (repo, branch, regression) = bootstrap_repo_regression(&config, &sigma, &TestFactory)
        .await
        .expect("offline bootstrap");
    assert_eq!(branch, "sigmacatch/runner-test");
    assert!(regression.is_empty());
    let _ = repo;
}

/// The "0 rules loaded" error names the real cause.
#[test]
fn zero_rules_loaded_names_the_real_cause() {
    let config = Config::default();
    let stats = |candidates: u64| LoadStats {
        rules_loaded: 0,
        rules_total_candidate: candidates,
        ..LoadStats::default()
    };

    let error = ensure_rules_loaded(&config, &stats(40), 0).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("too restrictive: all 40 rule(s)"),
        "{error}"
    );
    assert!(
        !error.to_string().contains("already have regression"),
        "{error}"
    );

    let error = ensure_rules_loaded(&config, &stats(0), 12).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("all 12 rule(s) were skipped because they already have regression data"),
        "{error}"
    );
    assert!(!error.to_string().contains("too restrictive"), "{error}");

    let error = ensure_rules_loaded(&config, &stats(7), 3).unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("3 rule(s) were skipped because they already have"),
        "{message}"
    );
    assert!(message.contains("rejected the 7 other(s)"), "{message}");

    let error = ensure_rules_loaded(&config, &stats(0), 0).unwrap_err();
    assert!(error.to_string().contains("no rule was found"), "{error}");

    let loaded = LoadStats {
        rules_loaded: 1,
        ..LoadStats::default()
    };
    assert!(ensure_rules_loaded(&config, &loaded, 0).is_ok());
}

/// A batch whose upload failed is sent again with the next upload, together
/// with the new batches; a second failure keeps everything, and a successful
/// upload clears it.
#[test]
fn a_failed_upload_keeps_its_batches_for_the_next_one() {
    let repo = SigmaRepo::new();
    let mut upload = crate::drive::Upload {
        repo: &repo,
        branch: "sigmacatch/test",
        branch_pushed: false,
        unsent: Vec::new(),
    };
    let first = (Uuid::new_v4(), vec!["a".to_string()]);
    let second = (Uuid::new_v4(), vec!["b".to_string()]);

    assert!(
        send_with(
            &mut upload.unsent,
            vec![first.clone()],
            |_| -> Result<UploadReport> { anyhow::bail!("commit failed") }
        )
        .is_err()
    );
    assert_eq!(upload.unsent_rules(), [first.0]);

    let mut sent = Vec::new();
    let status = send_with(&mut upload.unsent, vec![second.clone()], |batches| {
        sent = batches.to_vec();
        Ok((PushStatus::CommittedOnly, Vec::new()))
    })
    .unwrap();
    assert_eq!(status, PushStatus::CommittedOnly);
    assert_eq!(
        sent,
        [first.clone(), second.clone()],
        "the unsent batch goes first"
    );
    assert!(
        upload.unsent_rules().is_empty(),
        "a successful upload clears them"
    );

    assert!(
        send_with(
            &mut upload.unsent,
            vec![first.clone()],
            |_| -> Result<UploadReport> { anyhow::bail!("commit failed") }
        )
        .is_err()
    );
    assert!(
        send_with(
            &mut upload.unsent,
            vec![second.clone()],
            |_| -> Result<UploadReport> { anyhow::bail!("commit failed") }
        )
        .is_err()
    );
    let mut rules = vec![first.0, second.0];
    rules.sort();
    assert_eq!(
        upload.unsent_rules(),
        rules,
        "every failed batch stays, once per rule"
    );
    assert_eq!(
        upload.unsent.len(),
        2,
        "the batches themselves are kept for the retry"
    );

    assert_eq!(
        send_with(&mut upload.unsent, Vec::new(), |batches| {
            assert_eq!(
                batches.len(),
                2,
                "an upload with nothing new sends the unsent batches"
            );
            Ok((PushStatus::CommittedOnly, Vec::new()))
        })
        .unwrap(),
        PushStatus::CommittedOnly
    );
    assert!(upload.unsent.is_empty());
}

/// Issue #317: a stop requested during an upload does not lose the rules it
/// did not commit. They are the unsent batches of the next upload, which
/// sends them with the new batches.
#[test]
fn a_stop_during_an_upload_keeps_the_rules_it_did_not_commit() {
    let repo = SigmaRepo::new();
    let mut upload = crate::drive::Upload {
        repo: &repo,
        branch: "sigmacatch/test",
        branch_pushed: false,
        unsent: Vec::new(),
    };
    let first = (Uuid::new_v4(), vec!["a".to_string()]);
    let second = (Uuid::new_v4(), vec!["b".to_string()]);
    let third = (Uuid::new_v4(), vec!["c".to_string()]);

    let status = send_with(
        &mut upload.unsent,
        vec![first.clone(), second.clone()],
        |_batches| Ok((PushStatus::CommittedOnly, vec![second.clone()])),
    )
    .unwrap();
    assert_eq!(status, PushStatus::CommittedOnly);
    assert_eq!(
        upload.unsent_rules(),
        [second.0],
        "the rule the stopped upload did not commit stays unsent"
    );

    let mut sent = Vec::new();
    send_with(&mut upload.unsent, vec![third.clone()], |batches| {
        sent = batches.to_vec();
        Ok((PushStatus::Pushed, Vec::new()))
    })
    .unwrap();
    assert_eq!(
        sent,
        [second.clone(), third],
        "it goes with the next upload"
    );
    assert!(upload.unsent.is_empty());
}
