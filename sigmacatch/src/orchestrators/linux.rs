// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Shared pipeline entry of the Linux inputs (`auditd`, `builtin` syslog,
//! `sysmon` legacy tail, `ebpf` native probes). Cargo features select which
//! inputs are compiled in; `--inputs` narrows the set at runtime, and
//! `LinuxCollector` starts the selected, available sources in parallel.
//! Selected from `main.rs` on Linux.

use std::collections::HashMap;
use std::path::PathBuf;

use crate::regression::DataFormat;
use crate::runner::CollectorKind;
use crate::types::{Event, EventProducer, ProducerError};
use anyhow::Result;
use async_trait::async_trait;
use sigmacatch_core::config::CliArgs;
use sigmacatch_core::exchange::ChannelResolver;
use tokio::sync::{mpsc, watch};

#[cfg(feature = "sysmon")]
use crate::orchestrators::sysmon;

/// A Linux input source that can be selected at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxInput {
    Auditd,
    Syslog,
    Sysmon,
    Ebpf,
}

impl LinuxInput {
    /// All names accepted by `--inputs`, in display order.
    const ALL: [Self; 4] = [Self::Auditd, Self::Syslog, Self::Sysmon, Self::Ebpf];

    fn parse(value: &str) -> Option<Self> {
        match value {
            "auditd" => Some(Self::Auditd),
            "syslog" => Some(Self::Syslog),
            "sysmon" => Some(Self::Sysmon),
            "ebpf" => Some(Self::Ebpf),
            _ => None,
        }
    }

    /// Name accepted on the command line.
    fn name(self) -> &'static str {
        match self {
            Self::Auditd => "auditd",
            Self::Syslog => "syslog",
            Self::Sysmon => "sysmon",
            Self::Ebpf => "ebpf",
        }
    }

    /// Name used in the startup mode line.
    fn mode_name(self) -> &'static str {
        match self {
            Self::Ebpf => "sysmon(ebpf)",
            other => other.name(),
        }
    }

    /// Cargo feature that compiles this input in.
    fn feature(self) -> &'static str {
        match self {
            Self::Auditd => "auditd",
            Self::Syslog => "builtin",
            Self::Sysmon => "sysmon",
            Self::Ebpf => "ebpf",
        }
    }

    fn compiled(self) -> bool {
        match self {
            Self::Auditd => cfg!(feature = "auditd"),
            Self::Syslog => cfg!(feature = "builtin"),
            Self::Sysmon => cfg!(feature = "sysmon"),
            Self::Ebpf => cfg!(feature = "ebpf"),
        }
    }
}

/// Runtime source selection from `--inputs`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
enum Selection {
    /// Every compiled, available source (the historical behaviour).
    #[default]
    Auto,
    /// Exactly the listed sources, in order.
    Explicit(Vec<LinuxInput>),
}

impl Selection {
    fn from_cli(cli: &CliArgs) -> Result<Self> {
        let Some(values) = cli.inputs.as_deref() else {
            return Ok(Self::Auto);
        };
        let mut selected = Vec::with_capacity(values.len());
        for value in values {
            let input = LinuxInput::parse(value.trim()).ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown Linux input `{value}`; expected one of: {}",
                    LinuxInput::ALL.map(LinuxInput::name).join(", ")
                )
            })?;
            if !selected.contains(&input) {
                selected.push(input);
            }
        }
        if selected.is_empty() {
            anyhow::bail!("--inputs requires at least one Linux input");
        }
        if selected.contains(&LinuxInput::Ebpf) && selected.contains(&LinuxInput::Sysmon) {
            anyhow::bail!(
                "--inputs cannot combine `ebpf` and `sysmon`: they are alternative process sources"
            );
        }
        Ok(Self::Explicit(selected))
    }

    fn is_auto(&self) -> bool {
        matches!(self, Self::Auto)
    }
}

/// What this host can actually run right now.
#[derive(Debug, Clone, Copy)]
struct Capabilities {
    auditd: bool,
    syslog: bool,
    sysmon: bool,
    ebpf: bool,
}

fn auditd_available() -> bool {
    #[cfg(feature = "auditd")]
    {
        std::path::Path::new(crate::orchestrators::auditd::DEFAULT_LOG_PATH).is_file()
    }
    #[cfg(not(feature = "auditd"))]
    {
        false
    }
}

fn syslog_available() -> bool {
    #[cfg(feature = "builtin")]
    {
        crate::orchestrators::syslog::default_log_exists()
    }
    #[cfg(not(feature = "builtin"))]
    {
        false
    }
}

fn ebpf_privileges_ok() -> bool {
    #[cfg(feature = "ebpf")]
    {
        crate::orchestrators::ebpf::has_required_privileges()
    }
    #[cfg(not(feature = "ebpf"))]
    {
        false
    }
}

fn capabilities() -> Capabilities {
    Capabilities {
        auditd: auditd_available(),
        syslog: syslog_available(),
        sysmon: cfg!(feature = "sysmon") && syslog_available(),
        ebpf: ebpf_privileges_ok(),
    }
}

fn resolve(selection: &Selection, caps: Capabilities) -> Vec<LinuxInput> {
    match selection {
        Selection::Explicit(inputs) => inputs.clone(),
        Selection::Auto => {
            let mut sources = Vec::new();
            if caps.auditd {
                sources.push(LinuxInput::Auditd);
            }
            if caps.syslog {
                sources.push(LinuxInput::Syslog);
            }
            // eBPF wins over the legacy tail when both are usable.
            if caps.ebpf {
                sources.push(LinuxInput::Ebpf);
            } else if caps.sysmon {
                sources.push(LinuxInput::Sysmon);
            }
            sources
        }
    }
}

fn validate(selection: &Selection, caps: Capabilities) -> Result<()> {
    let Selection::Explicit(inputs) = selection else {
        return Ok(());
    };
    for input in inputs {
        if !input.compiled() {
            anyhow::bail!(
                "`{}` is not compiled into this build; rebuild with `--features {}`",
                input.name(),
                input.feature()
            );
        }
        let available = match input {
            LinuxInput::Auditd => caps.auditd,
            LinuxInput::Syslog => caps.syslog,
            LinuxInput::Sysmon => caps.sysmon,
            LinuxInput::Ebpf => caps.ebpf,
        };
        if !available {
            let reason = match input {
                LinuxInput::Auditd => "the auditd log was not found",
                LinuxInput::Syslog => "no syslog file was found",
                LinuxInput::Sysmon => "the Sysmon-for-Linux syslog file was not found",
                LinuxInput::Ebpf => {
                    "eBPF privileges are missing (root or CAP_BPF+CAP_PERFMON required)"
                }
            };
            anyhow::bail!("cannot run `{}`: {reason}", input.name());
        }
    }
    Ok(())
}

fn mode_for(sources: &[LinuxInput]) -> String {
    if sources.is_empty() {
        return "linux (no source)".to_string();
    }
    let names: Vec<&'static str> = sources.iter().map(|source| source.mode_name()).collect();
    format!("linux {}", names.join("+"))
}

fn push_sysmon_tail(collectors: &mut Vec<(&'static str, Box<dyn EventProducer>)>) {
    #[cfg(feature = "sysmon")]
    collectors.push(("sysmon", Box::new(sysmon::EventCollector::new())));
    #[cfg(not(feature = "sysmon"))]
    let _ = collectors;
}

/// Construct the eBPF collector. `Ok(None)` means "fall back to the legacy
/// tail"; an explicit selection returns the loader error instead.
fn build_ebpf_collector(
    fallback_sysmon: bool,
) -> Result<Option<(&'static str, Box<dyn EventProducer>)>> {
    #[cfg(feature = "ebpf")]
    {
        match crate::orchestrators::ebpf::EventCollector::new() {
            Ok(collector) => Ok(Some(("sysmon", Box::new(collector)))),
            Err(error) if fallback_sysmon => {
                tracing::warn!(
                    "eBPF collector unavailable ({error:#}); falling back to the \
                     Sysmon-for-Linux syslog tail"
                );
                Ok(None)
            }
            Err(error) => Err(anyhow::anyhow!("start the eBPF collector: {error:#}")),
        }
    }
    #[cfg(not(feature = "ebpf"))]
    {
        let _ = fallback_sysmon;
        Ok(None)
    }
}

/// Build the selected sources. An explicit eBPF request fails the whole
/// collector when the probe cannot load; an automatic selection may fall back
/// to the legacy Sysmon tail (the all-features development build).
fn build_collectors(
    sources: &[LinuxInput],
    fallback_sysmon: bool,
) -> Result<Vec<(&'static str, Box<dyn EventProducer>)>> {
    let mut collectors: Vec<(&'static str, Box<dyn EventProducer>)> = Vec::new();
    for source in sources {
        match source {
            LinuxInput::Auditd => {
                #[cfg(feature = "auditd")]
                collectors.push((
                    "auditd",
                    Box::new(crate::orchestrators::auditd::EventCollector::new()),
                ));
            }
            LinuxInput::Syslog => {
                #[cfg(feature = "builtin")]
                collectors.push((
                    "syslog",
                    Box::new(crate::orchestrators::syslog::EventCollector::new()),
                ));
            }
            LinuxInput::Sysmon => push_sysmon_tail(&mut collectors),
            LinuxInput::Ebpf => match build_ebpf_collector(fallback_sysmon)? {
                Some(collector) => collectors.push(collector),
                None => push_sysmon_tail(&mut collectors),
            },
        }
    }
    Ok(collectors)
}

struct MultiCollector(Vec<(&'static str, Box<dyn EventProducer>)>);

#[async_trait]
impl EventProducer for MultiCollector {
    async fn run(
        self: Box<Self>,
        tx: mpsc::Sender<Event>,
        stop: watch::Receiver<bool>,
    ) -> Result<(), ProducerError> {
        let total = self.0.len();
        if total == 0 {
            return Err(ProducerError::Message(
                "no linux log source available".to_string(),
            ));
        }
        let mut handles = Vec::with_capacity(total);
        for (name, collector) in self.0 {
            let tx = tx.clone();
            let stop = stop.clone();
            handles.push(tokio::spawn(async move {
                collector
                    .run(tx, stop)
                    .await
                    .map_err(|e| ProducerError::Message(format!("{name}: {e}")))
            }));
        }
        let mut failures = Vec::new();
        for handle in handles {
            match handle.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!("collector finished with error: {e}");
                    failures.push(e);
                }
                Err(e) => {
                    tracing::warn!("collector task panicked");
                    failures.push(ProducerError::Message(format!(
                        "collector task panicked: {e}"
                    )));
                }
            }
        }
        if failures.len() == total {
            tracing::error!("all {total} collector(s) failed — no source active anymore");
            return Err(failures.swap_remove(0));
        }
        Ok(())
    }
}

struct LinuxCollector {
    sources: Vec<LinuxInput>,
    /// Auto mode may fall back to the legacy tail when the eBPF loader fails.
    fallback_sysmon: bool,
}

impl CollectorKind for LinuxCollector {
    fn name(&self) -> &'static str {
        "sigmacatch"
    }

    fn mode(&self) -> String {
        mode_for(&self.sources)
    }

    fn channels(
        &self,
        _resolver: &dyn ChannelResolver,
        _custom_map: &HashMap<String, String>,
    ) -> Option<Vec<String>> {
        None
    }

    fn build(&self, _channels: &[String]) -> Result<Box<dyn EventProducer>> {
        Ok(Box::new(MultiCollector(build_collectors(
            &self.sources,
            self.fallback_sysmon,
        )?)))
    }

    fn regression_format(&self) -> DataFormat {
        // eBPF emits native JSON events (no Sysmon/XML hard link); other
        // Linux tail inputs keep line-oriented .log regression data.
        if self.sources.contains(&LinuxInput::Ebpf) {
            DataFormat::Json
        } else {
            DataFormat::Log
        }
    }

    fn rule_product(&self) -> &'static str {
        "linux"
    }
}

/// Async entry of the Linux inputs: source selection, privilege and source
/// guards, then the continuous runner. Selected from `main.rs`.
pub async fn run(factory: &dyn crate::RegressionSinkFactory, cli: CliArgs) -> Result<()> {
    let selection = Selection::from_cli(&cli)?;
    let caps = capabilities();

    // Spec constraint: a build carrying eBPF is a privileged collector by
    // default; refuse to start unprivileged rather than degrade silently.
    // An explicit --inputs without eBPF opts out of that contract.
    if selection.is_auto() && cfg!(feature = "ebpf") && !caps.ebpf {
        anyhow::bail!(
            "insufficient privileges for the eBPF collector: run as root \
             or grant CAP_BPF+CAP_PERFMON (or pass --inputs auditd,syslog \
             to run without eBPF)"
        );
    }

    validate(&selection, caps)?;
    let sources = resolve(&selection, caps);
    if sources.is_empty() {
        anyhow::bail!(
            "no Linux log source found: publish an auditd or syslog file, \
             or select one explicitly with --inputs (auditd, syslog, sysmon, ebpf)."
        );
    }

    let fallback_sysmon = selection.is_auto() && caps.sysmon;
    let collector = LinuxCollector {
        sources,
        fallback_sysmon,
    };
    crate::runner::run_with_cli(&collector, cli, PathBuf::from("config.yaml"), factory).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as JsonValue;

    fn caps(auditd: bool, syslog: bool, sysmon: bool, ebpf: bool) -> Capabilities {
        Capabilities {
            auditd,
            syslog,
            sysmon,
            ebpf,
        }
    }

    #[test]
    fn test_mode_for() {
        assert_eq!(
            mode_for(&[LinuxInput::Auditd, LinuxInput::Syslog]),
            "linux auditd+syslog"
        );
        assert_eq!(mode_for(&[LinuxInput::Auditd]), "linux auditd");
        assert_eq!(mode_for(&[LinuxInput::Syslog]), "linux syslog");
        assert_eq!(mode_for(&[]), "linux (no source)");
        assert_eq!(
            mode_for(&[LinuxInput::Auditd, LinuxInput::Syslog, LinuxInput::Ebpf]),
            "linux auditd+syslog+sysmon(ebpf)"
        );
        assert_eq!(mode_for(&[LinuxInput::Ebpf]), "linux sysmon(ebpf)");
        assert_eq!(mode_for(&[LinuxInput::Sysmon]), "linux sysmon");
    }

    #[test]
    fn test_selection_defaults_to_auto() {
        assert_eq!(
            Selection::from_cli(&CliArgs::default()).unwrap(),
            Selection::Auto
        );
    }

    #[test]
    fn test_selection_parses_and_dedupes() {
        let cli = CliArgs {
            inputs: Some(vec![
                "auditd".to_string(),
                "auditd".to_string(),
                "syslog".to_string(),
            ]),
            ..CliArgs::default()
        };
        assert_eq!(
            Selection::from_cli(&cli).unwrap(),
            Selection::Explicit(vec![LinuxInput::Auditd, LinuxInput::Syslog])
        );
    }

    #[test]
    fn test_selection_rejects_unknown_and_conflicting_sources() {
        let unknown = CliArgs {
            inputs: Some(vec!["journald".to_string()]),
            ..CliArgs::default()
        };
        let error = Selection::from_cli(&unknown).unwrap_err().to_string();
        assert!(error.contains("unknown Linux input `journald`"), "{error}");

        let conflicting = CliArgs {
            inputs: Some(vec!["ebpf".to_string(), "sysmon".to_string()]),
            ..CliArgs::default()
        };
        let error = Selection::from_cli(&conflicting).unwrap_err().to_string();
        assert!(error.contains("alternative process sources"), "{error}");
    }

    #[test]
    fn test_resolve_auto_prefers_ebpf_over_tail() {
        assert_eq!(
            resolve(&Selection::Auto, caps(true, true, true, false)),
            vec![LinuxInput::Auditd, LinuxInput::Syslog, LinuxInput::Sysmon]
        );
        assert_eq!(
            resolve(&Selection::Auto, caps(true, true, true, true)),
            vec![LinuxInput::Auditd, LinuxInput::Syslog, LinuxInput::Ebpf]
        );
        assert_eq!(
            resolve(&Selection::Auto, caps(false, false, false, false)),
            Vec::<LinuxInput>::new()
        );
    }

    #[test]
    fn test_resolve_explicit_keeps_order() {
        let selection = Selection::Explicit(vec![LinuxInput::Syslog, LinuxInput::Auditd]);
        assert_eq!(
            resolve(&selection, caps(true, true, true, true)),
            vec![LinuxInput::Syslog, LinuxInput::Auditd]
        );
    }

    #[cfg(feature = "auditd")]
    #[test]
    fn test_validate_rejects_unavailable_source() {
        let selection = Selection::Explicit(vec![LinuxInput::Auditd]);
        let error = validate(&selection, caps(false, true, true, false))
            .unwrap_err()
            .to_string();
        assert!(error.contains("auditd log was not found"), "{error}");
    }

    #[cfg(not(feature = "ebpf"))]
    #[test]
    fn test_validate_rejects_uncompiled_source() {
        let selection = Selection::Explicit(vec![LinuxInput::Ebpf]);
        let error = validate(&selection, caps(true, true, true, false))
            .unwrap_err()
            .to_string();
        assert!(error.contains("not compiled into this build"), "{error}");
    }

    #[test]
    fn test_build_collectors_honours_selection() {
        let names = |sources: &[LinuxInput]| -> Vec<&'static str> {
            build_collectors(sources, false)
                .unwrap()
                .iter()
                .map(|(name, _)| *name)
                .collect()
        };
        #[cfg(feature = "auditd")]
        assert_eq!(names(&[LinuxInput::Auditd]), vec!["auditd"]);
        #[cfg(feature = "builtin")]
        assert_eq!(names(&[LinuxInput::Syslog]), vec!["syslog"]);
        #[cfg(feature = "sysmon")]
        assert_eq!(names(&[LinuxInput::Sysmon]), vec!["sysmon"]);
        assert!(names(&[]).is_empty());
    }

    #[test]
    fn test_regression_format_follows_selected_source() {
        let auditd = LinuxCollector {
            sources: vec![LinuxInput::Auditd],
            fallback_sysmon: false,
        };
        assert!(matches!(auditd.regression_format(), DataFormat::Log));

        let ebpf = LinuxCollector {
            sources: vec![LinuxInput::Ebpf],
            fallback_sysmon: false,
        };
        assert!(matches!(ebpf.regression_format(), DataFormat::Json));
    }

    struct FakeProducer {
        events: usize,
        fail: bool,
    }

    impl FakeProducer {
        fn ok(events: usize) -> Box<Self> {
            Box::new(FakeProducer {
                events,
                fail: false,
            })
        }

        fn failing() -> Box<Self> {
            Box::new(FakeProducer {
                events: 0,
                fail: true,
            })
        }
    }

    #[async_trait]
    impl EventProducer for FakeProducer {
        async fn run(
            self: Box<Self>,
            tx: mpsc::Sender<Event>,
            stop: watch::Receiver<bool>,
        ) -> Result<(), ProducerError> {
            if self.fail {
                return Err(ProducerError::Message("fake source gone".to_string()));
            }
            for _ in 0..self.events {
                if *stop.borrow() {
                    break;
                }
                tx.send(Event::new(JsonValue::Null, JsonValue::Null, Vec::new()))
                    .await
                    .ok();
            }
            Ok(())
        }
    }

    async fn drain(mut rx: mpsc::Receiver<Event>) -> usize {
        let mut received = 0;
        while rx.recv().await.is_some() {
            received += 1;
        }
        received
    }

    #[tokio::test]
    async fn test_multi_collector_fans_in_events() {
        let collectors: Vec<(&'static str, Box<dyn EventProducer>)> =
            vec![("a", FakeProducer::ok(2)), ("b", FakeProducer::ok(3))];
        let (tx, rx) = mpsc::channel::<Event>(16);
        let (_stop_tx, stop_rx) = watch::channel(false);

        Box::new(MultiCollector(collectors))
            .run(tx, stop_rx)
            .await
            .unwrap();

        assert_eq!(drain(rx).await, 5);
    }

    #[tokio::test]
    async fn test_multi_collector_empty_bails() {
        let (tx, _rx) = mpsc::channel::<Event>(16);
        let (_stop_tx, stop_rx) = watch::channel(false);

        let result = Box::new(MultiCollector(Vec::new())).run(tx, stop_rx).await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_multi_collector_sibling_isolation() {
        let collectors: Vec<(&'static str, Box<dyn EventProducer>)> = vec![
            ("bad", FakeProducer::failing()),
            ("good", FakeProducer::ok(2)),
        ];
        let (tx, rx) = mpsc::channel::<Event>(16);
        let (_stop_tx, stop_rx) = watch::channel(false);

        Box::new(MultiCollector(collectors))
            .run(tx, stop_rx)
            .await
            .unwrap();

        assert_eq!(drain(rx).await, 2);
    }

    #[tokio::test]
    async fn test_multi_collector_all_failed_is_error() {
        let collectors: Vec<(&'static str, Box<dyn EventProducer>)> = vec![
            ("bad1", FakeProducer::failing()),
            ("bad2", FakeProducer::failing()),
        ];
        let (tx, _rx) = mpsc::channel::<Event>(16);
        let (_stop_tx, stop_rx) = watch::channel(false);

        let result = Box::new(MultiCollector(collectors)).run(tx, stop_rx).await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_multi_collector_stops_promptly() {
        let collectors: Vec<(&'static str, Box<dyn EventProducer>)> = vec![
            ("a", FakeProducer::ok(usize::MAX)),
            ("b", FakeProducer::ok(usize::MAX)),
        ];
        let (tx, rx) = mpsc::channel::<Event>(16);
        let (stop_tx, stop_rx) = watch::channel(false);

        let drainer = tokio::spawn(drain(rx));
        let runner =
            tokio::spawn(
                async move { Box::new(MultiCollector(collectors)).run(tx, stop_rx).await },
            );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        stop_tx.send(true).unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(5), runner)
            .await
            .expect("multi collector must exit promptly on stop")
            .unwrap()
            .unwrap();
        drainer.await.unwrap();
    }
}
