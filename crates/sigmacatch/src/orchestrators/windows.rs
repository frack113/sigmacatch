// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Windows orchestrator: the Event Log channels plus one process source.
//!
//! The kernel sensor is preferred for process events when it is loaded (exact
//! creation-time command lines, no live-process race); the ETW path (ETW
//! sessions + live-process facts) is the fallback when it is absent. Only one
//! of the two runs, so a process is never reported twice.
//!
//! Selected from `main.rs` on Windows when the `winevt` input is compiled in.

use std::collections::HashMap;
use std::path::PathBuf;

use crate::config::CliArgs;
use crate::types::CollectorKind;
use crate::types::EventProducer;
use anyhow::Result;
use sigmacatch_core::types::ChannelResolver;

use crate::orchestrators::windows_selection::{ProcessSource, SourceSelection, select_sources};

/// Whether the kernel driver is loaded. Evaluated once per run (cached in
/// `windows_selection`) so `mode()` and the sources started agree.
fn driver_loaded() -> bool {
    #[cfg(feature = "driver")]
    {
        crate::orchestrators::etw_driver::is_available()
    }
    #[cfg(not(feature = "driver"))]
    {
        false
    }
}

struct WindowsCollector {
    /// Lazily evaluated on first use: `build` runs after the logger is
    /// initialised, so the driver probe's info/warn lines are not lost (the
    /// orchestrator is constructed before it).
    driver_loaded: std::sync::OnceLock<bool>,
}

impl WindowsCollector {
    fn new() -> Self {
        Self {
            driver_loaded: std::sync::OnceLock::new(),
        }
    }

    /// The sources this run starts: compiled features and the one driver
    /// probe, shared by `mode()` and `build()`.
    fn selection(&self) -> SourceSelection {
        select_sources(
            cfg!(feature = "etw"),
            cfg!(feature = "driver"),
            *self.driver_loaded.get_or_init(driver_loaded),
        )
    }
}

impl CollectorKind for WindowsCollector {
    fn name(&self) -> &'static str {
        "sigmacatch"
    }

    fn mode(&self) -> String {
        format!("windows {}", self.selection().mode_names().join("+"))
    }

    fn channels(
        &self,
        resolver: &dyn ChannelResolver,
        custom_map: &HashMap<String, String>,
    ) -> Option<Vec<String>> {
        Some(resolver.resolve_channels(custom_map))
    }

    fn build(&self, channels: &[String]) -> Result<Box<dyn EventProducer>> {
        Ok(Box::new(sigmacatch_runner::FanIn::new(sources(
            channels,
            self.selection(),
        ))))
    }
}

/// The channel collector plus the process source the selection chose.
fn sources(
    channels: &[String],
    selection: SourceSelection,
) -> Vec<(&'static str, Box<dyn EventProducer>)> {
    let winevt: (&'static str, Box<dyn EventProducer>) = (
        "winevt",
        Box::new(crate::orchestrators::channels::EventCollector::new(
            channels.to_vec(),
        )),
    );
    std::iter::once(winevt)
        .chain(process_sources(selection.process))
        .collect()
}

/// Exactly one process source: the kernel sensor when it is loaded (with the
/// ETW main session for network and DNS), the ETW sessions otherwise.
#[cfg(feature = "etw")]
fn process_sources(process: ProcessSource) -> Vec<(&'static str, Box<dyn EventProducer>)> {
    // One pid → image map for the whole run: the kernel sensor fills it at
    // process start, the ETW mappers read it for the events that only carry a
    // pid.
    let images = crate::orchestrators::etw_process::ImageCache::new();
    match process {
        // `driver` implies `etw`.
        #[cfg(feature = "driver")]
        ProcessSource::EtwMainOnly => {
            // The main ETW session keeps supplying the events the kernel
            // sensor cannot report (network connections, DNS queries).
            vec![
                (
                    "driver",
                    Box::new(crate::orchestrators::etw_driver::EventCollector::new(
                        images.clone(),
                    )),
                ),
                (
                    "etw",
                    Box::new(crate::orchestrators::etw::EventCollector::main_only(images)),
                ),
            ]
        }
        ProcessSource::None => Vec::new(),
        _ => vec![(
            "etw",
            Box::new(crate::orchestrators::etw::EventCollector::new(images)),
        )],
    }
}

/// Without the `etw` input, the Event Log channels are the only source.
#[cfg(not(feature = "etw"))]
fn process_sources(_process: ProcessSource) -> Vec<(&'static str, Box<dyn EventProducer>)> {
    Vec::new()
}

/// Async entry — selected by `main.rs` on Windows.
pub async fn run(factory: &dyn crate::RegressionSinkFactory, cli: CliArgs) -> Result<()> {
    let kind = WindowsCollector::new();
    crate::runner::run_with_cli(&kind, cli, PathBuf::from("config.yaml"), factory).await
}
