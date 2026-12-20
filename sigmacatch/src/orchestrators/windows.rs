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
use crate::runner::CollectorKind;
use crate::types::EventProducer;
use anyhow::Result;
use sigmacatch_core::exchange::ChannelResolver;

fn driver_available() -> bool {
    #[cfg(feature = "driver")]
    {
        crate::orchestrators::etw_driver::is_available()
    }
    #[cfg(not(feature = "driver"))]
    {
        false
    }
}

struct WindowsCollector;

impl CollectorKind for WindowsCollector {
    fn name(&self) -> &'static str {
        "sigmacatch"
    }

    fn mode(&self) -> String {
        let mut sources = vec!["winevt"];
        if driver_available() {
            sources.push("driver");
            // The driver owns processes and files; the ETW main session still
            // supplies the events only user mode can produce (network, DNS).
            if cfg!(feature = "etw") {
                sources.push("etw");
            }
        } else if cfg!(feature = "etw") {
            sources.push("etw");
        }
        format!("windows {}", sources.join("+"))
    }

    fn channels(
        &self,
        resolver: &dyn ChannelResolver,
        custom_map: &HashMap<String, String>,
    ) -> Option<Vec<String>> {
        Some(resolver.resolve_channels(custom_map))
    }

    fn build(&self, channels: &[String]) -> Result<Box<dyn EventProducer>> {
        Ok(Box::new(sigmacatch_runner::FanIn::new(sources(channels))))
    }
}

/// The channel collector plus the process sources of this build.
fn sources(channels: &[String]) -> Vec<(&'static str, Box<dyn EventProducer>)> {
    let winevt: (&'static str, Box<dyn EventProducer>) = (
        "winevt",
        Box::new(crate::orchestrators::channels::EventCollector::new(
            channels.to_vec(),
        )),
    );
    std::iter::once(winevt).chain(process_sources()).collect()
}

/// Exactly one process source: the kernel sensor when it is loaded (with the
/// ETW main session for network and DNS), the ETW sessions otherwise.
#[cfg(feature = "etw")]
fn process_sources() -> Vec<(&'static str, Box<dyn EventProducer>)> {
    // One pid → image map for the whole run: the kernel sensor fills it at
    // process start, the ETW mappers read it for the events that only carry a
    // pid.
    let images = crate::orchestrators::etw_process::ImageCache::new();
    // `driver` implies `etw`.
    #[cfg(feature = "driver")]
    if driver_available() {
        // The main ETW session keeps supplying the events the kernel sensor
        // cannot report (network connections, DNS queries).
        return vec![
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
        ];
    }
    vec![(
        "etw",
        Box::new(crate::orchestrators::etw::EventCollector::new(images)),
    )]
}

/// Without the `etw` input, the Event Log channels are the only source.
#[cfg(not(feature = "etw"))]
fn process_sources() -> Vec<(&'static str, Box<dyn EventProducer>)> {
    Vec::new()
}

/// Async entry — selected by `main.rs` on Windows.
pub async fn run(factory: &dyn crate::RegressionSinkFactory, cli: CliArgs) -> Result<()> {
    crate::runner::run_with_cli(
        &WindowsCollector,
        cli,
        PathBuf::from("config.yaml"),
        factory,
    )
    .await
}
