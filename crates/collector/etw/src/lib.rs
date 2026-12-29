// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Native Windows ETW collector (feature `etw`, Windows only).
//!
//! The analogue of `sigmacatch-input-ebpf` on Linux: a realtime trace session feeds
//! kernel providers straight to `sigmacatch_input_etw_common::etw_event::decode`, with no Sysmon
//! installed and no kernel driver. Two sessions are used, on the reference
//! implementation's findings (see `docs/dev/windows/etw.md`):
//!
//! - a low-latency **process session** (`Microsoft-Windows-Kernel-Process`),
//!   with a deep buffer pool (128–256 buffers), so short-lived processes are
//!   delivered before they exit;
//! - a **main session** for network, DNS, registry, WMI and image/driver
//!   unload traffic, with a smaller pool (40–160 buffers).
//!
//! The fields the manifest providers do not publish (process `CommandLine`
//! and user) are read from the live process (`NtQueryInformationProcess` and
//! its token), not from the classic kernel logger.
//!
//! Starting either session needs an elevated token (`SeSystemProfilePrivilege`);
//! [`ensure_privileges`] fails with a clear message otherwise, mirroring
//! `ebpf::has_required_privileges`.

#![cfg(target_os = "windows")]

// The Windows orchestrator builds its process cache through this path.
pub use sigmacatch_input_etw_common::etw_process;

use anyhow::Result;
use windows::Win32::System::Diagnostics::Etw::EVENT_RECORD;

mod session;
pub use session::{
    Consumer, DNS_CLIENT, KERNEL_FILE, KERNEL_NETWORK, KERNEL_PROCESS, KERNEL_PROCESS_UNLOAD,
    KERNEL_REGISTRY, MAIN_SESSION_PROVIDERS, PROCESS_SESSION_PROVIDERS, ProviderSpec,
    RunningSession, SessionConfig, SessionStats, Sink, TraceSession, WMI_ACTIVITY,
    ensure_privileges,
};

mod router;
pub use router::MainRouter;

// ---------------------------------------------------------------------------
// Async producer: the ETW path as an `EventProducer`.
// ---------------------------------------------------------------------------

/// Name of the process-latency session.
const PROCESS_SESSION_NAME: &str = "sigmacatch-process";
/// Name of the burst-tolerant session.
const MAIN_SESSION_NAME: &str = "sigmacatch-main";
/// Process-table poll interval, in milliseconds.
const POLL_INTERVAL_MS: u64 = 50;

/// Async producer running the ETW sessions.
///
/// [`new`](Self::new) owns both the process source (EID 1) and the main
/// session; the kernel sensor supersedes the former, while
/// [`main_only`](Self::main_only) keeps the main-session events (network, DNS,
/// registry, WMI, image/driver unloads) flowing next to it. See the `windows`
/// orchestrator in `sigmacatch`.
pub struct EventCollector {
    /// Whether this instance also runs the process session (the fallback when
    /// the kernel sensor is absent).
    process: bool,
    /// Image paths shared with the kernel sensor.
    images: sigmacatch_input_etw_common::etw_process::ImageCache,
    /// Kernel loss counters of the process session (sampled by its sampler
    /// thread while it runs).
    process_counters: std::sync::Arc<sigmacatch_core::types::SourceCounters>,
    /// Kernel loss counters of the main session.
    main_counters: std::sync::Arc<sigmacatch_core::types::SourceCounters>,
}

impl EventCollector {
    /// Create the producer that owns both sessions.
    pub fn new(images: sigmacatch_input_etw_common::etw_process::ImageCache) -> Self {
        Self {
            process: true,
            images,
            process_counters: sigmacatch_core::types::SourceCounters::etw(),
            main_counters: sigmacatch_core::types::SourceCounters::etw(),
        }
    }

    /// Create the producer for the main session only.
    ///
    /// The driver owns process telemetry when it is loaded, so starting the
    /// process session too would report every process twice.
    pub fn main_only(images: sigmacatch_input_etw_common::etw_process::ImageCache) -> Self {
        Self {
            process: false,
            images,
            process_counters: sigmacatch_core::types::SourceCounters::etw(),
            main_counters: sigmacatch_core::types::SourceCounters::etw(),
        }
    }
}

impl Default for EventCollector {
    fn default() -> Self {
        Self::new(sigmacatch_input_etw_common::etw_process::ImageCache::new())
    }
}

/// Enrich `pid` and, when it is a process created during the capture, send
/// its EID 1 event.
fn emit_process(
    tracker: &std::sync::Mutex<sigmacatch_input_etw_common::etw_process::ProcessTracker>,
    computer: &str,
    tx: &tokio::sync::mpsc::Sender<sigmacatch_core::types::Event>,
    pid: u32,
) {
    let observed = tracker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .observe(pid);
    let Some((mut facts, parent)) = observed else {
        return;
    };
    if let Some(image) = facts.image.as_deref() {
        facts.hashes = sigmacatch_input_etw_common::nt_file::hashes_of(image);
    }
    let xml = sigmacatch_input_etw_common::etw_sysmon::process_start_xml(
        computer,
        &facts,
        parent.as_ref(),
    );
    if let Ok(event) =
        sigmacatch_core::types::Event::from_xml_injected(&xml, "windows", Some("sysmon"))
    {
        let _ = tx.blocking_send(event);
    }
}

#[async_trait::async_trait]
impl sigmacatch_core::types::EventProducer for EventCollector {
    async fn run(
        self: Box<Self>,
        tx: tokio::sync::mpsc::Sender<sigmacatch_core::types::Event>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), sigmacatch_core::types::ProducerError> {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        use sigmacatch_input_etw_common::etw_process::ProcessTracker;

        let tracker = Arc::new(Mutex::new(ProcessTracker::new()));
        let computer = std::env::var("COMPUTERNAME").unwrap_or_default();
        let halt = Arc::new(AtomicBool::new(false));

        let router = std::sync::Arc::new(MainRouter::new(
            computer.clone(),
            Arc::clone(&tracker),
            self.images.clone(),
        ));

        let sink: Sink = {
            let tx = tx.clone();
            let tracker = Arc::clone(&tracker);
            let computer = computer.clone();
            let halt = Arc::clone(&halt);
            Box::new(move |record: &EVENT_RECORD| {
                if halt.load(Ordering::Relaxed) {
                    return;
                }
                emit_process(&tracker, &computer, &tx, record.EventHeader.ProcessId);
            })
        };

        let running = if self.process {
            let process = TraceSession::start(PROCESS_SESSION_NAME, SessionConfig::PROCESS)
                .map_err(|e| {
                    sigmacatch_core::types::ProducerError::Message(format!(
                        "ETW process session: {e:#}"
                    ))
                })?;
            Some(
                RunningSession::spawn_with_flush(
                    process,
                    PROCESS_SESSION_NAME,
                    PROCESS_SESSION_PROVIDERS,
                    sink,
                    Some(std::time::Duration::from_millis(5)),
                    Some(std::sync::Arc::clone(&self.process_counters)),
                )
                .map_err(|e| {
                    sigmacatch_core::types::ProducerError::Message(format!(
                        "ETW process consumer: {e:#}"
                    ))
                })?,
            )
        } else {
            None
        };

        // The main session routes the Sysmon events user-mode ETW can produce
        // (network, DNS, registry, WMI, image/driver unloads). Next to the
        // process session it is optional: a failure there must not kill the
        // process path. In `main_only` mode it is the whole source, so its
        // failure fails the collector.
        let main = match TraceSession::start(MAIN_SESSION_NAME, SessionConfig::MAIN) {
            Ok(session) => {
                let router = std::sync::Arc::clone(&router);
                let tx = tx.clone();
                let halt = std::sync::Arc::clone(&halt);
                match RunningSession::spawn_with_flush(
                    session,
                    MAIN_SESSION_NAME,
                    MAIN_SESSION_PROVIDERS,
                    Box::new(move |record: &EVENT_RECORD| {
                        if halt.load(Ordering::Relaxed) {
                            return;
                        }
                        router.route(record, &tx);
                    }),
                    Some(std::time::Duration::from_millis(20)),
                    Some(std::sync::Arc::clone(&self.main_counters)),
                ) {
                    Ok(running) => Some(running),
                    Err(error) if self.process => {
                        tracing::warn!("ETW main consumer unavailable: {error:#}");
                        None
                    }
                    Err(error) => {
                        return Err(sigmacatch_core::types::ProducerError::Message(format!(
                            "ETW main consumer: {error:#}"
                        )));
                    }
                }
            }
            Err(error) if self.process => {
                tracing::warn!("ETW main session unavailable: {error:#}");
                None
            }
            Err(error) => {
                return Err(sigmacatch_core::types::ProducerError::Message(format!(
                    "ETW main session: {error:#}"
                )));
            }
        };

        // The poller catches processes whose events the session never
        // delivered (short-lived ones on this platform).
        let poller = if self.process {
            let tracker = Arc::clone(&tracker);
            let computer = computer.clone();
            let tx = tx.clone();
            let halt = Arc::clone(&halt);
            std::thread::Builder::new()
                .name("etw-poller".into())
                .spawn(move || {
                    while !halt.load(Ordering::Relaxed) {
                        for pid in sigmacatch_input_etw_common::etw_process::snapshot() {
                            emit_process(&tracker, &computer, &tx, pid);
                        }
                        std::thread::sleep(std::time::Duration::from_millis(POLL_INTERVAL_MS));
                    }
                })
                .ok()
        } else {
            None
        };

        loop {
            if *stop.borrow() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        halt.store(true, Ordering::Relaxed);
        if let Some(running) = running {
            let _ = running.stop();
        }
        if let Some(main) = main {
            let _ = main.stop();
        }
        if let Some(poller) = poller {
            let _ = poller.join();
        }
        let _ = &mut stop;
        Ok(())
    }

    /// One named source per session this collector runs: `etw-process` and
    /// `etw-main` (only `etw-main` in `main_only` mode), each with the handle
    /// its kernel loss counters are sampled into.
    fn sources(&self) -> Vec<sigmacatch_core::types::SourceEntry> {
        let mut sources = Vec::with_capacity(2);
        if self.process {
            sources.push((
                "etw-process",
                Some(std::sync::Arc::clone(&self.process_counters)),
            ));
        }
        sources.push(("etw-main", Some(std::sync::Arc::clone(&self.main_counters))));
        sources
    }
}
