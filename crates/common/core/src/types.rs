// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Input/runner contract and re-exports of the exchange data model.
//!
//! The data models that cross autonomous boundaries live in [`crate::exchange`]
//! so that inputs, the detection engine, and outputs depend on a narrow,
//! stable waist. This module keeps the input↔runner contract: the async
//! [`EventProducer`] trait, [`ProducerError`] and [`CollectorKind`].
//!
//! # Example
//!
//! ```rust
//! use sigmacatch_core::types::{Event, Alert, Product, EventProducer};
//! use serde_json::json;
//! use uuid::Uuid;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let event = Event::new(json!({"event_id": 4624}), json!({"event_id": 4624}), b"raw".to_vec());
//! let alert = Alert {
//!     rule_id: Uuid::new_v4(),
//!     rule_title: "Test Rule".into(),
//!     description: None,
//!     rule_path: None,
//!     severity: "medium".into(),
//!     event_json_raw: std::sync::Arc::new(json!({"event_id": 4624})),
//!     event_json: std::sync::Arc::new(json!({"event_id": 4624})),
//!     event_raw: std::sync::Arc::new(b"raw".to_vec()),
//!     event_json_raw_all: None,
//!     contributing: None,
//! };
//! assert_eq!(Product::Windows.as_str(), "windows");
//! # Ok(())
//! # }
//! ```

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use tokio::sync::{mpsc, watch};

use crate::regression::DataFormat;

// Data models that cross autonomous boundaries are defined in `exchange`.
pub use crate::exchange::{
    Alert, CATEGORY_CHANNELS, CHANNEL_TO_SERVICE, ChannelResolver, Event, PROVIDER_TO_CHANNEL,
    ParseError, Product, RegressionHeader, SERVICE_CHANNELS,
};

/// Counter set a measurable source reports: the kernel sensor and an ETW
/// session count different things, so each keeps its own shape rather than a
/// single `lost` key that would hide which stage lost the events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceShape {
    /// Kernel sensor ring: records read from the driver, mapping outcomes and
    /// ring pressure.
    Driver,
    /// Event Tracing for Windows: the kernel loss counters of one session.
    Etw,
}

/// Snapshot of [`SourceCounters`] taken at a cycle boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CounterValues {
    /// Driver shape: records read from the ring since start.
    pub events_read: u64,
    /// Driver shape: records mapped into detection events since start.
    pub mapped: u64,
    /// Driver shape: records the mapper could not turn into an event.
    pub map_failed: u64,
    /// Driver shape: records overwritten in the ring before being read — the
    /// driver's information loss.
    pub ring_overwritten: u64,
    /// Driver shape: records held in the ring at the last sample.
    pub ring_occupancy: u64,
    /// ETW shape: records the session could not buffer.
    pub events_lost: u64,
    /// ETW shape: realtime buffers lost because no consumer kept up.
    pub realtime_buffers_lost: u64,
    /// ETW shape: buffers handed to the consumer so far.
    pub buffers_written: u64,
}

/// Live counters one event source updates while it runs, read by the runner at
/// each cycle boundary. Atomics: a source updates them from its own task (or a
/// sampling thread) without a lock on the event path. A source that cannot
/// measure its losses exposes no handle at all — the runner then reports it
/// `measurable: false` rather than a fabricated zero.
#[derive(Debug)]
pub struct SourceCounters {
    shape: SourceShape,
    events_read: AtomicU64,
    mapped: AtomicU64,
    map_failed: AtomicU64,
    ring_overwritten: AtomicU64,
    ring_occupancy: AtomicU64,
    events_lost: AtomicU64,
    realtime_buffers_lost: AtomicU64,
    buffers_written: AtomicU64,
}

impl SourceCounters {
    /// New handle for a kernel-sensor source.
    pub fn driver() -> Arc<Self> {
        Arc::new(Self::new(SourceShape::Driver))
    }

    /// New handle for an ETW session.
    pub fn etw() -> Arc<Self> {
        Arc::new(Self::new(SourceShape::Etw))
    }

    fn new(shape: SourceShape) -> Self {
        Self {
            shape,
            events_read: AtomicU64::new(0),
            mapped: AtomicU64::new(0),
            map_failed: AtomicU64::new(0),
            ring_overwritten: AtomicU64::new(0),
            ring_occupancy: AtomicU64::new(0),
            events_lost: AtomicU64::new(0),
            realtime_buffers_lost: AtomicU64::new(0),
            buffers_written: AtomicU64::new(0),
        }
    }

    /// Which counter set this handle carries.
    pub fn shape(&self) -> SourceShape {
        self.shape
    }

    /// Count `n` more records read from the driver ring.
    pub fn add_events_read(&self, n: u64) {
        self.events_read.fetch_add(n, Ordering::Relaxed);
    }

    /// Count `n` more records mapped into detection events.
    pub fn add_mapped(&self, n: u64) {
        self.mapped.fetch_add(n, Ordering::Relaxed);
    }

    /// Count `n` more records the mapper could not turn into an event.
    pub fn add_map_failed(&self, n: u64) {
        self.map_failed.fetch_add(n, Ordering::Relaxed);
    }

    /// Latest driver ring counters: cumulative overwrites and current
    /// occupancy (the kernel's own counters).
    pub fn set_ring(&self, overwritten: u64, occupancy: u64) {
        self.ring_overwritten.store(overwritten, Ordering::Relaxed);
        self.ring_occupancy.store(occupancy, Ordering::Relaxed);
    }

    /// Latest ETW session counters (cumulative kernel counters).
    pub fn set_etw(&self, events_lost: u64, realtime_buffers_lost: u64, buffers_written: u64) {
        self.events_lost.store(events_lost, Ordering::Relaxed);
        self.realtime_buffers_lost
            .store(realtime_buffers_lost, Ordering::Relaxed);
        self.buffers_written
            .store(buffers_written, Ordering::Relaxed);
    }

    /// Snapshot of every counter, for the diagnostics record.
    pub fn values(&self) -> CounterValues {
        CounterValues {
            events_read: self.events_read.load(Ordering::Relaxed),
            mapped: self.mapped.load(Ordering::Relaxed),
            map_failed: self.map_failed.load(Ordering::Relaxed),
            ring_overwritten: self.ring_overwritten.load(Ordering::Relaxed),
            ring_occupancy: self.ring_occupancy.load(Ordering::Relaxed),
            events_lost: self.events_lost.load(Ordering::Relaxed),
            realtime_buffers_lost: self.realtime_buffers_lost.load(Ordering::Relaxed),
            buffers_written: self.buffers_written.load(Ordering::Relaxed),
        }
    }
}

/// One named source and its counter handle, when it measures its losses.
pub type SourceEntry = (&'static str, Option<Arc<SourceCounters>>);

/// Errors raised by an [`EventProducer`] while collecting events.
#[derive(Debug, thiserror::Error)]
pub enum ProducerError {
    /// A collection failure wrapping the underlying source error.
    #[error(transparent)]
    Collector(Box<dyn std::error::Error + Send + Sync>),
    /// A collection failure described only by a message.
    #[error("{0}")]
    Message(String),
}

/// Trait for async event producers that send events into a channel.
///
/// Implementors collect events from a source and send them into the provided
/// `mpsc::Sender<Event>`. When collection is complete, the sender is dropped
/// automatically. The producer must exit promptly when `stop` is set.
#[async_trait]
pub trait EventProducer: Send {
    /// Run the producer, sending collected events into `tx`.
    /// Stops when `stop` is set to `true` or when the receiver is dropped.
    async fn run(
        self: Box<Self>,
        tx: mpsc::Sender<Event>,
        stop: watch::Receiver<bool>,
    ) -> Result<(), ProducerError>;

    /// Counters this producer updates while it runs, or `None` when it does
    /// not measure its losses. Asked before `run` consumes the producer; the
    /// handle stays readable for the whole run.
    fn counters(&self) -> Option<Arc<SourceCounters>> {
        None
    }

    /// The sources this producer feeds, each labelled with the name it reports
    /// under and its counter handle when measurable. A composite producer
    /// (fan-in, ETW sessions) lists its children; the default lists nothing and
    /// the runner then reports the collector itself under its own name,
    /// unmeasured.
    fn sources(&self) -> Vec<SourceEntry> {
        Vec::new()
    }
}

/// Collector-specific behaviour injected by each input: the contract between
/// the input crates and the runner. Implementors need only the data model and
/// the [`ChannelResolver`] interface, never the detection engine.
pub trait CollectorKind {
    /// Binary name used in log messages.
    fn name(&self) -> &'static str;

    /// Short description of the collection mode (startup log).
    fn mode(&self) -> String;

    /// Channels to collect, or `None` when the collector does not need channel
    /// resolution (e.g. Linux). `Some(empty)` means nothing to collect (early exit).
    fn channels(
        &self,
        resolver: &dyn ChannelResolver,
        custom_map: &HashMap<String, String>,
    ) -> Option<Vec<String>>;

    /// Build the collector for the resolved channels.
    ///
    /// Returns an error when the collector cannot be started (for example,
    /// the eBPF probe object fails to load); the runner then aborts before
    /// entering the collection loop.
    fn build(&self, channels: &[String]) -> anyhow::Result<Box<dyn EventProducer>>;

    /// Regression data format written for this collector's events:
    /// [`DataFormat::Evtx`] (Windows Winevt), [`DataFormat::Log`] (line-oriented
    /// Linux data, e.g. auditd) or [`DataFormat::Json`] (eBPF, macOS).
    fn regression_format(&self) -> DataFormat {
        DataFormat::Evtx
    }

    /// SigmaHQ `product` of the rules this collector can match. The runner
    /// uses it as the rule filter product so platform-specific collectors load
    /// the correct rule set by default.
    fn rule_product(&self) -> &'static str {
        "windows"
    }

    /// Whether this collector emits live (streaming) events.
    ///
    /// When `true` (the default), the drive loop uses a 30-second generation
    /// interval and a stop-file poller. When `false` (one-shot mode, e.g. EVTX
    /// file input), the loop runs until the channel closes: it keeps the same
    /// 30-second generation cycle (and `--max-runs` still bounds it) but has no
    /// stop-file poller.
    fn live_capture(&self) -> bool {
        true
    }

    /// Whether the runner should propagate the final-flush error to the caller
    /// (exit with error code) or log it and exit cleanly. Defaults to
    /// `!live_capture()`: one-shot collectors propagate, live collectors log.
    /// Implementors may override if their error-handling strategy differs from
    /// their collection mode.
    fn propagate_final_flush_error(&self) -> bool {
        !self.live_capture()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_counters_take_updates_atomically() {
        let counters = SourceCounters::driver();
        assert_eq!(counters.shape(), SourceShape::Driver);
        counters.add_events_read(10);
        counters.add_events_read(5);
        counters.add_mapped(14);
        counters.add_map_failed(1);
        counters.set_ring(3, 12);

        let values = counters.values();
        assert_eq!(values.events_read, 15);
        assert_eq!(values.mapped, 14);
        assert_eq!(values.map_failed, 1);
        assert_eq!(values.ring_overwritten, 3);
        assert_eq!(values.ring_occupancy, 12);
        // The ETW shape's counters are untouched: each handle carries one set.
        assert_eq!(values.events_lost, 0);
        assert_eq!(values.buffers_written, 0);
    }

    #[test]
    fn etw_counters_replace_the_session_sample() {
        let counters = SourceCounters::etw();
        assert_eq!(counters.shape(), SourceShape::Etw);
        counters.set_etw(2, 1, 40);
        counters.set_etw(5, 1, 80);

        let values = counters.values();
        // The kernel counters are cumulative: the latest sample replaces the
        // previous one, it is never added to it.
        assert_eq!(values.events_lost, 5);
        assert_eq!(values.realtime_buffers_lost, 1);
        assert_eq!(values.buffers_written, 80);
        assert_eq!(values.events_read, 0);
    }
}
