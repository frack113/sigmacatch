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

use async_trait::async_trait;
use tokio::sync::{mpsc, watch};

use crate::regression::DataFormat;

// Data models that cross autonomous boundaries are defined in `exchange`.
pub use crate::exchange::{
    Alert, CATEGORY_CHANNELS, CHANNEL_TO_SERVICE, ChannelResolver, Event, PROVIDER_TO_CHANNEL,
    ParseError, Product, RegressionHeader, SERVICE_CHANNELS,
};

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
    /// [`DataFormat::Evtx`] (Windows Winevt) or [`DataFormat::Log`]
    /// (non-EVTX, e.g. auditd).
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
