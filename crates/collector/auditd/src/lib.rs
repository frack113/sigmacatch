// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Linux auditd event collector (tail of `/var/log/audit/audit.log`).
//!
//! # API
//! - `EventCollector::new()` → creates the collector (default path)
//! - `EventCollector::with_path(path)` → collector with a custom log path
//! - Implements `EventProducer` trait — calls `run(tx, stop)` to collect and send events
//!
//! On Linux, the collector tails the audit log and hands each line to
//! [`EventGrouper`], the builder the regression replay shares: records
//! sharing an audit event id are grouped, and each live event carries the
//! complete original audit event lines — required for the `.log` regression
//! data file. The replay grouper (`EventGrouper::replay`) builds
//! detection-only events (no lines). The blocking tail loop runs in `spawn_blocking`; stopping is
//! done via the `stop` watch or by dropping the receiver. Log rotation (a new
//! inode, or a truncation in place) is detected and the unread tail of the old
//! file is drained before the new one is read.
//! The crate is Linux-only: on any other target it compiles to nothing.

#![cfg(target_os = "linux")]

use async_trait::async_trait;
use sigmacatch_core::audit_reader::EventGrouper;
use sigmacatch_core::types::{Event, EventProducer, ProducerError};
use tokio::sync::{mpsc, watch};

/// Default path of the audit log.
pub const DEFAULT_LOG_PATH: &str = "/var/log/audit/audit.log";

/// Linux auditd event collector (implements `EventProducer` directly).
pub struct EventCollector {
    path: String,
    tail: sigmacatch_input_tail::TailOptions,
}

impl Default for EventCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl EventCollector {
    /// Create a new collector on the default audit log path.
    pub fn new() -> Self {
        Self::with_path(DEFAULT_LOG_PATH.to_string())
    }

    /// Create a new collector on a custom audit log path.
    pub fn with_path(path: impl Into<String>) -> Self {
        let path = path.into();
        Self {
            path,
            tail: sigmacatch_input_tail::TailOptions::default(),
        }
    }

    /// Override the tail timing and READY barrier (tests). Production keeps
    /// the 100 ms default and no barrier when this is not called.
    pub fn tail_options(mut self, options: sigmacatch_input_tail::TailOptions) -> Self {
        self.tail = options;
        self
    }
}

#[async_trait]
impl EventProducer for EventCollector {
    async fn run(
        self: Box<Self>,
        tx: mpsc::Sender<Event>,
        stop: watch::Receiver<bool>,
    ) -> Result<(), ProducerError> {
        sigmacatch_input_tail::spawn(
            "auditd",
            self.path,
            AuditdHandler::default(),
            tx,
            stop,
            self.tail,
        )
        .await
        .map_err(|e| ProducerError::Collector(e.into()))
    }
}

/// Feeds the tailed lines to the grouper. An audit event is closed when a
/// record with a different id arrives, when the tail reports an idle poll,
/// or when the tail reports the end of a replaced or truncated file; an
/// unparsable line is skipped.
#[derive(Default)]
struct AuditdHandler {
    grouper: EventGrouper,
}

impl sigmacatch_input_tail::LineHandler for AuditdHandler {
    fn on_line(&mut self, line: &[u8]) -> anyhow::Result<Vec<Event>> {
        Ok(self.grouper.push(line).unwrap_or_default())
    }

    fn on_idle(&mut self) -> anyhow::Result<Vec<Event>> {
        Ok(self.grouper.flush())
    }

    fn on_rotate(&mut self) {
        self.grouper.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigmacatch_input_tail::LineHandler;

    #[test]
    fn test_default_path() {
        assert_eq!(EventCollector::new().path, "/var/log/audit/audit.log");
    }

    #[test]
    fn test_custom_path() {
        assert_eq!(
            EventCollector::with_path("/tmp/audit.log").path,
            "/tmp/audit.log"
        );
    }

    const SYSCALL: &[u8] = b"type=SYSCALL msg=audit(1717056137.482:90412): arch=c000003e syscall=257 success=yes exit=3\n";
    const PATH: &[u8] =
        b"type=PATH msg=audit(1717056137.482:90412): item=1 name=\"/etc/shadow\" nametype=NORMAL\n";

    /// The live handler and the replay parser agree on the detection view and
    /// event time of the same lines; the replay event carries no raw copy.
    #[test]
    fn handler_matches_the_replay() {
        let mut handler = AuditdHandler::default();
        assert!(handler.on_line(SYSCALL).unwrap().is_empty());
        assert!(handler.on_line(b"garbage\n").unwrap().is_empty());
        assert!(handler.on_line(PATH).unwrap().is_empty());
        let live = handler.on_idle().unwrap();

        let (replayed, _) = sigmacatch_core::audit_reader::parse_auditd_lines_replay(
            &[SYSCALL, b"garbage\n", PATH].concat(),
        );
        assert_eq!(live.len(), replayed.len());
        for (live, replayed) in live.iter().zip(&replayed) {
            assert_eq!(live.event_json, replayed.event_json);
            assert_eq!(live.replay_event_time(0), replayed.replay_event_time(0));
            assert!(replayed.event_raw.is_empty());
        }
    }

    #[test]
    fn rotation_drops_the_open_event() {
        let mut handler = AuditdHandler::default();
        handler.on_line(SYSCALL).unwrap();
        handler.on_rotate();
        assert!(handler.on_idle().unwrap().is_empty());
    }
}
