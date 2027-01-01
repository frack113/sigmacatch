// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Parse EVTX files into [`Event`] objects for the detection engine.
//!
//! Pattern: producer → mpsc channel → detection engine
//!
//! `EventCollector` is a file-based producer: it loads each file into a
//! `Vec<Event>` and sends the events over the mpsc channel.

use std::path::Path;
use std::sync::Arc;

use crate::types::{Event, EventProducer, ParseError, ProducerError};
use async_trait::async_trait;
use rayon::prelude::*;
use tracing::warn;

/// Errors produced while reading EVTX files.
#[derive(Debug, thiserror::Error)]
pub enum EvtxError {
    /// Filesystem failure.
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    /// The EVTX container or one of its records could not be decoded.
    #[error("EVTX parse error: {0}")]
    Parse(String),
    /// A record's XML violated the Winevt event schema.
    #[error("{0}")]
    InvalidEvent(#[from] ParseError),
}

/// Crate-local result alias over [`EvtxError`].
pub type Result<T> = std::result::Result<T, EvtxError>;
use tokio::sync::{mpsc, watch};

/// The events read from an EVTX file, and the records that could not become
/// one.
#[derive(Debug, Default)]
pub struct EvtxLoad {
    /// The events, in the order of the file.
    pub events: Vec<Event>,
    /// Records that failed to decode or to build an event. A file copied
    /// while in use often ends with one; the rest is still read.
    pub skipped: usize,
    /// The first failure, to report it.
    first_failure: Option<String>,
}

impl EvtxLoad {
    /// Note a record that could not be read because of `error`.
    fn skip(&mut self, error: String) {
        if self.first_failure.is_none() {
            self.first_failure = Some(error);
        }
        self.skipped += 1;
    }
}

/// EVTX file producer.
///
/// Loads `.evtx` files and sends parsed events into an `mpsc` channel.
pub struct EventCollector {
    files: Vec<std::path::PathBuf>,
}

impl EventCollector {
    /// Create an empty producer.
    pub fn new() -> Self {
        Self { files: Vec::new() }
    }

    /// Add an EVTX file to be collected.
    pub fn add_file(&mut self, path: impl Into<std::path::PathBuf>) {
        self.files.push(path.into());
    }

    /// Load a single EVTX file into a buffer.
    ///
    /// Binary-XML rendering runs on all cores (`num_threads(0)`) and the
    /// XML -> [`Event`] conversion, the dominant cost, runs in parallel over
    /// bounded chunks of records. Both stages keep record order, so the events
    /// come out in exactly the order of the file.
    ///
    /// A record that fails to decode, or whose XML violates the event schema,
    /// is skipped and counted: the records around it are still read. The file
    /// fails only when none of its records could be read.
    fn load_evtx(path: &Path) -> Result<EvtxLoad> {
        /// Records converted per parallel step: bounds the transient XML held
        /// in memory next to the events.
        const CHUNK: usize = 2048;

        let mut parser = evtx::EvtxParser::from_path(path)
            .map_err(|e| EvtxError::Parse(format!("Failed to open EVTX {}: {e}", path.display())))?
            .with_configuration(evtx::ParserSettings::default().num_threads(0));

        let mut load = EvtxLoad::default();
        let mut xml_chunk: Vec<String> = Vec::with_capacity(CHUNK);
        let mut records = parser.records();
        loop {
            xml_chunk.clear();
            for record in records.by_ref().take(CHUNK) {
                match record {
                    Ok(record) => xml_chunk.push(record.data),
                    Err(e) => load.skip(format!("EVTX record error: {e}")),
                }
            }
            if xml_chunk.is_empty() {
                break;
            }
            let converted: Vec<std::result::Result<Event, ParseError>> = xml_chunk
                .par_iter()
                .map(|xml| Event::from_xml_injected(xml, "windows", None))
                .collect();
            for event in converted {
                match event {
                    Ok(event) => load.events.push(event),
                    Err(e) => load.skip(format!("EVTX event error: {e}")),
                }
            }
        }

        if load.events.is_empty()
            && let Some(first) = load.first_failure.take()
        {
            return Err(EvtxError::Parse(format!(
                "EVTX file {} has no readable record: {first}",
                path.display()
            )));
        }
        Ok(load)
    }
}

impl Default for EventCollector {
    fn default() -> Self {
        Self::new()
    }
}

/// Remove `Event.System.EventRecordID` from an event's JSON.
///
/// Events parsed from a static EVTX file are not present in the live Windows
/// Event Log.  Without this strip, `write_evtx` would re-export via
/// `EvtExportLog` (which queries the live log and finds nothing).  Stripping
/// the record id forces the pure-Rust EVTX writer path instead.
///
/// The event was just built, so its JSON `Arc` is unique and is edited in
/// place; `Arc::make_mut` only copies if the JSON were shared.
fn strip_record_id(event: &mut Event) {
    let has_record_id = event
        .event_json
        .get("Event")
        .and_then(|v| v.get("System"))
        .and_then(|v| v.as_object())
        .is_some_and(|system| system.contains_key("EventRecordID"));
    if !has_record_id {
        return;
    }
    if let Some(system) = Arc::make_mut(&mut event.event_json)
        .get_mut("Event")
        .and_then(|v| v.get_mut("System"))
        .and_then(|v| v.as_object_mut())
    {
        system.remove("EventRecordID");
    }
}

#[async_trait]
impl EventProducer for EventCollector {
    async fn run(
        self: Box<Self>,
        tx: mpsc::Sender<Event>,
        stop: watch::Receiver<bool>,
    ) -> std::result::Result<(), ProducerError> {
        for path in &self.files {
            if *stop.borrow() {
                break;
            }
            let events = match Self::load_evtx(path) {
                Ok(load) => load.events,
                Err(e) => {
                    warn!("Skipping EVTX {}: {e}", path.display());
                    continue;
                }
            };
            for mut event in events {
                if *stop.borrow() {
                    break;
                }
                strip_record_id(&mut event);
                tx.send(event).await.map_err(|_| {
                    ProducerError::Collector(Box::new(EvtxError::Parse(
                        "Channel send failed — receiver dropped".to_string(),
                    )))
                })?;
            }
        }
        Ok(())
    }
}

/// Read an EVTX file: its events, and how many records could not become one.
///
/// The records that failed are counted and reported with their first
/// failure; see [`EventCollector::load_evtx`].
pub fn load_evtx_file(path: &Path) -> Result<EvtxLoad> {
    let load = EventCollector::load_evtx(path)?;
    if load.skipped > 0
        && let Some(first) = &load.first_failure
    {
        warn!(
            "Skipped {} record(s) of EVTX {}: {first}",
            load.skipped,
            path.display()
        );
    }
    Ok(load)
}

/// Parse a single EVTX file into a vector of `Event` objects.
///
/// Standalone function for backward compatibility.
pub fn parse_evtx_file(path: &Path) -> Result<Vec<Event>> {
    Ok(load_evtx_file(path)?.events)
}

/// Parse EVTX data from raw bytes into a vector of `Event` objects.
///
/// Useful for loading EVTX regression data from memory (e.g., regressiondata-check binary).
pub fn parse_evtx_bytes(data: &[u8]) -> Result<Vec<Event>> {
    parse_evtx_bytes_with(data, |xml| Event::from_xml_injected(xml, "windows", None))
}

/// [`parse_evtx_bytes`] for replay: each event carries only its detection view
/// (no raw XML or raw JSON), so a large sample does not hold several copies of
/// every record.
pub fn parse_evtx_bytes_replay(data: &[u8]) -> Result<Vec<Event>> {
    parse_evtx_bytes_with(data, |xml| Event::from_xml_replay(xml, "windows", None))
}

/// Decode every EVTX record of `data` and build its event with `build`.
fn parse_evtx_bytes_with(
    data: &[u8],
    build: impl Fn(&str) -> std::result::Result<Event, ParseError>,
) -> Result<Vec<Event>> {
    let mut parser = evtx::EvtxParser::from_read_seek(std::io::Cursor::new(data)).map_err(|e| {
        EvtxError::Parse(format!("Failed to create EVTX parser from raw bytes: {e}"))
    })?;

    let mut events = Vec::new();

    for record in parser.records() {
        let record =
            record.map_err(|e| EvtxError::Parse(format!("EVTX record error in raw data: {e}")))?;
        let xml = std::str::from_utf8(record.data.as_bytes())
            .map_err(|_| EvtxError::Parse("Invalid UTF-8 in EVTX record".to_string()))?;
        events.push(build(xml)?);
    }

    Ok(events)
}

/// Whether `data` is an EVTX blob with at least one usable record.
///
/// Passed to `sigmacatch_repo::SigmaRepo::pending_regression_rule_ids`
/// so the Git layer can drop broken exports from the pending skip set without
/// depending on the event parser.
pub fn evtx_blob_has_records(data: &[u8]) -> bool {
    parse_evtx_bytes(data).is_ok_and(|events| !events.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    /// The parallel load yields exactly the events of a plain serial read, in
    /// the same order.
    #[test]
    fn test_parallel_load_keeps_record_order() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample.evtx");
        if !fixture.exists() {
            return; // fixture absent in some packaging contexts
        }
        let mut serial = evtx::EvtxParser::from_path(&fixture).unwrap();
        let expected: Vec<Vec<u8>> = serial
            .records()
            .map(|r| r.unwrap().data.into_bytes())
            .collect();

        let loaded = parse_evtx_file(&fixture).unwrap();
        let got: Vec<&[u8]> = loaded.iter().map(|e| e.event_raw.as_slice()).collect();
        assert!(!expected.is_empty());
        assert_eq!(got.len(), expected.len());
        for (g, e) in got.iter().zip(&expected) {
            assert_eq!(*g, e.as_slice());
        }
    }

    /// `strip_record_id` edits the unique JSON in place and keeps the rest.
    #[test]
    fn test_strip_record_id_removes_only_the_record_id() {
        let json = serde_json::json!({
            "Event": {"System": {"EventRecordID": 7, "EventID": 1}},
            "product": "windows"
        });
        let mut event = Event::new(json.clone(), json, Vec::new());
        strip_record_id(&mut event);
        assert!(
            event.event_json["Event"]["System"]
                .get("EventRecordID")
                .is_none()
        );
        assert_eq!(event.event_json["Event"]["System"]["EventID"], 1);
        assert_eq!(event.event_json["product"], "windows");
        // The raw view is a separate value and keeps the record id.
        assert_eq!(event.event_json_raw["Event"]["System"]["EventRecordID"], 7);
    }

    /// A corrupt file is skipped with a warning, the remaining files are still
    /// collected, and the producer completes successfully.
    #[tokio::test]
    async fn test_corrupt_file_is_skipped_others_still_collected() {
        let dir = tempdir().unwrap();
        let bad = dir.path().join("bad.evtx");
        let good = dir.path().join("good.evtx");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample.evtx");
        if !fixture.exists() {
            return; // fixture absent in some packaging contexts
        }

        fs::write(&bad, b"this is not an evtx file").unwrap();
        fs::copy(&fixture, &good).unwrap();

        let expected = parse_evtx_file(&good).unwrap().len();
        assert!(expected > 0, "fixture should contain events");

        let mut collector = EventCollector::new();
        collector.add_file(bad);
        collector.add_file(good);

        let (tx, mut rx) = mpsc::channel::<Event>(256);
        let (_stop_tx, stop_rx) = watch::channel(false);

        Box::new(collector)
            .run(tx, stop_rx)
            .await
            .expect("collector should complete despite corrupt file");

        let mut got = 0usize;
        while rx.recv().await.is_some() {
            got += 1;
        }
        assert_eq!(got, expected);
    }

    /// Replay events keep the detection view and event time of the full events,
    /// without the raw XML or raw JSON copies.
    #[test]
    fn test_replay_events_keep_detection_view_and_time() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample.evtx");
        if !fixture.exists() {
            return;
        }
        let data = fs::read(&fixture).unwrap();
        let full = parse_evtx_bytes(&data).unwrap();
        let replay = parse_evtx_bytes_replay(&data).unwrap();
        assert!(!full.is_empty());
        assert_eq!(full.len(), replay.len());
        for (full, replay) in full.iter().zip(&replay) {
            assert_eq!(full.event_json, replay.event_json);
            assert_eq!(
                full.replay_event_time(0),
                replay.replay_event_time(0),
                "the time lives in the detection view"
            );
            assert!(replay.event_raw.is_empty());
            assert_eq!(*replay.event_json_raw, serde_json::Value::Null);
            assert!(replay.event_json_raw_all.is_none());
        }
    }

    /// A copy of `five-records.evtx` with 16 bytes altered at `offset`.
    fn damaged(offset: usize) -> (tempfile::TempDir, std::path::PathBuf) {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/five-records.evtx");
        let dir = tempdir().unwrap();
        let path = dir.path().join("damaged.evtx");
        let mut data = fs::read(&fixture).unwrap();
        for byte in &mut data[offset..offset + 16] {
            *byte ^= 0x5A;
        }
        fs::write(&path, data).unwrap();
        (dir, path)
    }

    /// One damaged record costs that record alone: the others are read and
    /// the loss is counted.
    #[test]
    fn a_damaged_record_is_skipped_and_the_others_are_read() {
        // The alteration falls in the last record of the file.
        let (_dir, path) = damaged(0x2a00);
        let load = load_evtx_file(&path).unwrap();
        assert_eq!(load.events.len(), 4);
        assert_eq!(load.skipped, 1);
        assert!(
            load.events.iter().all(|event| !event.event_raw.is_empty()),
            "the readable events are complete"
        );
    }

    /// A file none of whose records can be read still fails as a whole.
    #[test]
    fn a_file_with_no_readable_record_fails() {
        // The alteration falls in the tables every record of the chunk uses.
        let (_dir, path) = damaged(0x1400);
        let err = load_evtx_file(&path).unwrap_err();
        assert!(err.to_string().contains("no readable record"), "{err}");
    }

    /// A file copied while in use ends with an incomplete chunk: the records
    /// before it are read, and nothing is reported as damaged.
    #[test]
    fn a_truncated_file_keeps_its_readable_records() {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/five-records.evtx");
        let data = fs::read(&fixture).unwrap();
        assert_eq!(load_evtx_file(&fixture).unwrap().events.len(), 5);

        let dir = tempdir().unwrap();
        for cut in [data.len() - 1, data.len() / 2] {
            let path = dir.path().join(format!("cut-{cut}.evtx"));
            fs::write(&path, &data[..cut]).unwrap();
            let load = load_evtx_file(&path).unwrap();
            assert_eq!(load.skipped, 0, "cut {cut}");
            assert!(
                (1..=5).contains(&load.events.len()),
                "cut {cut}: {} events",
                load.events.len()
            );
        }
    }

    /// The collector sends the readable events of a damaged file and goes on.
    #[tokio::test]
    async fn the_collector_sends_the_readable_events_of_a_damaged_file() {
        let (_dir, path) = damaged(0x2a00);
        let mut collector = EventCollector::new();
        collector.add_file(path);
        let (tx, mut rx) = mpsc::channel::<Event>(256);
        let (_stop_tx, stop_rx) = watch::channel(false);
        Box::new(collector)
            .run(tx, stop_rx)
            .await
            .expect("a partly readable file is not skipped");
        let mut got = 0;
        while rx.recv().await.is_some() {
            got += 1;
        }
        assert_eq!(got, 4);
    }
}
