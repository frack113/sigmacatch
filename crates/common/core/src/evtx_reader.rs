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

/// The records of an EVTX file that could not become events.
#[derive(Debug, Default)]
struct SkippedRecords {
    /// How many.
    count: usize,
    /// The first failure, to report it.
    first_failure: Option<String>,
}

impl SkippedRecords {
    /// Note a record that could not be read because of `error`.
    fn skip(&mut self, error: String) {
        if self.first_failure.is_none() {
            self.first_failure = Some(error);
        }
        self.count += 1;
    }

    /// Report the skipped records of the file at `path`, when there are any.
    fn report(&self, path: &Path) {
        if let Some(first) = &self.first_failure {
            warn!(
                "Skipped {} record(s) of EVTX {}: {first}",
                self.count,
                path.display()
            );
        }
    }

    /// The error for a file none of whose records could be read.
    fn unreadable(&self, path: &Path) -> Option<EvtxError> {
        if self.count == 0 {
            return None;
        }
        self.first_failure.as_ref().map(|first| {
            EvtxError::Parse(format!(
                "EVTX file {} has no readable record: {first}",
                path.display()
            ))
        })
    }
}

/// The events read from an EVTX file, and the records that could not become
/// one.
#[derive(Debug, Default)]
pub struct EvtxLoad {
    /// The events, in the order of the file.
    pub events: Vec<Event>,
    /// Records that failed to decode or to build an event. A file copied
    /// while in use often ends with one; the rest is still read.
    pub skipped: usize,
}

/// Records read per step of an EVTX file: bounds what is held in memory at
/// once, whatever the size of the file.
const CHUNK: usize = 2048;

/// Read the EVTX file at `path` step by step and hand the events of each step
/// (at most [`CHUNK`] records) to `on_chunk`, in the order of the file.
/// `on_chunk` returns `false` to stop reading.
///
/// Binary-XML rendering runs on all cores (`num_threads(0)`) and the
/// XML -> [`Event`] conversion, the dominant cost, runs in parallel over the
/// records of a step. Both stages keep record order.
///
/// A record that fails to decode, or whose XML violates the event schema,
/// is skipped and counted: the records around it are still read.
fn read_evtx_chunks(
    path: &Path,
    on_chunk: impl FnMut(Vec<Event>) -> bool,
) -> Result<SkippedRecords> {
    read_evtx_chunks_by(path, CHUNK, on_chunk)
}

/// [`read_evtx_chunks`] reading `chunk` records per step.
fn read_evtx_chunks_by(
    path: &Path,
    chunk: usize,
    mut on_chunk: impl FnMut(Vec<Event>) -> bool,
) -> Result<SkippedRecords> {
    let mut parser = evtx::EvtxParser::from_path(path)
        .map_err(|e| EvtxError::Parse(format!("Failed to open EVTX {}: {e}", path.display())))?
        .with_configuration(evtx::ParserSettings::default().num_threads(0));

    let mut skipped = SkippedRecords::default();
    let mut xml_chunk: Vec<String> = Vec::with_capacity(chunk);
    let mut records = parser.records();
    loop {
        xml_chunk.clear();
        for record in records.by_ref().take(chunk) {
            match record {
                Ok(record) => xml_chunk.push(record.data),
                Err(e) => skipped.skip(format!("EVTX record error: {e}")),
            }
        }
        if xml_chunk.is_empty() {
            break;
        }
        let converted: Vec<std::result::Result<Event, ParseError>> = xml_chunk
            .par_iter()
            .map(|xml| Event::from_xml_injected(xml, "windows", None))
            .collect();
        let mut events = Vec::with_capacity(converted.len());
        for event in converted {
            match event {
                Ok(event) => events.push(event),
                Err(e) => skipped.skip(format!("EVTX event error: {e}")),
            }
        }
        if !on_chunk(events) {
            break;
        }
    }
    Ok(skipped)
}

/// EVTX file producer.
///
/// Reads `.evtx` files step by step and sends the events of each step into an
/// `mpsc` channel.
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
    /// The file fails only when none of its records could be read.
    fn load_evtx(path: &Path) -> Result<EvtxLoad> {
        let mut events = Vec::new();
        let skipped = read_evtx_chunks(path, |chunk| {
            events.extend(chunk);
            true
        })?;
        if events.is_empty()
            && let Some(error) = skipped.unreadable(path)
        {
            return Err(error);
        }
        skipped.report(path);
        Ok(EvtxLoad {
            events,
            skipped: skipped.count,
        })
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
    /// Read each file step by step on a blocking thread and send the events
    /// of a step as soon as they are read: memory holds one step of the file,
    /// not the whole file, and stop is honoured between two events.
    async fn run(
        self: Box<Self>,
        tx: mpsc::Sender<Event>,
        stop: watch::Receiver<bool>,
    ) -> std::result::Result<(), ProducerError> {
        let send_failed = || {
            ProducerError::Collector(Box::new(EvtxError::Parse(
                "Channel send failed — receiver dropped".to_string(),
            )))
        };
        for path in &self.files {
            if *stop.borrow() {
                break;
            }
            // One step queued at most: the reader waits for the sender.
            let (step_tx, mut step_rx) = mpsc::channel::<Vec<Event>>(1);
            let reading = {
                let path = path.clone();
                tokio::task::spawn_blocking(move || {
                    read_evtx_chunks(&path, |events| step_tx.blocking_send(events).is_ok())
                })
            };
            let mut received = 0usize;
            while !*stop.borrow()
                && let Some(mut step) = step_rx.recv().await
            {
                received += step.len();
                for mut event in step.drain(..) {
                    if *stop.borrow() {
                        break;
                    }
                    strip_record_id(&mut event);
                    if tx.send(event).await.is_err() {
                        // Dropping the receiver ends the reader at its next step.
                        drop(step_rx);
                        let _ = reading.await;
                        return Err(send_failed());
                    }
                }
            }
            drop(step_rx);
            match reading.await {
                Ok(Ok(skipped)) => {
                    skipped.report(path);
                    if received == 0
                        && let Some(error) = skipped.unreadable(path)
                    {
                        warn!("Skipping EVTX {}: {error}", path.display());
                    }
                }
                Ok(Err(error)) => warn!("Skipping EVTX {}: {error}", path.display()),
                Err(error) => {
                    return Err(ProducerError::Collector(Box::new(EvtxError::Parse(
                        format!("EVTX reader of {} failed: {error}", path.display()),
                    ))));
                }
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
    EventCollector::load_evtx(path)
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

    /// The reader hands the events over in steps of bounded size, in the
    /// order of the file, and stops as soon as it is told to.
    #[test]
    fn the_file_is_read_in_bounded_steps() {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/five-records.evtx");
        let mut steps = Vec::new();
        let skipped = read_evtx_chunks_by(&fixture, 2, |events| {
            steps.push(events);
            true
        })
        .unwrap();
        assert_eq!(skipped.count, 0);
        assert_eq!(steps.iter().map(Vec::len).collect::<Vec<_>>(), [2, 2, 1]);
        let in_steps: Vec<&[u8]> = steps
            .iter()
            .flatten()
            .map(|event| event.event_raw.as_slice())
            .collect();
        let at_once = parse_evtx_file(&fixture).unwrap();
        let at_once: Vec<&[u8]> = at_once
            .iter()
            .map(|event| event.event_raw.as_slice())
            .collect();
        assert_eq!(in_steps, at_once, "steps keep the order of the file");

        let mut steps = 0;
        read_evtx_chunks_by(&fixture, 2, |_| {
            steps += 1;
            false
        })
        .unwrap();
        assert_eq!(steps, 1, "a refused step ends the reading");
    }

    /// A stop asked before the run sends nothing; a receiver gone during the
    /// run is reported, and the reader ends.
    #[tokio::test]
    async fn stop_before_the_run_sends_nothing() {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/five-records.evtx");
        let mut collector = EventCollector::new();
        collector.add_file(fixture);
        let (tx, mut rx) = mpsc::channel::<Event>(256);
        let (stop_tx, stop_rx) = watch::channel(false);
        stop_tx.send(true).unwrap();
        Box::new(collector).run(tx, stop_rx).await.unwrap();
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn a_receiver_dropped_is_reported() {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/five-records.evtx");
        let mut collector = EventCollector::new();
        collector.add_file(fixture);
        let (tx, rx) = mpsc::channel::<Event>(1);
        drop(rx);
        let (_stop_tx, stop_rx) = watch::channel(false);
        let err = Box::new(collector).run(tx, stop_rx).await.unwrap_err();
        assert!(err.to_string().contains("receiver dropped"), "{err}");
    }

    /// A stop asked during the run ends it before the rest of the file is
    /// sent. The channel holds one event, so at most the event in flight and
    /// the one queued follow the event the test has received.
    #[tokio::test]
    async fn a_stop_during_the_run_ends_it_before_the_rest_of_the_file() {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/five-records.evtx");
        let mut collector = EventCollector::new();
        collector.add_file(fixture);
        let (tx, mut rx) = mpsc::channel::<Event>(1);
        let (stop_tx, stop_rx) = watch::channel(false);
        let run = tokio::spawn(async move { Box::new(collector).run(tx, stop_rx).await });

        rx.recv().await.expect("the first event is sent");
        stop_tx.send(true).unwrap();
        run.await.unwrap().unwrap();
        let mut got = 1;
        while rx.try_recv().is_ok() {
            got += 1;
        }
        assert!(got < 5, "{got} of the 5 events were sent after the stop");
    }
}
