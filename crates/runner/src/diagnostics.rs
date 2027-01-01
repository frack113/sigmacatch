// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! `--diagnostics`: the per-cycle JSONL diagnostics file, and the source
//! counters it reads.
//!
//! One JSON object per line: a `session` header at start, one `cycle` object
//! per generation cycle, and one `final` object after the final flush (same
//! shape as a cycle). JSON Lines so a crash keeps every cycle written so far;
//! every line is flushed as it is written.
//!
//! The source counters are read with or without the flag: a source reporting a
//! loss is a fidelity warning about the generated regression data, logged once
//! per source per run either way.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde_json::{Value, json};
use sigmacatch_core::types::{SourceCounters, SourceShape};
use tracing::warn;

/// Schema version of the diagnostics file, bumped on breaking changes.
pub const SCHEMA: u32 = 1;

/// Path of the diagnostics file, relative to the working directory (the
/// `logs/` directory `logging::init` creates).
pub const PATH: &str = "logs/diagnostics.jsonl";

/// One named source of the run: its label and, when it can measure its
/// losses, the live counter handle.
pub(crate) struct Source {
    name: &'static str,
    counters: Option<Arc<SourceCounters>>,
}

impl Source {
    pub(crate) fn new(name: &'static str, counters: Option<Arc<SourceCounters>>) -> Self {
        Self { name, counters }
    }
}

/// Rules loaded for the run, from the load/filter pass and the engine build —
/// the `rules` object of the `session` header.
pub(crate) struct RulesSummary {
    /// Rules in the engine.
    pub loaded: u64,
    /// Rules seen before any filter, the existing-data skip included:
    /// `candidates == loaded + filtered + existing_skipped`, except an
    /// internal base rule dropped as an orphan (no filter counter counts it).
    pub candidates: u64,
    /// Rules skipped because their regression data already exists.
    pub existing_skipped: u64,
    /// Rules dropped by the product/status/level/author filters, collapsed.
    pub filtered: u64,
    /// Rule files that failed to parse (silent coverage loss).
    pub parse_failed: u64,
    /// Rules the engine refused at build time (`|expand` placeholders).
    pub engine_skipped: u64,
    /// Correlation rules kept for evaluation.
    pub correlations_loaded: u64,
}

/// What one generation cycle produced, as the diagnostics record reports it.
#[derive(Debug, Default, Clone, Copy)]
pub struct CycleOutcome {
    /// Distinct rules that produced an alert this cycle.
    pub matched: usize,
    /// Rules retired from the engine this cycle.
    pub retired: usize,
    /// Regression files written this cycle.
    pub files_written: usize,
}

/// Numbers of one generation cycle, handed to [`Monitor::record`]; all zero
/// for a run that never completed one.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct CycleSample {
    /// Wall time the generation task took, in milliseconds.
    pub generation_ms: u64,
    /// Cumulative events evaluated since start.
    pub events_processed: u64,
    /// Cumulative alerts produced since start.
    pub alerts_generated: u64,
    /// Distinct rules matched this cycle.
    pub matched: usize,
    /// Rules retired this cycle.
    pub retired: usize,
    /// Rules still in the engine after this cycle.
    pub active: usize,
    /// Regression files written this cycle.
    pub files_written: usize,
}

/// Process cost at the time it is read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ProcessCost {
    rss_peak_bytes: u64,
    cpu_user_ms: u64,
    cpu_sys_ms: u64,
}

/// Counters, fidelity warnings and (under `--diagnostics`) the writer of a
/// run's diagnostics file.
pub(crate) struct Monitor {
    /// `Some` under `--diagnostics`: the file, truncated at start and flushed
    /// line by line.
    file: Option<BufWriter<File>>,
    sources: Vec<Source>,
    /// Sources whose loss has already been warned about: one warning per
    /// source and per run.
    warned: HashSet<&'static str>,
    /// Events received from the fan-in channel since start, the dropped ones
    /// included.
    received: u64,
    /// Events dropped because the pipeline was being generated when they
    /// arrived (the drive loop awaits generation inline today, so this stays
    /// 0 in practice).
    dropped: u64,
    /// Generation records written so far (cycles and the final one).
    records: u32,
}

impl Monitor {
    /// Start a run's monitor. With `enabled`, creates and truncates [`PATH`]
    /// (creating `logs/` if the logger has not) and prints the one notice line
    /// naming it. Without, the source counters are still read for the fidelity
    /// warnings; no file is touched.
    pub(crate) fn start(enabled: bool, sources: Vec<Source>) -> Result<Self> {
        let file = if enabled {
            if let Some(dir) = Path::new(PATH).parent() {
                std::fs::create_dir_all(dir).with_context(|| {
                    format!("create the diagnostics directory {}", dir.display())
                })?;
            }
            let file = File::create(PATH).with_context(|| format!("open {PATH}"))?;
            // One notice on stderr at start, nothing on stdout, no per-cycle
            // stderr line.
            eprintln!("Diagnostics: writing {PATH}");
            Some(BufWriter::new(file))
        } else {
            None
        };
        Ok(Self {
            file,
            sources,
            warned: HashSet::new(),
            received: 0,
            dropped: 0,
            records: 0,
        })
    }

    /// An event arrived from the fan-in channel.
    pub(crate) fn event_received(&mut self) {
        self.received += 1;
    }

    /// An event arrived while the pipeline was generating and was dropped
    /// (kept for a concurrent generation; the current loop buffers instead).
    pub(crate) fn event_dropped(&mut self) {
        self.dropped += 1;
    }

    /// Source names in the order the sources reported them.
    pub(crate) fn source_names(&self) -> Vec<&'static str> {
        self.sources.iter().map(|source| source.name).collect()
    }

    /// Write the `session` header (no-op without `--diagnostics`).
    pub(crate) fn write_session(&mut self, collector: &str, rules: &RulesSummary) -> Result<()> {
        let names = self.source_names();
        let Some(file) = self.file.as_mut() else {
            return Ok(());
        };
        let object = json!({
            "schema": SCHEMA,
            "kind": "session",
            "ts": utc_now(),
            "version": env!("CARGO_PKG_VERSION"),
            "collector": collector,
            "sources": names,
            "rules": {
                "loaded": rules.loaded,
                "candidates": rules.candidates,
                "existing_skipped": rules.existing_skipped,
                "filtered": rules.filtered,
                "parse_failed": rules.parse_failed,
                "engine_skipped": rules.engine_skipped,
                "correlations_loaded": rules.correlations_loaded,
            },
        });
        write_record(file, &object)
    }

    /// Write one `cycle` object, or the `final` one after the final flush, and
    /// warn about a source that starts reporting losses. `failure`, when
    /// given, is reported by the record: the run ends with an error and what it
    /// holds is incomplete.
    pub(crate) fn record(
        &mut self,
        final_record: bool,
        sample: &CycleSample,
        failure: Option<&str>,
    ) -> Result<()> {
        self.records += 1;
        let record = self.records;
        let cost = process_cost();
        let sources: Vec<Value> = self
            .sources
            .iter()
            .map(|source| source_json(source.name, source.counters.as_deref()))
            .collect();
        if let Some(file) = self.file.as_mut() {
            let mut object = json!({
                "schema": SCHEMA,
                "kind": if final_record { "final" } else { "cycle" },
                "cycle": record,
                "ts": utc_now(),
                "interval_ms": crate::drive::CYCLE.as_millis() as u64,
                "generation_ms": sample.generation_ms,
                "events": {
                    "received": self.received,
                    "processed": sample.events_processed,
                    "dropped": self.dropped,
                    "alerts_generated": sample.alerts_generated,
                },
                "rules": {
                    "matched": sample.matched,
                    "retired": sample.retired,
                    "active": sample.active,
                },
                "regression": {
                    "files_written": sample.files_written,
                },
                "process": {
                    "rss_peak_bytes": cost.rss_peak_bytes,
                    "cpu_user_ms": cost.cpu_user_ms,
                    "cpu_sys_ms": cost.cpu_sys_ms,
                },
                "sources": sources,
            });
            if let Some(failure) = failure {
                object["failure"] = json!(failure);
            }
            write_record(file, &object)?;
        }
        for message in self.take_loss_warnings() {
            warn!("{message}");
        }
        Ok(())
    }

    /// Warnings for sources that start reporting a loss, once per source and
    /// per run: the generated regression data may be missing events. Logged
    /// whether or not `--diagnostics` is set (a `warn!`: in the log file at
    /// default level, on stderr with `-v`).
    fn take_loss_warnings(&mut self) -> Vec<String> {
        let mut messages = Vec::new();
        for source in &self.sources {
            if self.warned.contains(source.name) {
                continue;
            }
            let Some(message) = loss_warning(source.name, source.counters.as_deref()) else {
                continue;
            };
            self.warned.insert(source.name);
            messages.push(message);
        }
        messages
    }
}

/// One line of the file: compact JSON, newline, flushed — a crash mid-run
/// keeps every cycle written so far.
fn write_record(file: &mut BufWriter<File>, object: &Value) -> Result<()> {
    writeln!(file, "{object}").context("write diagnostics record")?;
    file.flush().context("flush diagnostics record")?;
    Ok(())
}

/// The warning a source's counters earn, or `None` while it reports no loss.
/// Pure, so the wording is testable without a tracing subscriber.
fn loss_warning(name: &str, counters: Option<&SourceCounters>) -> Option<String> {
    let counters = counters?;
    let values = counters.values();
    match counters.shape() {
        SourceShape::Driver if values.map_failed > 0 || values.ring_overwritten > 0 => {
            Some(format!(
                "source '{name}' lost events: {} record(s) failed to map, {} overwritten in the \
             driver ring — generated regression data may be incomplete",
                values.map_failed, values.ring_overwritten
            ))
        }
        SourceShape::Etw if values.events_lost > 0 || values.realtime_buffers_lost > 0 => {
            Some(format!(
                "source '{name}' lost events: {} event(s) lost, {} realtime buffer(s) lost — \
                 generated regression data may be incomplete",
                values.events_lost, values.realtime_buffers_lost
            ))
        }
        _ => None,
    }
}

/// One entry of the `sources` array. A source that cannot measure its losses
/// reports `"measurable": false` — never a fake 0; a measurable one carries
/// the keys of its own shape.
fn source_json(name: &str, counters: Option<&SourceCounters>) -> Value {
    let Some(counters) = counters else {
        return json!({"name": name, "measurable": false});
    };
    let values = counters.values();
    match counters.shape() {
        SourceShape::Driver => json!({
            "name": name,
            "measurable": true,
            "events_read": values.events_read,
            "mapped": values.mapped,
            "map_failed": values.map_failed,
            "ring_overwritten": values.ring_overwritten,
            "ring_occupancy": values.ring_occupancy,
        }),
        SourceShape::Etw => json!({
            "name": name,
            "measurable": true,
            "events_lost": values.events_lost,
            "realtime_buffers_lost": values.realtime_buffers_lost,
            "buffers_written": values.buffers_written,
        }),
    }
}

/// Current UTC time as `YYYY-MM-DDTHH:MM:SSZ`.
fn utc_now() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// Peak RSS in bytes and cumulative user/system CPU in milliseconds.
#[cfg(unix)]
fn process_cost() -> ProcessCost {
    // SAFETY: `getrusage` only writes into the `rusage` it is given; a
    // zeroed struct is a valid destination.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `usage` is a valid, writable `rusage` for RUSAGE_SELF.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return ProcessCost::default();
    }
    // `ru_maxrss` is KiB on Linux and bytes on macOS.
    #[cfg(target_os = "macos")]
    let rss_peak_bytes = usage.ru_maxrss.max(0) as u64;
    #[cfg(not(target_os = "macos"))]
    let rss_peak_bytes = usage.ru_maxrss.max(0) as u64 * 1024;
    ProcessCost {
        rss_peak_bytes,
        cpu_user_ms: timeval_ms(&usage.ru_utime),
        cpu_sys_ms: timeval_ms(&usage.ru_stime),
    }
}

/// A `timeval` as whole milliseconds.
#[cfg(unix)]
fn timeval_ms(tv: &libc::timeval) -> u64 {
    tv.tv_sec.max(0) as u64 * 1000 + tv.tv_usec.max(0) as u64 / 1000
}

/// Peak RSS in bytes and cumulative user/system CPU in milliseconds.
#[cfg(windows)]
fn process_cost() -> ProcessCost {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    let mut cost = ProcessCost::default();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle, always valid.
    let process = unsafe { GetCurrentProcess() };
    let mut counters = PROCESS_MEMORY_COUNTERS::default();
    // SAFETY: `counters` is writable for the size given.
    if unsafe {
        GetProcessMemoryInfo(
            process,
            &mut counters,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    }
    .is_ok()
    {
        cost.rss_peak_bytes = counters.PeakWorkingSetSize as u64;
    }
    let (mut creation, mut exit, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: the four FILETIME outputs are writable; the pseudo-handle is valid.
    if unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) }.is_ok()
    {
        cost.cpu_user_ms = filetime_ms(user);
        cost.cpu_sys_ms = filetime_ms(kernel);
    }
    cost
}

/// A `FILETIME` (100 ns ticks since 1601) as whole milliseconds.
#[cfg(windows)]
fn filetime_ms(ft: windows::Win32::Foundation::FILETIME) -> u64 {
    let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    ticks / 10_000
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CycleSample {
        CycleSample {
            generation_ms: 412,
            events_processed: 1200,
            alerts_generated: 3,
            matched: 3,
            retired: 2,
            active: 410,
            files_written: 5,
        }
    }

    /// One readable line per record, with the schema version and the record
    /// kind: the `final` object repeats the cycle shape.
    #[test]
    fn record_writes_one_compact_json_line_per_generation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("diagnostics.jsonl");
        let mut monitor = Monitor {
            file: Some(BufWriter::new(File::create(&path).unwrap())),
            sources: vec![
                Source::new("etw-main", Some(SourceCounters::etw())),
                Source::new("winevt", None),
            ],
            warned: HashSet::new(),
            received: 0,
            dropped: 0,
            records: 0,
        };
        monitor.event_received();
        monitor.event_received();
        monitor.event_dropped();
        monitor.record(false, &sample(), None).unwrap();
        monitor.record(true, &sample(), None).unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<Value> = content
            .lines()
            .map(|line| serde_json::from_str(line).expect("one JSON object per line"))
            .collect();
        assert_eq!(lines.len(), 2);
        let cycle = &lines[0];
        assert_eq!(cycle["schema"], 1);
        assert_eq!(cycle["kind"], "cycle");
        assert_eq!(cycle["cycle"], 1);
        assert_eq!(cycle["interval_ms"], 30_000);
        assert_eq!(cycle["generation_ms"], 412);
        assert_eq!(cycle["events"]["received"], 2);
        assert_eq!(cycle["events"]["processed"], 1200);
        assert_eq!(cycle["events"]["dropped"], 1);
        assert_eq!(cycle["events"]["alerts_generated"], 3);
        assert_eq!(cycle["rules"]["matched"], 3);
        assert_eq!(cycle["rules"]["retired"], 2);
        assert_eq!(cycle["rules"]["active"], 410);
        assert_eq!(cycle["regression"]["files_written"], 5);
        assert!(cycle["process"]["rss_peak_bytes"].as_u64().is_some());
        assert!(cycle["process"]["cpu_user_ms"].as_u64().is_some());
        assert!(cycle["process"]["cpu_sys_ms"].as_u64().is_some());
        // Source order and shapes: a measurable source keeps its own keys, an
        // unmeasured one says so.
        let sources = cycle["sources"].as_array().unwrap();
        assert_eq!(sources[0]["name"], "etw-main");
        assert_eq!(sources[0]["measurable"], true);
        assert_eq!(sources[0]["events_lost"], 0);
        assert!(sources[0].get("buffers_written").is_some());
        assert!(sources[0].get("events_read").is_none());
        assert_eq!(sources[1], json!({"name": "winevt", "measurable": false}));

        let final_record = &lines[1];
        assert_eq!(final_record["kind"], "final");
        assert_eq!(final_record["cycle"], 2);
        // Same shape as a cycle object: every key present.
        for key in cycle.as_object().unwrap().keys() {
            assert!(final_record.get(key).is_some(), "missing {key}");
        }
    }

    #[test]
    fn driver_source_reports_its_own_counter_set() {
        let counters = SourceCounters::driver();
        counters.add_events_read(900);
        counters.add_mapped(898);
        counters.add_map_failed(2);
        counters.set_ring(0, 12);
        let value = source_json("driver", Some(&counters));
        assert_eq!(
            value,
            json!({
                "name": "driver",
                "measurable": true,
                "events_read": 900,
                "mapped": 898,
                "map_failed": 2,
                "ring_overwritten": 0,
                "ring_occupancy": 12,
            })
        );
    }

    /// A source that cannot measure its losses reports `measurable: false` and
    /// no counter key — never a fake zero.
    #[test]
    fn unmeasured_source_reports_no_counter() {
        assert_eq!(
            source_json("winevt", None),
            json!({"name": "winevt", "measurable": false})
        );
    }

    /// A loss is warned about once, and only when a loss counter is non-zero.
    #[test]
    fn loss_warning_fires_on_the_first_loss_only() {
        let etw = SourceCounters::etw();
        assert!(loss_warning("etw-main", Some(&etw)).is_none());
        etw.set_etw(0, 0, 128);
        assert!(loss_warning("etw-main", Some(&etw)).is_none());
        etw.set_etw(2, 0, 128);
        let message = loss_warning("etw-main", Some(&etw)).expect("events_lost must warn");
        assert!(
            message.contains("etw-main") && message.contains('2'),
            "{message}"
        );

        let driver = SourceCounters::driver();
        assert!(loss_warning("driver", Some(&driver)).is_none());
        driver.add_map_failed(1);
        let message = loss_warning("driver", Some(&driver)).expect("map_failed must warn");
        assert!(
            message.contains("driver") && message.contains("failed to map"),
            "{message}"
        );
        driver.set_ring(3, 0);
        let message = loss_warning("driver", Some(&driver)).expect("ring loss must warn");
        assert!(message.contains("overwritten"), "{message}");

        assert!(loss_warning("winevt", None).is_none());
    }

    /// One loss warning per source and per run: the second call stays silent
    /// even though the counter grew.
    #[test]
    fn loss_warnings_are_taken_once_per_source() {
        let etw = SourceCounters::etw();
        etw.set_etw(1, 0, 10);
        let mut monitor = Monitor {
            file: None,
            sources: vec![Source::new("etw-main", Some(Arc::clone(&etw)))],
            warned: HashSet::new(),
            received: 0,
            dropped: 0,
            records: 0,
        };
        assert_eq!(monitor.take_loss_warnings().len(), 1);
        etw.set_etw(5, 0, 20);
        assert!(
            monitor.take_loss_warnings().is_empty(),
            "the same source must not warn twice"
        );
    }
}
