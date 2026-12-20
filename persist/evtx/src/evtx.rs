// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

use sigmacatch_core::regression::{RegressionError, Result};
use std::path::Path;
#[cfg(windows)]
use std::thread::sleep;
#[cfg(windows)]
use std::time::Duration;

/// Total `EvtExportLog` attempts (initial + retries) before giving up.
#[cfg(windows)]
const EVTX_EXPORT_MAX_ATTEMPTS: u32 = 4;

/// Backoff (seconds) between failed `EvtExportLog` attempts.
#[cfg(windows)]
const EVTX_EXPORT_BACKOFF_SECS: [u64; (EVTX_EXPORT_MAX_ATTEMPTS - 1) as usize] = [2, 5, 10];

/// Write a valid EVTX file from a matched event.
///
/// Path selection: events that exist in the live Event Log (Winevt collection,
/// with a record id) are re-exported via `EvtExportLog` (Windows only). Events
/// without a record id are written directly with the pure-Rust EVTX writer
/// (all platforms).
///
/// `EvtExportLog` returns success even for a zero-record match (header-only
/// file), so every successful call is re-parsed; an empty file is retried
/// (the live-log race may be transient) then treated as failure and the
/// `.evtx` is removed. The pure-Rust writer path applies the same re-parse
/// validation but no retry (deterministic writer).
///
/// Implementation details:
///
/// - The pure-Rust EVTX encoder lives in the [`crate::evtx_writer`] module.
/// - Low-level deterministic API: [`crate::evtx_writer::write_evtx_from_xml`]
///   (extracts timestamp from XML, errors if missing/malformed).
/// - Explicit-timestamp API: [`crate::evtx_writer::write_evtx_from_xml_with_time`]
///   (fully deterministic, no fallback).
/// - Validation: [`validate_evtx_structure`] performs a full re-parse via the
///   `evtx` crate to verify structural integrity.
pub fn write_evtx(xml: &str, channel: &str, record_id: Option<u64>, path: &Path) -> Result<()> {
    let rid = record_id.unwrap_or(1);
    if record_id.is_none() {
        write_evtx_pure_rust(xml, channel, rid, path)
    } else {
        write_evtx_winevt(xml, channel, rid, path)
    }
}

/// One event of a multi-record EVTX file (a correlation sample).
#[derive(Debug, Clone, Copy)]
pub struct EvtxEvent<'a> {
    /// Raw Winevt XML of the event.
    pub xml: &'a str,
    /// Event channel (the regression Path).
    pub channel: &'a str,
    /// Live-log record id when the event came from a live channel.
    pub record_id: Option<u64>,
}

/// Write one EVTX file holding several events of the same channel.
///
/// When every event carries a live record id, Windows re-exports them in one
/// `EvtExportLog` query (see [`record_id_selector`]). Otherwise, when the
/// selector would be too complex for the Event Log XPath subset, or when the
/// export keeps failing, the pure-Rust writer encodes the events' XML (in
/// chunks of 64 KiB as needed), numbering the records `1..=n` in sample order.
pub fn write_evtx_events(events: &[EvtxEvent<'_>], path: &Path) -> Result<()> {
    let Some(first) = events.first() else {
        return Err(RegressionError::Invalid(
            "Cannot write EVTX: no events".to_string(),
        ));
    };
    let channel = first.channel;
    if events.iter().any(|event| event.channel != channel) {
        return Err(RegressionError::Invalid(
            "Cannot write EVTX: events span several channels (one file per Path)".to_string(),
        ));
    }
    if channel.is_empty() {
        return Err(RegressionError::Export(
            "Cannot export EVTX: empty channel".to_string(),
        ));
    }

    #[cfg(windows)]
    {
        let ids: Option<Vec<u64>> = events.iter().map(|event| event.record_id).collect();
        if let Some(ids) = ids {
            match write_evtx_winevt_many(channel, &ids, path) {
                Ok(()) => return Ok(()),
                Err(LiveExport::NotExportable(why)) => tracing::info!(
                    "{why} — writing {} with the pure-Rust writer",
                    path.display()
                ),
                Err(LiveExport::Failed(e)) => tracing::warn!(
                    "{e} — falling back to the pure-Rust writer for {}",
                    path.display()
                ),
            }
        }
    }

    // Record ids are local to the sample file: renumbering avoids duplicate or
    // descending ids when only some events came from a live channel.
    let records: Vec<(&str, u64)> = events
        .iter()
        .enumerate()
        .map(|(i, event)| (event.xml, i as u64 + 1))
        .collect();
    write_evtx_pure_rust_many(&records, channel, path)
}

/// Largest number of XPath terms put in one `EvtExportLog` query. The Event
/// Log XPath subset rejects overly complex expressions
/// (`ERROR_EVT_INVALID_QUERY`); past this budget the pure-Rust writer is used.
#[cfg_attr(not(windows), allow(dead_code))]
const MAX_RECORD_ID_TERMS: usize = 20;

/// Build the `EventRecordID` XPath selector for `ids`: consecutive ids are
/// collapsed into one range term. Returns the selector and the number of
/// distinct ids it matches, or `None` when it would need more than
/// [`MAX_RECORD_ID_TERMS`] terms.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn record_id_selector(ids: &[u64]) -> Option<(String, usize)> {
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut terms: Vec<String> = Vec::new();
    let mut i = 0;
    while i < sorted.len() {
        let start = sorted[i];
        let mut end = start;
        while i + 1 < sorted.len() && sorted[i + 1] == end + 1 {
            i += 1;
            end = sorted[i];
        }
        terms.push(if start == end {
            format!("EventRecordID={start}")
        } else {
            format!("(EventRecordID>={start} and EventRecordID<={end})")
        });
        if terms.len() > MAX_RECORD_ID_TERMS {
            return None;
        }
        i += 1;
    }
    if terms.is_empty() {
        return None;
    }
    Some((format!("*[System[{}]]", terms.join(" or ")), sorted.len()))
}

/// Why `ids` can no longer be exported from `channel`, or `None` when they
/// are all still in it (or the oldest record cannot be read).
///
/// A live channel that reached its maximum size without retention is
/// circular: new events overwrite the oldest records, so an event read during
/// the initial drain of a full log (the Security log of a busy host) can be
/// gone by the time its sample is written (#208). `EvtExportLog` then succeeds
/// with zero records.
#[cfg(windows)]
fn rolled_out(channel: &str, ids: &[u64]) -> Option<String> {
    let first = *ids.iter().min()?;
    let oldest = oldest_record_id(channel)?;
    let gone = ids.iter().filter(|id| **id < oldest).count();
    tracing::debug!(
        channel,
        oldest,
        first,
        gone,
        "oldest record left in the channel"
    );
    (gone > 0).then(|| {
        format!(
            "{gone} of {} record(s) were overwritten in the circular {channel} log \
             (oldest record now {oldest}, first wanted {first})",
            ids.len()
        )
    })
}

/// The oldest record id still in a live channel (`EvtLogOldestRecordNumber`).
#[cfg(windows)]
fn oldest_record_id(channel: &str) -> Option<u64> {
    use windows::Win32::System::EventLog::{
        EVT_VARIANT, EvtClose, EvtGetLogInfo, EvtLogOldestRecordNumber, EvtOpenChannelPath,
        EvtOpenLog, EvtVarTypeUInt64,
    };
    use windows::core::HSTRING;

    // SAFETY: the HSTRING is a valid NUL-terminated wide string alive for the
    // call; the returned handle is closed below, on every path.
    let log = unsafe { EvtOpenLog(None, &HSTRING::from(channel), EvtOpenChannelPath.0) }.ok()?;
    let mut value = EVT_VARIANT::default();
    let mut used = 0u32;
    // SAFETY: `value` is a properly aligned EVT_VARIANT and its size is passed
    // as the buffer size; the oldest record number is a fixed-size UInt64
    // variant that fits in it, and `used` is a valid out pointer.
    let read = unsafe {
        EvtGetLogInfo(
            log,
            EvtLogOldestRecordNumber,
            std::mem::size_of::<EVT_VARIANT>() as u32,
            Some(&raw mut value),
            &mut used,
        )
    };
    // SAFETY: `log` was returned by EvtOpenLog above and is closed once.
    let _ = unsafe { EvtClose(log) };
    read.ok()?;
    if value.Type != EvtVarTypeUInt64.0 as u32 {
        return None;
    }
    // SAFETY: the variant's type tag is EvtVarTypeUInt64, so its UInt64
    // member is the initialised one.
    Some(unsafe { value.Anonymous.UInt64Val })
}

/// Why a multi-record sample was not re-exported from its live channel.
#[cfg(windows)]
enum LiveExport {
    /// Expected, nothing to retry: records overwritten in a circular channel,
    /// or a selector past the XPath budget. The captured XML is written
    /// instead.
    NotExportable(String),
    /// The export was attempted and kept failing.
    Failed(RegressionError),
}

/// Re-export the live-log events `ids` of one channel in a single
/// `EvtExportLog` query (see [`record_id_selector`]), with retry and re-parse
/// validation. The export must hold every distinct id.
#[cfg(windows)]
fn write_evtx_winevt_many(
    channel: &str,
    ids: &[u64],
    path: &Path,
) -> std::result::Result<(), LiveExport> {
    use windows::Win32::System::EventLog::{
        EvtExportLog, EvtExportLogChannelPath, EvtExportLogOverwrite,
    };
    use windows::core::HSTRING;

    if let Some(rotated) = rolled_out(channel, ids) {
        return Err(LiveExport::NotExportable(rotated));
    }
    let Some((query, expected)) = record_id_selector(ids) else {
        return Err(LiveExport::NotExportable(format!(
            "{} record ids of {channel} exceed the EvtExportLog query budget",
            ids.len()
        )));
    };

    let path = sigma_regression::long_path(path);

    for attempt in 0..EVTX_EXPORT_MAX_ATTEMPTS {
        // SAFETY: same contract as write_evtx_winevt: all HSTRINGs are valid
        // NUL-terminated wide strings alive for the call.
        let result = unsafe {
            EvtExportLog(
                None,
                &HSTRING::from(channel),
                &HSTRING::from(&query),
                &HSTRING::from(path.as_os_str()),
                EvtExportLogChannelPath.0 | EvtExportLogOverwrite.0,
            )
        };

        match result {
            Ok(()) => match exported_record_count(&path) {
                Ok(count) if count == expected => {
                    tracing::info!(
                        "Wrote EVTX via EvtExportLog: {} (channel={}, {} records)",
                        path.display(),
                        channel,
                        count
                    );
                    return Ok(());
                }
                Ok(count) => {
                    tracing::warn!(
                        "EvtExportLog produced {count} record(s) for {} (channel={}, expected {}, attempt {}, query={query})",
                        path.display(),
                        channel,
                        expected,
                        attempt + 1
                    );
                    // Records overwritten since the check above never come
                    // back: stop retrying.
                    if let Some(rotated) = rolled_out(channel, ids) {
                        if path.exists() {
                            let _ = std::fs::remove_file(&path);
                        }
                        return Err(LiveExport::NotExportable(rotated));
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        "EvtExportLog wrote an unreadable EVTX for {} (channel={}, attempt {}): {}",
                        path.display(),
                        channel,
                        attempt + 1,
                        e
                    );
                }
            },
            Err(e) => {
                tracing::warn!(
                    "EvtExportLog failed for {} (channel={}, attempt {}): {}",
                    path.display(),
                    channel,
                    attempt + 1,
                    e
                );
            }
        }

        if attempt + 1 < EVTX_EXPORT_MAX_ATTEMPTS {
            sleep(Duration::from_secs(
                EVTX_EXPORT_BACKOFF_SECS[attempt as usize],
            ));
        }
    }

    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    Err(LiveExport::Failed(RegressionError::Export(format!(
        "EvtExportLog did not export the {expected} expected records for {} (channel={}) after {} attempts",
        path.display(),
        channel,
        EVTX_EXPORT_MAX_ATTEMPTS
    ))))
}

/// Write a multi-record EVTX with the pure-Rust writer and validate it.
fn write_evtx_pure_rust_many(records: &[(&str, u64)], channel: &str, path: &Path) -> Result<()> {
    let path = sigma_regression::long_path(path);
    let result = crate::evtx_writer::write_evtx_records_from_xml(records, &path)
        .map_err(|e| {
            RegressionError::Export(format!("evtx-writer failed for {}: {e}", path.display()))
        })
        .and_then(|_| validate_evtx_structure(&path));
    match result {
        Ok(()) => {
            tracing::info!(
                "Wrote EVTX via evtx-writer: {} (channel={}, {} records)",
                path.display(),
                channel,
                records.len()
            );
            Ok(())
        }
        Err(e) => {
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
            Err(e)
        }
    }
}

/// Re-export a live-log event by record id + channel (`EvtExportLog`) with
/// retry + re-parse validation.
#[cfg(windows)]
fn write_evtx_winevt(xml: &str, channel: &str, rid: u64, path: &Path) -> Result<()> {
    use windows::Win32::System::EventLog::{
        EvtExportLog, EvtExportLogChannelPath, EvtExportLogOverwrite,
    };
    use windows::core::HSTRING;

    if channel.is_empty() {
        return Err(RegressionError::Export(
            "Cannot export EVTX: empty channel".to_string(),
        ));
    }

    // Overwritten in a circular channel: the record never comes back, and the
    // activity may never happen again, so the captured XML is the sample.
    if let Some(rotated) = rolled_out(channel, &[rid]) {
        tracing::info!(
            "{rotated} — writing {} with the pure-Rust writer",
            path.display()
        );
        return write_evtx_pure_rust(xml, channel, rid, path);
    }

    let path = sigma_regression::long_path(path);
    let query = format!("*[System[EventRecordID={}]]", rid);

    for attempt in 0..EVTX_EXPORT_MAX_ATTEMPTS {
        // SAFETY: `channel`, `query` and `path` are valid NUL-terminated HSTRINGs
        // built above; `EvtExportLog` is a documented Windows API that writes to
        // `path`. The three HSTRING arguments are valid BSTR-compatible wide
        // strings alive for the call; flags select channel-path source +
        // overwrite semantics per the EvtExportLog contract. No pointers retained
        // by the API.
        let result = unsafe {
            EvtExportLog(
                None,
                &HSTRING::from(channel),
                &HSTRING::from(&query),
                &HSTRING::from(path.as_os_str()),
                EvtExportLogChannelPath.0 | EvtExportLogOverwrite.0,
            )
        };

        match result {
            Ok(()) => match exported_has_records(&path) {
                Ok(true) => {
                    tracing::info!(
                        "Wrote EVTX via EvtExportLog: {} (channel={}, rid={})",
                        path.display(),
                        channel,
                        rid
                    );
                    return Ok(());
                }
                Ok(false) => {
                    tracing::warn!(
                        "EvtExportLog succeeded but produced an empty EVTX for {} (channel={}, rid={}, attempt {}): query matched 0 records",
                        path.display(),
                        channel,
                        rid,
                        attempt + 1
                    );
                    // Overwritten since the check above: stop retrying.
                    if let Some(rotated) = rolled_out(channel, &[rid]) {
                        tracing::info!(
                            "{rotated} — writing {} with the pure-Rust writer",
                            path.display()
                        );
                        return write_evtx_pure_rust(xml, channel, rid, &path);
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        "EvtExportLog wrote an unreadable EVTX for {} (channel={}, rid={}, attempt {}): {}",
                        path.display(),
                        channel,
                        rid,
                        attempt + 1,
                        e
                    );
                }
            },
            Err(e) => {
                tracing::warn!(
                    "EvtExportLog failed for {} (channel={}, rid={}, attempt {}): {}",
                    path.display(),
                    channel,
                    rid,
                    attempt + 1,
                    e
                );
            }
        }

        if attempt + 1 < EVTX_EXPORT_MAX_ATTEMPTS {
            sleep(Duration::from_secs(
                EVTX_EXPORT_BACKOFF_SECS[attempt as usize],
            ));
        }
    }

    // Remove the header-only `.evtx` so no invalid binary is committed.
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }

    Err(RegressionError::Export(format!(
        "EvtExportLog produced no records for {} (channel={}, rid={}) after {} attempts, though \
         the record is still in the channel; the rule will be re-captured on a later cycle",
        path.display(),
        channel,
        rid,
        EVTX_EXPORT_MAX_ATTEMPTS
    )))
}

/// Non-Windows has no `EvtExportLog`: error so the rule is skipped this cycle
/// rather than producing a file that does not match the live log.
#[cfg(not(windows))]
fn write_evtx_winevt(_xml: &str, channel: &str, _rid: u64, _path: &Path) -> Result<()> {
    Err(RegressionError::Export(format!(
        "EvtExportLog is not available on non-Windows (channel={channel})"
    )))
}

/// Write a synthesized single-record EVTX from the event XML (pure-Rust
/// writer) with lightweight structural validation. Unlike the live-log
/// export, no retry: the writer is deterministic (same XML → same output),
/// so an identical retry would fail identically.
///
/// Validation is a fast header check (magic + minimum size) rather than a
/// full re-parse — the writer is well-tested and deterministic, so a
/// structural check catches the failure modes that matter (truncated write,
/// wrong format) without the cost of `EvtxParser::from_path`.
fn write_evtx_pure_rust(xml: &str, channel: &str, rid: u64, path: &Path) -> Result<()> {
    let path = sigma_regression::long_path(path);

    let result = crate::evtx_writer::write_evtx_from_xml(xml, rid, &path)
        .map_err(|e| {
            RegressionError::Export(format!("evtx-writer failed for {}: {e}", path.display()))
        })
        .and_then(|_filetime| validate_evtx_structure(&path));

    match result {
        Ok(()) => {
            tracing::info!(
                "Wrote EVTX via evtx-writer: {} (channel={}, rid={})",
                path.display(),
                channel,
                rid
            );
            Ok(())
        }
        Err(e) => {
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
            Err(e)
        }
    }
}

/// Verify the exported file contains at least one parseable record. Used only
/// by the `EvtExportLog` re-export path, where the OS (not our deterministic
/// writer) produces the file and a full parse is the only reliable check.
#[cfg(windows)]
fn exported_has_records(path: &Path) -> Result<bool> {
    exported_record_count(path).map(|count| count > 0)
}

/// Number of parseable records in an exported EVTX file.
#[cfg(windows)]
fn exported_record_count(path: &Path) -> Result<usize> {
    let path = sigma_regression::long_path(path);
    let events = sigmacatch_core::evtx_reader::parse_evtx_file(&path).map_err(|e| {
        RegressionError::Invalid(format!(
            "Failed to parse exported EVTX {}: {e}",
            path.display()
        ))
    })?;
    Ok(events.len())
}

/// Full structural validation for EVTX files written by the pure-Rust
/// writer. Re-parses the file via the `evtx` crate to verify complete
/// integrity (headers, chunk checksums, record structure, BinXML).
fn validate_evtx_structure(path: &Path) -> Result<()> {
    let mut parser = evtx::EvtxParser::from_path(path).map_err(|e| {
        RegressionError::Invalid(format!("Failed to parse EVTX {}: {e}", path.display()))
    })?;
    for record in parser.records() {
        record.map_err(|e| {
            RegressionError::Invalid(format!(
                "Failed to read record from EVTX {}: {e}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx_writer::SAMPLE_XML;

    #[test]
    fn test_write_evtx_pure_rust_writes_valid_evtx() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("noid.evtx");
        write_evtx(
            SAMPLE_XML,
            "Microsoft-Windows-TaskScheduler/Operational",
            None,
            &path,
        )
        .unwrap();
        assert!(validate_evtx_structure(&path).is_ok());
    }

    #[test]
    fn test_write_evtx_events_writes_several_records() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("events.evtx");
        let xml2 = SAMPLE_XML.replace("<EventID>106</EventID>", "<EventID>107</EventID>");
        write_evtx_events(
            &[
                EvtxEvent {
                    xml: SAMPLE_XML,
                    channel: "Microsoft-Windows-TaskScheduler/Operational",
                    record_id: None,
                },
                EvtxEvent {
                    xml: &xml2,
                    channel: "Microsoft-Windows-TaskScheduler/Operational",
                    record_id: None,
                },
            ],
            &path,
        )
        .unwrap();
        let events = sigmacatch_core::evtx_reader::parse_evtx_file(&path).unwrap();
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn record_id_selector_collapses_consecutive_ids() {
        assert_eq!(
            record_id_selector(&[9, 5]),
            Some((
                "*[System[EventRecordID=5 or EventRecordID=9]]".to_string(),
                2
            ))
        );
        assert_eq!(
            record_id_selector(&[12, 10, 11, 11, 20]),
            Some((
                "*[System[(EventRecordID>=10 and EventRecordID<=12) or EventRecordID=20]]"
                    .to_string(),
                4
            ))
        );
        assert_eq!(record_id_selector(&[]), None);
    }

    /// 100 scattered ids would be 100 `or` terms: over the budget, so the
    /// writer must not try `EvtExportLog` with them; 100 consecutive ids are
    /// one range term.
    #[test]
    fn record_id_selector_refuses_an_overly_complex_query() {
        let scattered: Vec<u64> = (1..=100).map(|i| i * 2).collect();
        assert_eq!(record_id_selector(&scattered), None);
        let consecutive: Vec<u64> = (1000..1100).collect();
        assert_eq!(record_id_selector(&consecutive).map(|(_, n)| n), Some(100));
    }

    /// Events of one sample where only some carry a live record id are
    /// renumbered `1..=n` in sample order (no duplicate or descending ids).
    #[test]
    fn test_write_evtx_events_renumbers_mixed_record_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("events.evtx");
        let channel = "Microsoft-Windows-TaskScheduler/Operational";
        let xml2 = SAMPLE_XML.replace("<EventID>106</EventID>", "<EventID>107</EventID>");
        let xml3 = SAMPLE_XML.replace("<EventID>106</EventID>", "<EventID>108</EventID>");
        write_evtx_events(
            &[
                EvtxEvent {
                    xml: SAMPLE_XML,
                    channel,
                    record_id: Some(2),
                },
                EvtxEvent {
                    xml: &xml2,
                    channel,
                    record_id: None,
                },
                EvtxEvent {
                    xml: &xml3,
                    channel,
                    record_id: Some(1),
                },
            ],
            &path,
        )
        .unwrap();
        let mut parser = evtx::EvtxParser::from_path(&path).unwrap();
        let ids: Vec<u64> = parser
            .records()
            .map(|r| r.unwrap().event_record_id)
            .collect();
        assert_eq!(ids, vec![1, 2, 3]);
    }

    #[test]
    fn test_write_evtx_events_refuses_mixed_channels() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("events.evtx");
        let err = write_evtx_events(
            &[
                EvtxEvent {
                    xml: SAMPLE_XML,
                    channel: "A/Operational",
                    record_id: None,
                },
                EvtxEvent {
                    xml: SAMPLE_XML,
                    channel: "B/Operational",
                    record_id: None,
                },
            ],
            &path,
        )
        .unwrap_err();
        assert!(err.to_string().contains("several channels"));
    }

    #[test]
    fn test_write_evtx_without_record_id_uses_writer() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("noid.evtx");
        write_evtx(
            SAMPLE_XML,
            "Microsoft-Windows-TaskScheduler/Operational",
            None,
            &path,
        )
        .unwrap();
        assert!(validate_evtx_structure(&path).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn test_write_evtx_winevt_missing_channel_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nochannel.evtx");
        let err = write_evtx(SAMPLE_XML, "", Some(1), &path).unwrap_err();
        assert!(err.to_string().contains("empty channel"));
    }

    #[cfg(not(windows))]
    #[test]
    fn test_write_evtx_winevt_unavailable_on_non_windows() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("winevt.evtx");
        let err = write_evtx(SAMPLE_XML, "Some/Channel", Some(1), &path).unwrap_err();
        assert!(err.to_string().contains("not available on non-Windows"));
        assert!(!path.exists());
    }

    #[test]
    fn test_write_evtx_missing_timecreated_errors() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Test" Guid="{123}"/>
    <EventID>1</EventID>
    <TimeCreated/>
    <EventRecordID>1</EventRecordID>
    <Channel>Test/Channel</Channel>
    <Computer>TEST</Computer>
    <Security UserID="S-1-5-18"/>
  </System>
  <EventData/>
</Event>"#;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("missing_time.evtx");
        let err = write_evtx(xml, "Test/Channel", None, &path).unwrap_err();
        assert!(err.to_string().contains("no TimeCreated"));
    }

    #[test]
    fn test_write_evtx_malformed_timecreated_errors() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Test" Guid="{123}"/>
    <EventID>1</EventID>
    <TimeCreated SystemTime="not-a-timestamp"/>
    <EventRecordID>1</EventRecordID>
    <Channel>Test/Channel</Channel>
    <Computer>TEST</Computer>
    <Security UserID="S-1-5-18"/>
  </System>
  <EventData/>
</Event>"#;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("bad_time.evtx");
        let err = write_evtx(xml, "Test/Channel", None, &path).unwrap_err();
        assert!(err.to_string().contains("malformed SystemTime"));
    }

    /// A full circular channel overwrites its oldest records (#208): an id
    /// below the oldest one left is reported, one above it is not. The
    /// Application channel is readable without elevation.
    #[cfg(windows)]
    #[test]
    fn rolled_out_compares_with_the_oldest_record_of_the_channel() {
        let oldest = oldest_record_id("Application").expect("Application channel readable");
        assert!(oldest >= 1);
        // Ids far from `oldest`, so the log moving under the test changes nothing.
        let report = rolled_out("Application", &[0, u64::MAX]).expect("record 0 never exists");
        assert!(report.contains("1 of 2 record(s)"), "{report}");
        assert!(rolled_out("Application", &[u64::MAX]).is_none());
        assert!(oldest_record_id("sigmacatch-no-such-channel").is_none());
    }

    /// The real overwritten-record path (#208), against a live circular
    /// Security log whose oldest record is past 100 (a long-running host;
    /// needs read access to Security): a correlation sample is written from
    /// its XML, and so is a single record — neither waits for an export retry.
    /// Run on the Windows test VM with `--ignored`.
    #[cfg(windows)]
    #[test]
    #[ignore = "needs a full, circular Security log readable by the user"]
    fn overwritten_security_records_skip_the_export() {
        let oldest = oldest_record_id("Security").expect("Security channel readable");
        assert!(
            oldest > 100,
            "Security has not wrapped yet (oldest record {oldest})"
        );
        let tmp = tempfile::tempdir().unwrap();

        let started = std::time::Instant::now();
        let path = tmp.path().join("multi.evtx");
        let events = [99, 100].map(|record_id| EvtxEvent {
            xml: SAMPLE_XML,
            channel: "Security",
            record_id: Some(record_id),
        });
        write_evtx_events(&events, &path).unwrap();
        assert_eq!(exported_record_count(&path).unwrap(), 2);

        let single = tmp.path().join("single.evtx");
        write_evtx(SAMPLE_XML, "Security", Some(100), &single).unwrap();
        assert_eq!(exported_record_count(&single).unwrap(), 1);
        // No EvtExportLog retry backoff (2 + 5 + 10 s) on either path.
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }
}
