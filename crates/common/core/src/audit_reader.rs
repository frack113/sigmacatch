// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Linux auditd events: the one builder shared by the live
//! `sigmacatch-input-auditd` collector and the regression replay.
//!
//! An audit event spans several log lines (records) sharing one
//! `msg=audit(timestamp:sequence)` id. [`EventGrouper`] collects consecutive
//! records of the same id and emits one [`Event`] per record, each carrying:
//! - `event_json`: the flat detection view `{type, node?, fields…}` with the
//!   `linux`/`auditd` logsource injected;
//! - `event_json_raw`: `{stamp, type, node?, fields}` with the field values
//!   exactly as logged (hex and quotes preserved);
//! - `event_raw`: every line of the audit event, as the `.log` sample stores
//!   it;
//! - `event_json_raw_all`: the `event_json_raw` of every record of the event.

use std::ops::Range;
use std::sync::Arc;

use linux_audit_parser::{EventID, Parser};
use serde_json::{Map, Value as JsonValue};

use crate::types::Event;

/// A parsed audit record: one line of the audit log.
pub struct Record {
    /// Audit event identifier (timestamp ms + sequence).
    pub id: EventID,
    /// Optional `node=` name.
    pub node: Option<String>,
    /// `type=` value (SYSCALL, EXECVE, PATH, PROCTITLE, …).
    pub ty: String,
    /// Parsed key/value fields, decoded by the parser (hex strings decoded).
    pub fields: Map<String, JsonValue>,
}

/// Audit event ids are Unix epoch milliseconds. Outside these bounds an id
/// is not a wall-clock time: the kernel stamps records with the wall clock.
const EARLIEST_EVENT_TIME_MS: u64 = 946_684_800_000;
/// One millisecond short of 2100-01-01T00:00:00Z.
const LATEST_EVENT_TIME_MS: u64 = 4_102_444_799_999;

/// Parse a single audit log line into a [`Record`].
///
/// A line whose audit id is not a wall-clock time is rejected, like an
/// unparsable one. The check runs before the parser: `linux-audit-parser`
/// multiplies the seconds of the id by 1000 unchecked, so an oversized id
/// panics there under overflow checks and wraps to a wrong time without them.
pub fn parse_line(line: &[u8]) -> Option<Record> {
    header_event_time(line)?;
    let parser = Parser {
        enriched: true,
        split_msg: false,
    };
    let message = parser.parse(line).ok()?;
    if !(EARLIEST_EVENT_TIME_MS..=LATEST_EVENT_TIME_MS).contains(&message.id.timestamp) {
        return None;
    }
    let mut fields = Map::new();
    for (key, value) in &message.body {
        if let Some(json) = value_to_json(value) {
            fields.insert(key.to_string(), json);
        }
    }
    Some(Record {
        id: message.id,
        node: message
            .node
            .map(|node| String::from_utf8_lossy(&node).into_owned()),
        ty: message.ty.to_string(),
        fields,
    })
}

/// A line the audit parser rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnparsableLine;

/// The event time of the audit id in the header of `line`, when that id is a
/// wall-clock time.
///
/// The header is `[node=<name> ]type=<type> msg=audit(<seconds>.<milliseconds>:<sequence>)`;
/// the id is the token after the type, the one the parser reads.
fn header_event_time(line: &[u8]) -> Option<u64> {
    let mut tokens = line.split(|&b| b == b' ');
    let first = tokens.next()?;
    let type_token = if first.starts_with(b"node=") {
        tokens.next()?
    } else {
        first
    };
    if !type_token.starts_with(b"type=") {
        return None;
    }
    let id = tokens.next()?.strip_prefix(b"msg=audit(")?;
    let dot = id.iter().position(|&b| b == b'.')?;
    let colon = dot + 1 + id[dot + 1..].iter().position(|&b| b == b':')?;
    let seconds = decimal(&id[..dot])?;
    let milliseconds = decimal(&id[dot + 1..colon])?;
    let time = seconds.checked_mul(1000)?.checked_add(milliseconds)?;
    (EARLIEST_EVENT_TIME_MS..=LATEST_EVENT_TIME_MS)
        .contains(&time)
        .then_some(time)
}

/// The value of `digits` when they are all decimal and fit a `u64`.
fn decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    digits.iter().try_fold(0u64, |value, digit| {
        value.checked_mul(10)?.checked_add((digit - b'0').into())
    })
}

/// Groups consecutive records of one audit event and builds their events.
#[derive(Default)]
pub struct EventGrouper {
    /// The lines of the current audit event.
    lines: Vec<u8>,
    /// Each record of the current event with its line's span in `lines`.
    records: Vec<(Record, Range<usize>)>,
    /// Which views [`Self::flush`] builds into each event.
    view: EventView,
}

/// Which views of each record [`EventGrouper::flush`] builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum EventView {
    /// Every view the regression writer stores: `event_raw`,
    /// `event_json_raw` and `event_json_raw_all`.
    #[default]
    Full,
    /// Only the detection view, plus the minimal `{stamp}` raw view the event
    /// time is read from — no group lines, no raw field map and no
    /// all-records list.
    DetectionOnly,
}

impl EventGrouper {
    /// An empty grouper, with no audit event open.
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty grouper that builds detection-only events: what a replay
    /// tool reads, without the views only the regression writer stores.
    pub fn replay() -> Self {
        Self {
            view: EventView::DetectionOnly,
            ..Self::default()
        }
    }

    /// Add one log line (newline included). A record of a new audit event
    /// first flushes the previous one, whose events are returned. An
    /// unparsable line is skipped and leaves the current event open.
    pub fn push(&mut self, line: &[u8]) -> Result<Vec<Event>, UnparsableLine> {
        let record = parse_line(line).ok_or(UnparsableLine)?;
        let events = match self.records.first() {
            Some((first, _)) if first.id != record.id => self.flush(),
            _ => Vec::new(),
        };
        if self.view == EventView::Full {
            let start = self.lines.len();
            self.lines.extend_from_slice(line);
            self.records.push((record, start..self.lines.len()));
        } else {
            // A replay event never carries the group's lines: no buffer, no
            // copy, no span to keep.
            self.records.push((record, 0..0));
        }
        Ok(events)
    }

    /// Close the current audit event: one event per record, each carrying
    /// every line of the audit event.
    pub fn flush(&mut self) -> Vec<Event> {
        let lines = std::mem::take(&mut self.lines);
        let records = std::mem::take(&mut self.records);
        if records.is_empty() {
            return Vec::new();
        }
        if self.view == EventView::DetectionOnly {
            return records
                .iter()
                .map(|(record, _)| {
                    // The detection view carries no timestamp; its event time
                    // is read from the raw view's `stamp`, kept here alone.
                    let stamp = serde_json::json!({
                        "stamp": {
                            "timestamp": record.id.timestamp,
                            "sequence": record.id.sequence,
                        }
                    });
                    Event::new_injected(
                        stamp,
                        detection_view(record),
                        Vec::new(),
                        "linux",
                        Some("auditd"),
                    )
                })
                .collect();
        }
        let json_raws: Vec<JsonValue> = records
            .iter()
            .map(|(record, span)| record_json_raw(record, &lines[span.clone()]))
            .collect();
        // Shared by every event of the group instead of deep-cloned.
        let all_json_raw = Arc::new(json_raws.clone());
        records
            .iter()
            .zip(json_raws)
            .map(|((record, _), json_raw)| {
                let mut event = Event::new_injected(
                    json_raw,
                    detection_view(record),
                    lines.clone(),
                    "linux",
                    Some("auditd"),
                );
                event.event_json_raw_all = Some(Arc::clone(&all_json_raw));
                event
            })
            .collect()
    }

    /// Drop the current audit event (log rotation).
    pub fn clear(&mut self) {
        self.lines.clear();
        self.records.clear();
    }
}

/// Parse raw auditd lines and return their events plus the count of
/// unparsable lines, grouped exactly like the live collector groups them.
pub fn parse_auditd_lines(raw: &[u8]) -> (Vec<Event>, usize) {
    parse_auditd_lines_with(raw, EventGrouper::new())
}

/// [`parse_auditd_lines`] building detection-only events: only the detection
/// view and the `{stamp}` event time, without the group's lines, the raw field
/// map or the all-records list. For replay tools.
pub fn parse_auditd_lines_replay(raw: &[u8]) -> (Vec<Event>, usize) {
    parse_auditd_lines_with(raw, EventGrouper::replay())
}

fn parse_auditd_lines_with(raw: &[u8], mut grouper: EventGrouper) -> (Vec<Event>, usize) {
    let mut events = Vec::new();
    let mut dropped = 0usize;
    for line in raw.split_inclusive(|&b| b == b'\n') {
        match grouper.push(line) {
            Ok(flushed) => events.extend(flushed),
            Err(UnparsableLine) => dropped += 1,
        }
    }
    events.extend(grouper.flush());
    (events, dropped)
}

/// `{stamp, type, node?, fields}`, with the fields as logged on `line`.
fn record_json_raw(record: &Record, line: &[u8]) -> JsonValue {
    let mut root = Map::new();
    root.insert(
        "stamp".into(),
        serde_json::json!({
            "timestamp": record.id.timestamp,
            "sequence": record.id.sequence,
        }),
    );
    root.insert("type".into(), JsonValue::String(record.ty.clone()));
    if let Some(node) = &record.node {
        root.insert("node".into(), JsonValue::String(node.clone()));
    }
    root.insert("fields".into(), JsonValue::Object(raw_fields(line)));
    JsonValue::Object(root)
}

/// The flat detection view `{type, node?, fields…, provider}`; the logsource
/// fields are injected by the caller.
fn detection_view(record: &Record) -> JsonValue {
    let mut flat = Map::new();
    flat.insert("type".into(), JsonValue::String(record.ty.clone()));
    if let Some(node) = &record.node {
        flat.insert("node".into(), JsonValue::String(node.clone()));
    }
    flat.extend(record.fields.clone());
    flat.insert("provider".into(), JsonValue::String("auditd".into()));
    JsonValue::Object(flat)
}

/// The `key=value` fields of one audit line exactly as logged: the parser
/// decodes hex strings and strips quotes, and the regression data keeps
/// neither change.
fn raw_fields(line: &[u8]) -> Map<String, JsonValue> {
    let mut fields = Map::new();
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    // The body follows `msg=audit(ts:seq): `; the id itself contains a
    // colon, so look for the closing `):`.
    let Some(body_start) = line.windows(2).position(|w| w == b"):") else {
        return fields;
    };
    let Some(body) = line[body_start + 2..].strip_prefix(b" ") else {
        return fields;
    };
    // A key runs to the next `=` (spaces included, as in `avc:  denied …
    // for pid=`), a value to the next space.
    let mut i = 0;
    while i < body.len() {
        while body.get(i) == Some(&b' ') {
            i += 1;
        }
        let key_start = i;
        while i < body.len() && body[i] != b'=' {
            i += 1;
        }
        if i + 1 >= body.len() {
            break;
        }
        let key = String::from_utf8_lossy(&body[key_start..i]).into_owned();
        i += 1;
        let value_start = i;
        while i < body.len() && body[i] != b' ' {
            i += 1;
        }
        let value = String::from_utf8_lossy(&body[value_start..i]).into_owned();
        fields.insert(key, JsonValue::String(value));
    }
    fields
}

/// Convert a `linux-audit-parser` value into a JSON value, skipping types that
/// cannot be represented usefully.
fn value_to_json(value: &linux_audit_parser::Value<'_>) -> Option<JsonValue> {
    use linux_audit_parser::Value as AuditValue;
    match value {
        AuditValue::Empty => Some(JsonValue::String(String::new())),
        AuditValue::Str(bytes, _) => Some(JsonValue::String(
            String::from_utf8_lossy(bytes).into_owned(),
        )),
        AuditValue::Owned(bytes) => Some(JsonValue::String(
            String::from_utf8_lossy(bytes.as_slice()).into_owned(),
        )),
        AuditValue::Number(n) => Some(JsonValue::String(n.to_string())),
        AuditValue::List(items) | AuditValue::StringifiedList(items) => {
            let arr: Vec<JsonValue> = items.iter().filter_map(value_to_json).collect();
            if arr.is_empty() {
                None
            } else {
                Some(JsonValue::Array(arr))
            }
        }
        AuditValue::Map(pairs) => {
            let mut map = Map::new();
            for (k, v) in pairs {
                if let Some(json) = value_to_json(v) {
                    map.insert(k.to_string(), json);
                }
            }
            if map.is_empty() {
                None
            } else {
                Some(JsonValue::Object(map))
            }
        }
        AuditValue::Literal(s) => Some(JsonValue::String((*s).to_string())),
        AuditValue::Segments(_) | AuditValue::Skipped(_) => None,
    }
}

#[cfg(test)]
mod tests;
