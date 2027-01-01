// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Event-time extraction shared by the live runner and `regressiondata-check`.
//!
//! A correlation is only replayable if the replay sees the same event times as
//! the live capture. The correlation engine therefore never guesses a time
//! (rsigma's default `WallClock` fallback is useless for a replayed sample):
//! the caller supplies one value from [`Event::event_time`], or from
//! [`Event::event_time_or_fallback`] for sources whose line carries no readable
//! date (RFC3164 syslog).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

use crate::types::Event;

impl Event {
    /// Event timestamp in seconds since the Unix epoch, read from the event's
    /// own time field. `None` when the event carries no readable time.
    ///
    /// Recognised shapes, one per collector family:
    /// - `Event.System.TimeCreated.#attributes.SystemTime` (Winevt, EVTX, ETW,
    ///   Sysmon Linux, eBPF): RFC 3339;
    /// - `Event.EventData.UtcTime`, `EventData.UtcTime` or a top-level
    ///   `UtcTime` (Sysmon Linux, eBPF, macOS Endpoint Security):
    ///   `YYYY-MM-DD HH:MM:SS.mmm` (UTC) or RFC 3339;
    /// - `stamp.timestamp` (auditd): integer epoch milliseconds, or fractional
    ///   epoch seconds.
    pub fn event_time(&self) -> Option<i64> {
        explicit_event_time(&self.event_json_raw).or_else(|| explicit_event_time(&self.event_json))
    }

    /// Event timestamp, falling back to the reconstruction of a line that
    /// carries no readable date.
    ///
    /// Fallback C: an RFC3164 syslog line (`Mmm dd hh:mm:ss`) has no year and
    /// no time zone. Its year comes from `reference_secs` (the host clock
    /// live) and its offset from the host; the replay uses
    /// [`Self::replay_event_time`] instead.
    /// If the reconstructed time would be more than one day ahead of the
    /// reference, the previous year is used (the Dec 31 → Jan 1 rollover).
    ///
    /// The local offset is the one in force at `reference_secs`, so a run
    /// that crosses a daylight-saving change reads the lines on each side of
    /// it with the offset of their own time.
    ///
    /// When even that fails, the reference time itself is returned, so the
    /// engine always receives a timestamp.
    pub fn event_time_or_fallback(&self, reference_secs: i64) -> i64 {
        self.event_time_or_fallback_at(reference_secs, local_offset_at(reference_secs))
    }

    /// Replay variant of [`Self::event_time_or_fallback`]: a dateless line is
    /// read in UTC, whatever the replaying host's time zone, so a replay is
    /// reproducible on every machine. The capture refuses a sample whose
    /// outcome would depend on that choice (dateless lines mixed with timed
    /// events, captured on a host whose offset is not UTC).
    pub fn replay_event_time(&self, reference_secs: i64) -> i64 {
        self.event_time_or_fallback_at(reference_secs, UtcOffset::UTC)
    }

    fn event_time_or_fallback_at(&self, reference_secs: i64, offset: UtcOffset) -> i64 {
        self.event_time()
            .or_else(|| reconstruct_syslog_time_at(&self.event_raw, reference_secs, offset))
            .unwrap_or(reference_secs)
    }
}

impl crate::exchange::Alert {
    /// The alert's event time from its own time field (see
    /// [`Event::event_time`]); `None` for a dateless line.
    pub fn event_time(&self) -> Option<i64> {
        explicit_event_time(&self.event_json_raw).or_else(|| explicit_event_time(&self.event_json))
    }
}

/// Explicit time of one JSON view, if it has one.
fn explicit_event_time(json: &Value) -> Option<i64> {
    if let Some(system_time) = json
        .get("Event")
        .and_then(|e| e.get("System"))
        .and_then(|s| s.get("TimeCreated"))
        .and_then(|t| t.get("#attributes"))
        .and_then(|a| a.get("SystemTime"))
        .and_then(Value::as_str)
        && let Some(secs) = parse_time_str(system_time)
    {
        return Some(secs);
    }

    let utc_time = json
        .get("Event")
        .and_then(|e| e.get("EventData"))
        .and_then(|d| d.get("UtcTime"))
        .or_else(|| json.get("EventData").and_then(|d| d.get("UtcTime")))
        .or_else(|| json.get("UtcTime"));
    if let Some(s) = utc_time.and_then(Value::as_str)
        && let Some(secs) = parse_time_str(s)
    {
        return Some(secs);
    }

    // auditd structured raw view: `stamp.timestamp` is the
    // `linux-audit-parser` event id timestamp, integer epoch milliseconds
    // (both the auditd collector and the `.log` reader write it as is). A
    // fractional value is read as epoch seconds (`audit(1717056137.482:…)`).
    if let Some(stamp) = json.get("stamp").and_then(|s| s.get("timestamp")) {
        if let Some(millis) = stamp.as_i64() {
            return Some(millis.div_euclid(1000));
        }
        if let Some(secs) = stamp.as_f64() {
            return Some(secs.floor() as i64);
        }
        if let Some(secs) = stamp.as_str().and_then(|s| s.parse::<f64>().ok()) {
            return Some(secs.floor() as i64);
        }
    }

    None
}

/// Parse an RFC 3339 timestamp, or the `YYYY-MM-DD HH:MM:SS.mmm` UTC form the
/// Sysmon-Linux/eBPF/macOS collectors emit.
pub fn parse_time_str(value: &str) -> Option<i64> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = OffsetDateTime::parse(trimmed, &Rfc3339) {
        return Some(dt.unix_timestamp());
    }
    // `YYYY-MM-DD HH:MM:SS.mmm [UTC]` — space separator and/or explicit zone.
    let normalized = trimmed
        .strip_suffix(" UTC")
        .unwrap_or(trimmed)
        .replace(' ', "T");
    let candidate = if normalized.ends_with('Z') || has_offset(&normalized) {
        normalized
    } else {
        format!("{normalized}Z")
    };
    if let Ok(dt) = OffsetDateTime::parse(&candidate, &Rfc3339) {
        return Some(dt.unix_timestamp());
    }
    // Some providers emit more than nine fractional digits (Windows time is
    // 100 ns: 7 digits, but ETW can vary): truncate to nanoseconds.
    let truncated = truncate_fraction(&candidate);
    if truncated != candidate
        && let Ok(dt) = OffsetDateTime::parse(&truncated, &Rfc3339)
    {
        return Some(dt.unix_timestamp());
    }
    None
}

/// True when the string ends with a numeric UTC offset (`+HH:MM` / `-HH:MM`).
///
/// Operates on bytes: the value comes from untrusted event content, and
/// slicing `&str` at `len - 6` can land inside a multi-byte character.
fn has_offset(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 6 {
        return false;
    }
    let tail = &bytes[bytes.len() - 6..];
    matches!(tail[0], b'+' | b'-')
        && tail[1].is_ascii_digit()
        && tail[2].is_ascii_digit()
        && tail[3] == b':'
        && tail[4].is_ascii_digit()
        && tail[5].is_ascii_digit()
}

/// Truncate a fractional-second run longer than nine digits.
fn truncate_fraction(s: &str) -> String {
    let Some(dot) = s.find('.') else {
        return s.to_string();
    };
    let digits: usize = s[dot + 1..].bytes().take_while(u8::is_ascii_digit).count();
    if digits <= 9 {
        return s.to_string();
    }
    format!("{}{}", &s[..dot + 1 + 9], &s[dot + 1 + digits..])
}

/// Parse a `YYYY-MM-DD` date (the `info.yml` `date`) as Unix epoch seconds at
/// UTC midnight. `None` when the string is not a valid date.
pub fn parse_date_secs(value: &str) -> Option<i64> {
    let mut parts = value.trim().split('-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month: u8 = parts.next()?.parse().ok()?;
    let day: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let date = Date::from_calendar_date(year, Month::try_from(month).ok()?, day).ok()?;
    Some(date.midnight().assume_utc().unix_timestamp())
}

/// Reconstruct an RFC3164 syslog timestamp (`Mmm dd hh:mm:ss`) from the raw
/// line, using the year of `reference_secs` and the UTC `offset`.
///
/// Returns `None` when the line does not start with an RFC3164 timestamp.
fn reconstruct_syslog_time_at(raw: &[u8], reference_secs: i64, offset: UtcOffset) -> Option<i64> {
    let text = std::str::from_utf8(raw).ok()?;
    let text = text
        .trim_start()
        .strip_prefix('<')
        .and_then(|rest| rest.split_once('>'))
        .map_or(text.trim_start(), |(_, after)| after.trim_start());
    let head = text.get(..15)?;
    let bytes = head.as_bytes();
    // "Mmm dd hh:mm:ss": day may be space-padded.
    if bytes.len() != 15
        || bytes[3] != b' '
        || bytes[6] != b' '
        || bytes[9] != b':'
        || bytes[12] != b':'
    {
        return None;
    }
    let month = month_from_abbrev(&head[0..3])?;
    let day: u8 = head[4..6].trim().parse().ok()?;
    let hour: u8 = head[7..9].parse().ok()?;
    let minute: u8 = head[10..12].parse().ok()?;
    let second: u8 = head[13..15].parse().ok()?;

    let reference = OffsetDateTime::from_unix_timestamp(reference_secs).ok()?;
    let reference_local = reference.to_offset(offset);

    let build = |year: i32| -> Option<i64> {
        let date = Date::from_calendar_date(year, month, day).ok()?;
        let time = Time::from_hms(hour, minute, second).ok()?;
        let dt = PrimitiveDateTime::new(date, time).assume_offset(offset);
        Some(dt.unix_timestamp())
    };

    // A `Feb 29` line in a non-leap reference year can only be from the
    // previous year.
    let Some(current) = build(reference_local.year()) else {
        return build(reference_local.year() - 1);
    };
    // Rollover: a December line replayed in January belongs to the previous
    // year; anything more than one day in the future is read as year - 1.
    if current > reference_secs + 86_400 {
        build(reference_local.year() - 1)
    } else {
        Some(current)
    }
}

/// Seconds in the UTC hour an [`OffsetCache`] entry covers.
const SECS_PER_HOUR: i64 = 3_600;

/// The host's offset at an instant, in Unix seconds.
fn system_local_offset(unix_secs: i64) -> Option<UtcOffset> {
    let instant = OffsetDateTime::from_unix_timestamp(unix_secs).ok()?;
    UtcOffset::local_offset_at(instant).ok()
}

static LOCAL_OFFSET: OffsetCache<fn(i64) -> Option<UtcOffset>> =
    OffsetCache::new(system_local_offset);

/// Resolve the host's local UTC offset at start-up and warm the cache.
///
/// The lookup is repeated per event afterwards (see [`local_offset_at`]), so
/// the value returned here is the one in force now and nothing more: call it
/// from `main` to have an unavailable offset reported at start rather than
/// at the first dateless syslog line.
pub fn init_local_offset() -> UtcOffset {
    local_offset()
}

/// The host's local UTC offset at the current instant (see [`local_offset_at`]).
pub fn local_offset() -> UtcOffset {
    local_offset_at(OffsetDateTime::now_utc().unix_timestamp())
}

/// The host's local UTC offset in force at `unix_secs` (Unix seconds).
///
/// A daylight-saving change alters the offset mid-run, so a dateless RFC3164
/// syslog line is read with the offset of the reference instant it is
/// reconstructed against, never with one remembered from start-up. The
/// system lookup is memoised per UTC hour and only for an hour of constant
/// offset ([`OffsetCache`]). `UtcOffset::UTC` when the host cannot tell.
pub fn local_offset_at(unix_secs: i64) -> UtcOffset {
    LOCAL_OFFSET.at(unix_secs)
}

/// A UTC hour in which the lookup answered the same offset at both ends.
struct SteadyHour {
    /// First second of the hour.
    start_secs: i64,
    offset: UtcOffset,
}

/// Offset lookup of a time zone, memoised per UTC hour.
///
/// A host offset changes at a clock change (daylight saving), so an entry
/// never outlives the hour it was probed for. Within one hour the offset is
/// constant when the lookup agrees on both of its end seconds: a change
/// between two consecutive UTC hours is thus caught at the next hour, and an
/// hour that holds the change gives two different answers and is never
/// memoised — each instant of it is looked up on its own. This keeps the
/// hot path off the system lookup and stays exact at every whole second: a
/// zone changes its offset at most once within a UTC hour (the transitions of
/// a time zone are whole seconds apart by days at the least).
///
/// A failed lookup is not memoised either: the UTC fallback is returned and
/// warned about once, and the next instant asks the system again.
struct OffsetCache<P: Fn(i64) -> Option<UtcOffset>> {
    lookup: P,
    steady_hour: Mutex<Option<SteadyHour>>,
    warned: AtomicBool,
}

impl<P: Fn(i64) -> Option<UtcOffset>> OffsetCache<P> {
    const fn new(lookup: P) -> Self {
        Self {
            lookup,
            steady_hour: Mutex::new(None),
            warned: AtomicBool::new(false),
        }
    }

    /// The offset in force at `unix_secs`.
    fn at(&self, unix_secs: i64) -> UtcOffset {
        let hour = unix_secs.div_euclid(SECS_PER_HOUR) * SECS_PER_HOUR;
        if let Some(offset) = self.cached_offset(hour) {
            return offset;
        }
        let offset = self.lookup_or_utc(unix_secs);
        if let Some(last) = hour.checked_add(SECS_PER_HOUR - 1)
            && let Some(start) = (self.lookup)(hour)
            && let Some(end) = (self.lookup)(last)
            && start == end
            && let Ok(mut steady) = self.steady_hour.lock()
        {
            *steady = Some(SteadyHour {
                start_secs: hour,
                offset: start,
            });
        }
        offset
    }

    /// The memoised offset of `hour`, when it is the probed hour.
    fn cached_offset(&self, hour: i64) -> Option<UtcOffset> {
        let steady = self.steady_hour.lock().ok()?;
        steady
            .as_ref()
            .filter(|steady| steady.start_secs == hour)
            .map(|steady| steady.offset)
    }

    fn lookup_or_utc(&self, unix_secs: i64) -> UtcOffset {
        (self.lookup)(unix_secs).unwrap_or_else(|| self.utc_fallback())
    }

    fn utc_fallback(&self) -> UtcOffset {
        if !self.warned.swap(true, Ordering::Relaxed) {
            tracing::warn!("local UTC offset unavailable — dateless syslog lines are read as UTC");
        }
        UtcOffset::UTC
    }
}

fn month_from_abbrev(abbrev: &str) -> Option<Month> {
    Some(match abbrev {
        "Jan" => Month::January,
        "Feb" => Month::February,
        "Mar" => Month::March,
        "Apr" => Month::April,
        "May" => Month::May,
        "Jun" => Month::June,
        "Jul" => Month::July,
        "Aug" => Month::August,
        "Sep" => Month::September,
        "Oct" => Month::October,
        "Nov" => Month::November,
        "Dec" => Month::December,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn event(raw: Value, raw_bytes: Vec<u8>) -> Event {
        Event::new(raw.clone(), raw, raw_bytes)
    }

    #[test]
    fn winevt_system_time_created_is_read() {
        let raw = json!({
            "Event": {
                "System": {
                    "TimeCreated": { "#attributes": { "SystemTime": "2025-10-25T16:56:16.019794Z" } }
                }
            }
        });
        let e = event(raw, Vec::new());
        assert_eq!(e.event_time(), Some(1_761_411_376));
    }

    #[test]
    fn windows_seven_digit_fraction_is_accepted() {
        let raw = json!({
            "Event": {
                "System": {
                    "TimeCreated": { "#attributes": { "SystemTime": "2024-01-01T00:00:00.0000000Z" } }
                }
            }
        });
        let e = event(raw, Vec::new());
        assert_eq!(e.event_time(), Some(1_704_067_200));
    }

    #[test]
    fn ebpf_system_time_with_offset_is_read() {
        let raw = json!({
            "Event": {
                "System": {
                    "TimeCreated": { "#attributes": { "SystemTime": "2026-11-21T10:00:00+00:00" } }
                }
            }
        });
        assert_eq!(event(raw, Vec::new()).event_time(), Some(1_795_255_200));
    }

    #[test]
    fn utctime_space_form_is_read_as_utc() {
        let raw = json!({ "UtcTime": "2026-11-21 10:00:00.123" });
        assert_eq!(event(raw, Vec::new()).event_time(), Some(1_795_255_200));

        let nested = json!({ "Event": { "EventData": { "UtcTime": "2026-11-21 10:00:00.123" } } });
        assert_eq!(event(nested, Vec::new()).event_time(), Some(1_795_255_200));
    }

    #[test]
    fn macos_rfc3339_utctime_is_read() {
        let raw = json!({ "UtcTime": "2026-11-21T10:00:00.000000Z" });
        assert_eq!(event(raw, Vec::new()).event_time(), Some(1_795_255_200));
    }

    /// The auditd collector and `.log` reader write the parser's integer
    /// milliseconds.
    #[test]
    fn auditd_integer_stamp_is_milliseconds() {
        let (events, _) = crate::audit_reader::parse_auditd_lines(
            b"type=EXECVE msg=audit(1767225600.250:1): argc=1 a0=\"id\"\n",
        );
        assert_eq!(events[0].event_time(), Some(1_767_225_600));
    }

    #[test]
    fn auditd_stamp_timestamp_is_read() {
        let raw = json!({ "stamp": { "timestamp": 1717056137.482, "sequence": 90412 } });
        assert_eq!(event(raw, Vec::new()).event_time(), Some(1_717_056_137));
    }

    /// A raw RFC3164 line carries no year and no offset: the year and local
    /// offset come from the reference, and the result stays in the same
    /// second-of-day as the line.
    #[test]
    fn syslog_line_is_reconstructed_from_the_reference() {
        let raw_line = b"<134>Dec 19 10:30:16 host sshd[1]: hello\n".to_vec();
        let e = event(json!({ "program": "sshd" }), raw_line);
        assert_eq!(e.event_time(), None);

        let reference = OffsetDateTime::from_unix_timestamp(1_797_678_000).unwrap();
        let offset = local_offset_at(reference.unix_timestamp());
        let got = e.event_time_or_fallback(reference.unix_timestamp());
        let expected = PrimitiveDateTime::new(
            Date::from_calendar_date(reference.to_offset(offset).year(), Month::December, 19)
                .unwrap(),
            Time::from_hms(10, 30, 16).unwrap(),
        )
        .assume_offset(offset)
        .unix_timestamp();
        assert_eq!(got, expected);
    }

    /// A December line replayed in January belongs to the previous year.
    #[test]
    fn syslog_rollover_uses_the_previous_year() {
        let raw_line = b"Dec 31 23:59:59 host sshd[1]: hello\n".to_vec();
        let e = event(json!({}), raw_line);
        let reference = PrimitiveDateTime::new(
            Date::from_calendar_date(2027, Month::January, 2).unwrap(),
            Time::from_hms(0, 0, 0).unwrap(),
        )
        .assume_utc()
        .unix_timestamp();
        let offset = local_offset_at(reference);
        let jan_ref = PrimitiveDateTime::new(
            Date::from_calendar_date(2027, Month::January, 2).unwrap(),
            Time::from_hms(0, 0, 0).unwrap(),
        )
        .assume_offset(offset)
        .unix_timestamp();
        let got = e.event_time_or_fallback(jan_ref);
        let expected = PrimitiveDateTime::new(
            Date::from_calendar_date(2026, Month::December, 31).unwrap(),
            Time::from_hms(23, 59, 59).unwrap(),
        )
        .assume_offset(offset)
        .unix_timestamp();
        assert_eq!(got, expected);
    }

    /// `Feb 29` replayed in January of a non-leap year is from the previous
    /// (leap) year, not the reference fallback.
    #[test]
    fn syslog_feb_29_in_a_non_leap_reference_year_uses_the_previous_year() {
        let raw_line = b"Feb 29 12:00:00 host sshd[1]: hello\n".to_vec();
        let e = event(json!({}), raw_line);
        let reference = PrimitiveDateTime::new(
            Date::from_calendar_date(2029, Month::January, 10).unwrap(),
            Time::from_hms(0, 0, 0).unwrap(),
        )
        .assume_utc()
        .unix_timestamp();
        let offset = local_offset_at(reference);
        let expected = PrimitiveDateTime::new(
            Date::from_calendar_date(2028, Month::February, 29).unwrap(),
            Time::from_hms(12, 0, 0).unwrap(),
        )
        .assume_offset(offset)
        .unix_timestamp();
        assert_eq!(e.event_time_or_fallback(reference), expected);
    }

    #[test]
    fn date_parses_as_utc_midnight() {
        assert_eq!(parse_date_secs("2024-01-01"), Some(1_704_067_200));
        assert_eq!(parse_date_secs("2026-12-19"), Some(1_797_638_400));
        assert_eq!(parse_date_secs("not-a-date"), None);
        assert_eq!(parse_date_secs("2026-02-31"), None);
    }

    #[test]
    fn event_without_time_uses_the_reference() {
        let e = event(
            json!({ "message": "no timestamp here" }),
            b"no timestamp".to_vec(),
        );
        assert_eq!(e.event_time(), None);
        assert_eq!(e.event_time_or_fallback(1_700_000_000), 1_700_000_000);
    }

    #[test]
    fn non_time_strings_are_rejected() {
        assert_eq!(parse_time_str("not a date"), None);
        assert_eq!(parse_time_str(""), None);
    }

    /// The offset check must not slice inside a multi-byte character: event
    /// values are untrusted log content.
    #[test]
    fn non_ascii_timestamp_string_does_not_panic() {
        assert_eq!(parse_time_str("éaaaaa"), None);
        assert_eq!(parse_time_str("2026-11-21 10:00:00 éé"), None);
    }
    fn winter() -> UtcOffset {
        UtcOffset::from_hms(1, 0, 0).unwrap()
    }

    fn summer() -> UtcOffset {
        UtcOffset::from_hms(2, 0, 0).unwrap()
    }

    /// A zone on UTC+1 that moves to UTC+2 at `change_secs`, like a zone at
    /// a daylight-saving start; every lookup is counted in `lookups`.
    fn summer_time_zone(
        change_secs: i64,
        lookups: &'static AtomicUsize,
    ) -> impl Fn(i64) -> Option<UtcOffset> {
        move |secs| {
            lookups.fetch_add(1, Ordering::Relaxed);
            Some(if secs < change_secs {
                winter()
            } else {
                summer()
            })
        }
    }

    fn lookups(counter: &AtomicUsize) -> usize {
        counter.load(Ordering::Relaxed)
    }

    /// 2027-03-28 `hour`:`minute` UTC, in Unix seconds.
    fn that_day(hour: u8, minute: u8) -> i64 {
        PrimitiveDateTime::new(
            Date::from_calendar_date(2027, Month::March, 28).unwrap(),
            Time::from_hms(hour, minute, 0).unwrap(),
        )
        .assume_utc()
        .unix_timestamp()
    }

    /// A run that crosses a clock change reads each instant with the offset
    /// in force at that instant: an offset found before the change is not
    /// reused afterwards, and one found after it does not leak to the past.
    #[test]
    fn offset_follows_a_clock_change() {
        static LOOKUPS: AtomicUsize = AtomicUsize::new(0);
        let change = that_day(1, 0);
        let cache = OffsetCache::new(summer_time_zone(change, &LOOKUPS));
        // The reference of a live run is the wall clock: it only moves on.
        assert_eq!(cache.at(change - 3_600 * 20), winter());
        assert_eq!(cache.at(change - 60), winter());
        assert_eq!(cache.at(change - 1), winter());
        assert_eq!(cache.at(change), summer());
        assert_eq!(cache.at(change + 60), summer());
        assert_eq!(cache.at(change + 3_600 * 5), summer());
        // Four memoised hours cost three lookups each (the event's instant
        // and the two ends of its hour); the two repeats cost none.
        assert_eq!(lookups(&LOOKUPS), 4 * 3);
    }

    /// A change that falls inside a UTC hour (a zone on a half-hour offset
    /// changes at a half-hour UTC): the instants on each side of it, inside
    /// that hour, keep their own offset whichever order they come in.
    #[test]
    fn clock_change_inside_an_hour_is_not_memoised() {
        static LOOKUPS: AtomicUsize = AtomicUsize::new(0);
        let change = that_day(1, 30);
        let cache = OffsetCache::new(summer_time_zone(change, &LOOKUPS));
        assert_eq!(cache.at(change - 1), winter());
        assert_eq!(cache.at(change), summer());
        assert_eq!(cache.at(change - 1), winter());
        assert_eq!(cache.at(change + 1), summer());
        // The hour of the change gives two different answers at its ends:
        // nothing of it is memoised, so each of its instants costs three
        // lookups again.
        assert_eq!(lookups(&LOOKUPS), 4 * 3);
    }

    /// The system lookup runs for the end seconds of an hour, not for every
    /// event of that hour.
    #[test]
    fn steady_hour_is_looked_up_at_its_ends_only() {
        static LOOKUPS: AtomicUsize = AtomicUsize::new(0);
        let cache = OffsetCache::new(summer_time_zone(i64::MAX, &LOOKUPS));
        let hour = that_day(12, 0);
        for secs in (hour..hour + 3_600).step_by(7) {
            assert_eq!(cache.at(secs), winter());
        }
        // The first event's instant, then both ends of its hour; nothing more.
        assert_eq!(lookups(&LOOKUPS), 3);
    }

    /// An offset the host could not tell is not remembered: the fallback is
    /// UTC, and a later instant asks the system again.
    #[test]
    fn unavailable_offset_is_not_memoised() {
        static LOOKUPS: AtomicUsize = AtomicUsize::new(0);
        let zone = |secs: i64| {
            LOOKUPS.fetch_add(1, Ordering::Relaxed);
            (secs > 0).then(winter)
        };
        let cache = OffsetCache::new(zone);
        assert_eq!(cache.at(0), UtcOffset::UTC);
        assert_eq!(cache.at(0), UtcOffset::UTC);
        assert_eq!(cache.at(1), winter());
        // An hour whose first second has no offset is not memoised: the
        // second after is asked for again.
        assert_eq!(cache.at(2), winter());
        // Second 0 never has an offset, so no hour is memoised: every call
        // asks again (the event's instant, then the first second of the hour).
        assert_eq!(lookups(&LOOKUPS), 2 + 2 + 2 + 2);
    }

    /// The system lookup answers from a worker thread: the live runner
    /// resolves the offset per event, after its collector threads started.
    #[test]
    fn system_offset_is_resolved_after_threads_started() {
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let now = OffsetDateTime::now_utc().unix_timestamp();
                    assert!(system_local_offset(now).is_some());
                });
            }
        });
    }

    /// A syslog line read before a clock change and the same line read after
    /// it are placed with the offset of their own reference time.
    #[test]
    fn syslog_line_follows_the_offset_of_its_reference() {
        static LOOKUPS: AtomicUsize = AtomicUsize::new(0);
        let change = that_day(1, 0);
        let cache = OffsetCache::new(summer_time_zone(change, &LOOKUPS));
        // Local 04:30:16 on the day of the change.
        let e = event(json!({}), b"Mar 28 04:30:16 host sshd[1]: hello\n".to_vec());
        // An hour before the change the line is at 03:30:16 UTC (UTC+1); an
        // hour after it, at 02:30:16 UTC (UTC+2).
        let before = e.event_time_or_fallback_at(change - 3_600, cache.at(change - 3_600));
        let after = e.event_time_or_fallback_at(change + 3_600, cache.at(change + 3_600));
        assert_eq!(before, that_day(3, 30) + 16);
        assert_eq!(after, that_day(2, 30) + 16);
    }
}
