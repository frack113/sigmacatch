// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! RFC3164 syslog line reader (platform-neutral).
//!
//! Shared by the Linux syslog and Sysmon-tail collectors and by
//! `regressiondata-check`, so a replayed `.log` sample builds the same
//! [`Event`]s as the live capture did.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value};

use crate::types::Event;

/// A parsed syslog line: host, program tag and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyslogRecord {
    /// Optional emitting host.
    pub host: Option<String>,
    /// RFC3164 program tag.
    pub program: String,
    /// Log message body (everything after `program[pid]: `).
    pub message: String,
}

impl SyslogRecord {
    /// True for a Sysmon-for-Linux line: program tag `sysmon` and an `<Event>`
    /// XML body.
    pub fn is_sysmon(&self) -> bool {
        self.program.eq_ignore_ascii_case("sysmon") && self.message.starts_with("<Event>")
    }
}

static SYSLOG_RE: OnceLock<Regex> = OnceLock::new();

fn syslog_re() -> &'static Regex {
    SYSLOG_RE.get_or_init(|| {
        // Optional <PRI>, BSD timestamp (Mmm dd hh:mm:ss), host, program
        // (optionally `[pid]`), then `: ` and the message.
        Regex::new(
            r"(?s)^(?:<\d+>\s*)?(?:\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<program>[\w.\-]+)(?:\[\d+\])?:\s?(?P<msg>.*)$",
        )
        .expect("syslog regex compiles")
    })
}

/// Parse one RFC3164 line. `None` when the line does not match the BSD
/// format.
pub fn parse_line(line: &[u8]) -> Option<SyslogRecord> {
    let text = std::str::from_utf8(line).ok()?;
    let text = text.trim_end_matches(['\n', '\r', ' ']);
    if text.is_empty() {
        return None;
    }
    let caps = syslog_re().captures(text)?;
    Some(SyslogRecord {
        host: caps.name("host").map(|h| h.as_str().to_string()),
        program: caps
            .name("program")
            .expect("regex defines an unconditional 'program' group")
            .as_str()
            .to_string(),
        message: caps
            .name("msg")
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| text.to_string()),
    })
}

/// Map a syslog program tag to the Sigma linux service name (taxonomy
/// appendix). Unknown programs carry no mapping.
pub fn mapped_service(program: &str) -> Option<&'static str> {
    match program.to_lowercase().as_str() {
        "sshd" | "sshd-session" => Some("sshd"),
        "cron" | "crond" => Some("cron"),
        "vsftpd" | "proftpd" | "pure-ftpd" => Some("vsftpd"),
        "clamd" | "clamd.scan" | "clamonacc" | "freshclam" => Some("clamav"),
        "guacamole" | "guac" => Some("guacamole"),
        "sudo" => Some("sudo"),
        "syslog" | "rsyslogd" | "rsyslog" => Some("syslog"),
        _ => None,
    }
}

/// Sigma services a syslog source file imposes on programs without a mapping
/// (`auth` for the authpriv file, `cron` for the cron file).
pub const FALLBACK_SERVICES: &[&str] = &["auth", "cron"];

/// Build the [`Event`] for a plain syslog line: `{message, program, host?}`
/// plus `product: linux` and the service (program mapping, else
/// `fallback_service`, else the lowercased program).
pub fn syslog_event(raw: &[u8], record: &SyslogRecord, fallback_service: Option<&str>) -> Event {
    build_syslog_event(raw, record, fallback_service, false)
}

/// [`syslog_event`] for replay: the detection view plus the line (a dateless
/// RFC3164 line has its time reconstructed from it), without the raw JSON
/// copy only the regression writer needs.
fn replay_syslog_event(raw: &[u8], record: &SyslogRecord, fallback_service: Option<&str>) -> Event {
    build_syslog_event(raw, record, fallback_service, true)
}

fn build_syslog_event(
    raw: &[u8],
    record: &SyslogRecord,
    fallback_service: Option<&str>,
    replay: bool,
) -> Event {
    let mut root = Map::new();
    root.insert("message".into(), Value::String(record.message.clone()));
    root.insert("program".into(), Value::String(record.program.clone()));
    if let Some(host) = &record.host {
        root.insert("host".into(), Value::String(host.clone()));
    }
    let service = mapped_service(&record.program)
        .or(fallback_service)
        .map(str::to_string)
        .unwrap_or_else(|| record.program.to_lowercase());
    let json = Value::Object(root);
    let raw_json = if replay { Value::Null } else { json.clone() };
    Event::new_injected(raw_json, json, raw.to_vec(), "linux", Some(&service))
}

/// Build the [`Event`] for a Sysmon-for-Linux line (winevt XML body).
/// `None` when the XML cannot be parsed (truncated by the syslog daemon).
pub fn sysmon_event(raw: &[u8], record: &SyslogRecord) -> Option<Event> {
    build_sysmon_event(raw, record, false)
}

/// [`sysmon_event`] for replay: only the detection view and the line.
fn replay_sysmon_event(raw: &[u8], record: &SyslogRecord) -> Option<Event> {
    build_sysmon_event(raw, record, true)
}

fn build_sysmon_event(raw: &[u8], record: &SyslogRecord, replay: bool) -> Option<Event> {
    let json = if replay {
        crate::exchange::parse_winevt_xml(&record.message).ok()?
    } else {
        let (json_raw, json) = crate::exchange::parse_winevt_xml_both(&record.message).ok()?;
        return Some(Event::new_injected(
            json_raw,
            json,
            raw.to_vec(),
            "linux",
            None,
        ));
    };
    Some(Event::new_injected(
        Value::Null,
        json,
        raw.to_vec(),
        "linux",
        None,
    ))
}

/// Read a `.log` sample made of syslog lines, as the syslog and Sysmon-tail
/// collectors would have emitted them. `None` when the sample holds no line
/// or a non-empty line is not RFC3164 (an auditd sample, for instance).
pub fn parse_syslog_lines(raw: &[u8], fallback_service: Option<&str>) -> Option<Vec<Event>> {
    parse_syslog_lines_with(raw, fallback_service, false)
}

/// [`parse_syslog_lines`] building replay events (detection view plus the
/// line only).
pub fn parse_syslog_lines_replay(raw: &[u8], fallback_service: Option<&str>) -> Option<Vec<Event>> {
    parse_syslog_lines_with(raw, fallback_service, true)
}

fn parse_syslog_lines_with(
    raw: &[u8],
    fallback_service: Option<&str>,
    replay: bool,
) -> Option<Vec<Event>> {
    let mut events = Vec::new();
    for line in raw.split_inclusive(|b| *b == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let record = parse_line(line)?;
        if record.is_sysmon() {
            let event = if replay {
                replay_sysmon_event(line, &record)
            } else {
                sysmon_event(line, &record)
            };
            if let Some(event) = event {
                events.push(event);
            }
        } else if replay {
            events.push(replay_syslog_event(line, &record, fallback_service));
        } else {
            events.push(syslog_event(line, &record, fallback_service));
        }
    }
    (!events.is_empty()).then_some(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_lines_become_syslog_events() {
        let raw = b"May 11 14:23:33 host sshd[1]: Failed password for root\n\
                    May 11 14:23:34 host su[2]: session opened\n";
        let events = parse_syslog_lines(raw, Some("auth")).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_json["service"], "sshd");
        assert_eq!(events[1].event_json["service"], "auth");
        assert_eq!(
            events[0].event_raw.as_ref(),
            b"May 11 14:23:33 host sshd[1]: Failed password for root\n"
        );
    }

    #[test]
    fn sysmon_lines_become_winevt_events() {
        let raw = b"May 11 14:23:33 host sysmon: <Event><System><EventID>1</EventID>\
                    <Channel>Linux-Sysmon/Operational</Channel></System><EventData>\
                    <Data Name=\"Image\">/usr/bin/id</Data></EventData></Event>\n";
        let events = parse_syslog_lines(raw, None).unwrap();
        assert_eq!(events.len(), 1);
        assert!(events[0].event_json.get("Event").is_some());
    }

    #[test]
    fn auditd_samples_are_not_syslog() {
        let raw = b"type=EXECVE msg=audit(1717056137.482:90412): argc=1 a0=\"id\"\n";
        assert!(parse_syslog_lines(raw, None).is_none());
        assert!(parse_syslog_lines(b"\n", None).is_none());
    }

    /// Replay events keep the detection view and the dateless-line time
    /// reconstruction, without the raw JSON copy.
    #[test]
    fn replay_syslog_events_keep_view_and_time() {
        let raw = b"May 11 14:23:33 host sshd[1]: Failed password for root\n\
                    May 11 14:23:34 host sysmon: <Event><System><EventID>1</EventID>\
                    <Channel>Linux-Sysmon/Operational</Channel><TimeCreated SystemTime=\"2026-05-11T14:23:34Z\"/>\
                    </System></Event>\n";
        let full = parse_syslog_lines(raw, Some("auth")).unwrap();
        let replay = parse_syslog_lines_replay(raw, Some("auth")).unwrap();
        assert_eq!(full.len(), replay.len());
        let reference = 1_800_000_000;
        for (full, replay) in full.iter().zip(&replay) {
            assert_eq!(full.event_json, replay.event_json);
            assert_eq!(
                full.replay_event_time(reference),
                replay.replay_event_time(reference)
            );
            assert_eq!(*replay.event_json_raw, Value::Null);
        }
        assert_eq!(
            replay[0].event_raw.as_ref(),
            b"May 11 14:23:33 host sshd[1]: Failed password for root\n",
            "a dateless line keeps the line its time is read from"
        );
    }
}
