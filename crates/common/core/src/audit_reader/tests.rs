// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

use super::*;

const SYSCALL: &[u8] = b"type=SYSCALL msg=audit(1717056137.482:90412): arch=c000003e syscall=257 success=yes exit=3 ppid=20471 pid=20488 comm=\"cat\" exe=\"/usr/bin/cat\" key=\"identity\"\n";
const PATH: &[u8] =
    b"type=PATH msg=audit(1717056137.482:90412): item=1 name=\"/etc/shadow\" nametype=NORMAL\n";
const PATH_0: &[u8] =
    b"type=PATH msg=audit(1717056137.482:90412): item=0 name=\"/usr/bin/cat\" nametype=NORMAL\n";
const EXECVE: &[u8] =
    b"type=EXECVE msg=audit(1717056137.482:90412): argc=3 a0=\"cat\" a1=\"/etc/shadow\"\n";
const PROCTITLE: &[u8] =
    b"type=PROCTITLE msg=audit(1717056137.482:90412): proctitle=636174002F6574632F736861646F77\n";
const NODE: &[u8] = b"node=hostname type=SYSCALL msg=audit(1717056137.482:90412): arch=c000003e syscall=257 success=yes exit=3\n";
const NEXT: &[u8] = b"type=EXECVE msg=audit(1717056138.000:90413): argc=1 a0=\"id\"\n";

fn field<'a>(fields: &'a Map<String, JsonValue>, key: &str) -> Option<&'a str> {
    fields.get(key).and_then(JsonValue::as_str)
}

#[test]
fn syscall_fields_are_decoded() {
    let record = parse_line(SYSCALL).expect("SYSCALL must parse");
    assert_eq!(record.ty, "SYSCALL");
    assert_eq!(record.id.timestamp, 1717056137482);
    assert_eq!(record.id.sequence, 90412);
    for (key, value) in [
        ("arch", "0xc000003e"),
        ("syscall", "257"),
        ("success", "yes"),
        ("exit", "3"),
        ("pid", "20488"),
        ("ppid", "20471"),
        ("comm", "cat"),
        ("exe", "/usr/bin/cat"),
        ("key", "identity"),
    ] {
        assert_eq!(field(&record.fields, key), Some(value), "{key}");
    }
}

#[test]
fn records_of_one_event_share_its_id() {
    let path = parse_line(PATH).expect("PATH must parse");
    assert_eq!(path.ty, "PATH");
    assert_eq!(path.id, parse_line(SYSCALL).unwrap().id);
    assert_eq!(field(&path.fields, "item"), Some("1"));
    assert_eq!(field(&path.fields, "name"), Some("/etc/shadow"));
    assert_eq!(field(&path.fields, "nametype"), Some("NORMAL"));

    let execve = parse_line(EXECVE).expect("EXECVE must parse");
    assert_eq!(field(&execve.fields, "argc"), Some("3"));
    assert_eq!(field(&execve.fields, "a0"), Some("cat"));
    assert_eq!(field(&execve.fields, "a1"), Some("/etc/shadow"));
}

#[test]
fn proctitle_hex_is_decoded() {
    let record = parse_line(PROCTITLE).expect("PROCTITLE must parse");
    assert_eq!(
        field(&record.fields, "proctitle"),
        Some("cat\x00/etc/shadow")
    );
}

#[test]
fn node_prefix_is_kept() {
    let record = parse_line(NODE).expect("node-prefixed line must parse");
    assert_eq!(record.node.as_deref(), Some("hostname"));
    assert_eq!(field(&record.fields, "syscall"), Some("257"));
}

#[test]
fn malformed_lines_are_rejected() {
    assert!(parse_line(b"not an audit line").is_none());
    assert!(parse_line(b"").is_none());
}

#[test]
fn argument_keys_display_like_the_log() {
    let k = linux_audit_parser::Key::Arg(2, Some(0));
    assert_eq!(k.to_string(), "a2[0]");
    let k = linux_audit_parser::Key::ArgLen(0);
    assert_eq!(k.to_string(), "a0_len");
}

#[test]
fn detection_view_is_flat_with_its_logsource() {
    let (events, dropped) = parse_auditd_lines(SYSCALL);
    assert_eq!(dropped, 0);
    let json = &events[0].event_json;
    assert_eq!(json["type"], "SYSCALL");
    assert_eq!(json["comm"], "cat");
    assert_eq!(json["exe"], "/usr/bin/cat");
    assert_eq!(json["key"], "identity");
    assert_eq!(json["product"], "linux");
    assert_eq!(json["service"], "auditd");
    assert_eq!(json["provider"], "auditd");
}

#[test]
fn node_reaches_detection_and_raw_views() {
    let (events, _) = parse_auditd_lines(NODE);
    assert_eq!(events[0].event_json["node"], "hostname");
    assert_eq!(events[0].event_json_raw["node"], "hostname");
}

#[test]
fn raw_view_keeps_the_stamp_and_the_logged_values() {
    let (events, _) = parse_auditd_lines(&[PATH, PROCTITLE].concat());
    let raw = &events[0].event_json_raw;
    assert_eq!(raw["stamp"]["timestamp"], 1717056137482u64);
    assert_eq!(raw["stamp"]["sequence"], 90412);
    assert_eq!(raw["type"], "PATH");
    assert_eq!(raw["fields"]["name"], "\"/etc/shadow\"");
    assert_eq!(raw["fields"]["item"], "1");
    assert_eq!(raw["fields"]["nametype"], "NORMAL");
    assert_eq!(
        events[1].event_json_raw["fields"]["proctitle"],
        "636174002F6574632F736861646F77"
    );
}

/// Two records of the same type each keep their own line's fields.
#[test]
fn repeated_record_types_keep_their_own_fields() {
    let (events, _) = parse_auditd_lines(&[SYSCALL, PATH_0, PATH].concat());
    assert_eq!(events[1].event_json_raw["fields"]["item"], "0");
    assert_eq!(events[2].event_json_raw["fields"]["item"], "1");
    assert_eq!(
        events[2].event_json_raw["fields"]["name"],
        "\"/etc/shadow\""
    );
}

#[test]
fn every_record_carries_the_whole_audit_event() {
    let full = [SYSCALL, PATH, EXECVE].concat();
    let (events, dropped) = parse_auditd_lines(&[&full[..], NEXT].concat());
    assert_eq!(dropped, 0);
    assert_eq!(events.len(), 4);
    for event in &events[..3] {
        assert_eq!(*event.event_raw, full);
        let all = event.event_json_raw_all.as_ref().expect("group raws");
        let types: Vec<&str> = all.iter().filter_map(|r| r["type"].as_str()).collect();
        assert_eq!(types, ["SYSCALL", "PATH", "EXECVE"]);
    }
    assert_eq!(*events[3].event_raw, NEXT);
    assert_eq!(
        events[3].event_json_raw_all.as_ref().map(|all| all.len()),
        Some(1)
    );
}

#[test]
fn unparsable_lines_are_counted_and_leave_the_event_open() {
    let raw = [SYSCALL, b"garbage\n", b"\n", EXECVE].concat();
    let (events, dropped) = parse_auditd_lines(&raw);
    assert_eq!(dropped, 2);
    assert_eq!(events.len(), 2);
    assert_eq!(*events[0].event_raw, [SYSCALL, EXECVE].concat());
}

/// `linux-audit-parser` needs the line's newline: a sample always ends with
/// one, and a truncated last line is counted as dropped.
#[test]
fn a_last_line_without_newline_is_dropped() {
    let (events, dropped) = parse_auditd_lines(EXECVE.strip_suffix(b"\n").unwrap());
    assert_eq!((events.len(), dropped), (0, 1));
}

#[test]
fn grouper_flushes_on_a_new_id_and_clears_on_rotation() {
    let mut grouper = EventGrouper::new();
    assert!(grouper.push(SYSCALL).unwrap().is_empty());
    assert!(grouper.push(PATH).unwrap().is_empty());
    assert_eq!(grouper.push(NEXT).unwrap().len(), 2);
    assert!(matches!(grouper.push(b"garbage\n"), Err(UnparsableLine)));
    grouper.clear();
    assert!(grouper.flush().is_empty());
}

/// An AVC body has words without `=` before its first pair: the raw view
/// keeps them in the key, as the log has them.
#[test]
fn raw_keys_run_to_the_next_equals_sign() {
    let fields = raw_fields(
        b"type=AVC msg=audit(1717056137.482:1): avc:  denied  { read } for  pid=12 comm=\"x\"\n",
    );
    assert_eq!(
        field(&fields, "avc:  denied  { read } for  pid"),
        Some("12")
    );
    assert_eq!(field(&fields, "comm"), Some("\"x\""));
}

/// Replay events carry the same detection view and event time as the full
/// events, without the group's lines, raw field map or all-records list.
#[test]
fn replay_events_keep_detection_view_and_time() {
    let raw = [SYSCALL, PATH, EXECVE].concat();
    let (full, full_dropped) = parse_auditd_lines(&raw);
    let (replay, replay_dropped) = parse_auditd_lines_replay(&raw);
    assert_eq!(full_dropped, replay_dropped);
    assert_eq!(full.len(), replay.len());
    for (full, replay) in full.iter().zip(&replay) {
        assert_eq!(full.event_json, replay.event_json);
        assert_eq!(
            full.replay_event_time(0),
            replay.replay_event_time(0),
            "the kept stamp gives the same replay time"
        );
    }
    assert!(replay.iter().all(|event| event.event_raw.is_empty()));
    assert!(
        replay
            .iter()
            .all(|event| event.event_json_raw_all.is_none())
    );
    assert!(
        replay
            .iter()
            .all(|event| event.event_json_raw.get("stamp").is_some())
    );
}

/// The line of `fuzz/seeds/audit_reader/overflowing-event-id`: its id
/// cannot be multiplied by 1000 in a `u64`.
const OVERFLOWING_ID: &[u8] = b"type=EXECVE msg=audit(18446744073709551615.0:1): argc=0\n";

#[test]
fn an_oversized_event_id_is_rejected_without_panicking() {
    // Under overflow checks this call panicked inside the parser before the
    // id was checked in `parse_line`.
    assert!(parse_line(OVERFLOWING_ID).is_none());

    let raw = [SYSCALL, OVERFLOWING_ID, EXECVE].concat();
    let (events, dropped) = parse_auditd_lines(&raw);
    assert_eq!(dropped, 1, "the crafted line counts as unparsable");
    // The group before it stays open and is closed by the next id as usual.
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|event| {
        !event
            .event_raw
            .windows(OVERFLOWING_ID.len() - 1)
            .any(|w| w == &OVERFLOWING_ID[..OVERFLOWING_ID.len() - 1])
    }));
}

#[test]
fn an_event_id_outside_wall_clock_bounds_is_rejected() {
    let line = |time: &str| format!("type=EXECVE msg=audit({time}:1): argc=0\n");
    for time in [
        // One millisecond before 2000-01-01, and one before 2100-01-01.
        "946684799.999",
        "4102444800.000",
        "253402300799.999",
        "18446744073709551.615",
        // Not a number.
        "x.1",
        "1.",
        ".1",
    ] {
        assert!(
            parse_line(line(time).as_bytes()).is_none(),
            "{time} must be rejected"
        );
    }
    for time in ["946684800.000", "4102444799.999", "1717056137.482"] {
        assert!(
            parse_line(line(time).as_bytes()).is_some(),
            "{time} must parse"
        );
    }
    // The check reads the id of the header, not a look-alike in the body.
    let node_line = b"node=host type=SYSCALL msg=audit(18446744073709551615.0:1): a=b\n";
    assert!(parse_line(node_line).is_none());
}

#[test]
fn the_fuzz_seed_is_the_rejected_line() {
    let seed = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../fuzz/seeds/audit_reader/overflowing-event-id");
    assert_eq!(std::fs::read(&seed).unwrap(), OVERFLOWING_ID);
}
