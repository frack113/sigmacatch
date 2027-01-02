// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

use super::*;
use crate::ebpf_common::PATH_LEN;
use crate::ebpf_common::{
    ARG0_LEN, ARG1_LEN, ARG2_LEN, AT_FDCWD, DnsEvent, DnsResponseEvent, EVENT_DNS,
    EVENT_DNS_RESPONSE, EVENT_EXEC, EVENT_FILE_CHANGE, EVENT_FILE_TRUNCATE, EVENT_FORK, EVENT_NET,
    ExecEvent, ExitEvent, FileChangeEvent, FileTruncateEvent, ForkEvent, IMAGE_LEN, NetEvent,
    TRUNCATE_FTRUNCATE, TRUNCATE_TRUNCATE,
};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

const FAKE_PID: u32 = u32::MAX;

/// A truncate record as the probe fills it for a process of this test.
fn sample_truncate(syscall: u32, fd: i32, path: &str, dirfd: i32) -> FileTruncateEvent {
    let mut ev = FileTruncateEvent {
        kind: EVENT_FILE_TRUNCATE,
        pid: std::process::id(),
        uid: 0,
        gid: 0,
        syscall,
        fd,
        length: 0,
        result: 0,
        path: [0; PATH_LEN],
        dirfd,
        _pad0: 0,
        comm: [0; 16],
    };
    ev.path[..path.len()].copy_from_slice(path.as_bytes());
    ev
}

fn sample_exec(pid: u32) -> ExecEvent {
    let mut ev = ExecEvent {
        kind: EVENT_EXEC,
        pid,
        uid: 0,
        gid: 0,
        _pad0: 0,
        comm: *b"bash\0\0\0\0\0\0\0\0\0\0\0\0",
        image: [0; IMAGE_LEN],
        arg0: [0; ARG0_LEN],
        arg1: [0; ARG1_LEN],
        arg2: [0; ARG2_LEN],
        _pad1: 0,
    };
    ev.image[..12].copy_from_slice(b"/usr/bin/id\0");
    ev.arg0[..12].copy_from_slice(b"/usr/bin/id\0");
    ev
}

fn sample_net(family: u16, port_be: u16, addr: [u8; 16]) -> NetEvent {
    NetEvent {
        kind: EVENT_NET,
        pid: FAKE_PID,
        uid: 0,
        gid: 0,
        fd: -1,
        family,
        _pad0: 0,
        port_be,
        initiated: 1,
        _pad1: 0,
        _pad2: 0,
        addr,
        comm: *b"curl\0\0\0\0\0\0\0\0\0\0\0\0",
    }
}

#[test]
fn exec_event_emits_sysmon_linux_json() {
    let mut b = EventBuilder::new();
    let event = b.exec_event(&sample_exec(FAKE_PID));
    assert_eq!(event.event_json["product"], "linux");
    assert_eq!(event.event_json["service"], "sysmon");
    assert_eq!(event.event_json["category"], "process_creation");
    assert_eq!(event.event_json["Event"]["System"]["EventID"], 1);
    assert_eq!(
        event.event_json["Event"]["System"]["Channel"],
        "Linux-Sysmon/Operational"
    );
    assert_eq!(
        event.event_json["Event"]["EventData"]["Image"],
        "/usr/bin/id"
    );
    assert_eq!(
        event.event_json["Event"]["EventData"]["CommandLine"],
        "/usr/bin/id"
    );
    assert_eq!(
        event.event_json["Event"]["EventData"]["ProcessId"],
        FAKE_PID.to_string()
    );
    assert_eq!(event.event_json["Event"]["EventData"]["User"], "root");
    // Timestamp shape contract: SystemTime is RFC 3339 with a `+00:00`
    // offset (chrono's AutoSi `to_rfc3339()` shape), UtcTime is the fixed
    // `YYYY-MM-DD HH:MM:SS.mmm` Sysmon shape. The instant is "now", so pin
    // the shape, not the value.
    let system_time =
        event.event_json["Event"]["System"]["TimeCreated"]["#attributes"]["SystemTime"]
            .as_str()
            .expect("SystemTime");
    assert!(system_time.contains('T'), "got {system_time}");
    assert!(system_time.ends_with("+00:00"), "got {system_time}");
    let utc = event.event_json["Event"]["EventData"]["UtcTime"]
        .as_str()
        .expect("UtcTime");
    assert_eq!(utc.len(), 23, "got {utc}");
    assert_eq!(&utc[4..5], "-");
    assert_eq!(&utc[10..11], " ");
    assert_eq!(&utc[13..14], ":");
    assert_eq!(&utc[16..17], ":");
    assert_eq!(&utc[19..20], ".");
    let raw: serde_json::Value = serde_json::from_slice(&event.event_raw).unwrap();
    assert_eq!(raw["Event"]["EventData"]["Image"], "/usr/bin/id");
    assert_eq!(raw["Event"]["System"]["EventID"], 1);
}

#[test]
fn net_event_emits_sysmon_linux_json() {
    let mut b = EventBuilder::new();
    let _ = b.exec_event(&sample_exec(FAKE_PID));
    let addr = [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let event = b.net_event(&sample_net(2, 22u16.to_be(), addr));
    assert_eq!(event.event_json["product"], "linux");
    assert_eq!(event.event_json["service"], "sysmon");
    assert_eq!(event.event_json["category"], "network_connection");
    assert_eq!(event.event_json["Event"]["System"]["EventID"], 3);
    assert_eq!(
        event.event_json["Event"]["EventData"]["DestinationIp"],
        "127.0.0.1"
    );
    assert_eq!(
        event.event_json["Event"]["EventData"]["DestinationPort"],
        "22"
    );
    assert_eq!(event.event_json["Event"]["EventData"]["Protocol"], "tcp");
    assert_eq!(event.event_json["Event"]["EventData"]["Initiated"], "true");
}

#[test]
fn exec_event_falls_back_to_argv0_when_image_is_empty() {
    let mut ev = sample_exec(FAKE_PID);
    ev.image = [0; IMAGE_LEN];
    let mut b = EventBuilder::new();
    let event = b.exec_event(&ev);
    assert_eq!(
        event.event_json["Event"]["EventData"]["Image"],
        "/usr/bin/id"
    );
}

#[test]
fn fork_lineage_resolves_parent_and_is_cleaned_on_exit() {
    let mut b = EventBuilder::new();
    let parent_pid = FAKE_PID - 2;
    let child_pid = FAKE_PID - 1;
    let parent = b.exec_event(&sample_exec(parent_pid));
    assert_eq!(
        parent.event_json["Event"]["EventData"]["Image"],
        "/usr/bin/id"
    );

    b.fork_event(&ForkEvent {
        kind: EVENT_FORK,
        parent_tgid: parent_pid,
        child_pid,
        _pad0: 0,
    });
    assert_eq!(b.fork_parents.get(&child_pid), Some(&parent_pid));

    let child = b.exec_event(&sample_exec(child_pid));
    assert_eq!(
        child.event_json["Event"]["EventData"]["ParentProcessId"],
        parent_pid.to_string()
    );
    assert_eq!(
        child.event_json["Event"]["EventData"]["ParentImage"],
        "/usr/bin/id"
    );
    assert!(!b.fork_parents.contains_key(&child_pid));

    b.fork_event(&ForkEvent {
        kind: EVENT_FORK,
        parent_tgid: parent_pid,
        child_pid,
        _pad0: 0,
    });
    assert!(
        b.exit_event(&ExitEvent {
            kind: 2,
            pid: parent_pid,
            tid: child_pid,
            _pad0: 0,
        })
        .is_none()
    );
    assert!(!b.fork_parents.contains_key(&child_pid));
}

#[test]
fn fork_lineage_cache_is_bounded() {
    let mut b = EventBuilder::new();
    for pid in 0..(FORK_CACHE_CAP as u32 + 16) {
        b.fork_event(&ForkEvent {
            kind: EVENT_FORK,
            parent_tgid: 1,
            child_pid: pid,
            _pad0: 0,
        });
    }
    assert_eq!(b.fork_parents.len(), FORK_CACHE_CAP);
}

/// A write record of this test's process. `kept` is the path the probe kept
/// from the open of the descriptor, relative to `dirfd`; a descriptor that no
/// process holds open leaves no link in /proc.
fn sample_write(fd: i32, dirfd: i32, kept: &str) -> FileChangeEvent {
    let mut ev = FileChangeEvent {
        kind: EVENT_FILE_CHANGE,
        pid: std::process::id(),
        uid: 0,
        gid: 0,
        syscall: WRITE_WRITE,
        fd,
        dirfd,
        _pad0: 0,
        bytes_written: 1,
        path: [0; PATH_LEN],
        comm: [0; 16],
    };
    ev.path[..kept.len()].copy_from_slice(kept.as_bytes());
    ev
}

/// A descriptor number no process holds open.
const CLOSED_FD: i32 = i32::MAX;

fn target_filename(event: Option<Event>) -> Option<String> {
    event.and_then(|event| {
        event.event_json["Event"]["EventData"]["TargetFilename"]
            .as_str()
            .map(str::to_string)
    })
}

#[test]
fn file_change_event_keeps_regular_files_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("target");
    let file = fs::File::create(&path).unwrap();
    let mut b = EventBuilder::new();
    let event = b
        .file_change_event(&sample_write(file.as_raw_fd(), AT_FDCWD, ""))
        .expect("regular file write must be emitted");
    assert_eq!(
        event.event_json["Event"]["EventData"]["TargetFilename"],
        path.to_string_lossy().as_ref()
    );

    let (socket, _peer) = UnixStream::pair().unwrap();
    assert!(
        b.file_change_event(&sample_write(socket.as_raw_fd(), AT_FDCWD, ""))
            .is_none()
    );
}

#[test]
fn open_descriptor_decides_the_target_over_the_kept_path() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("old");
    let other = dir.path().join("other");
    fs::File::create(&old).unwrap();
    fs::File::create(&other).unwrap();
    let mut b = EventBuilder::new();

    // A descriptor the process still holds open is what the kernel says it
    // is: one recycled by dup2 onto a number that wrote a file before is not
    // reported with the path of that file.
    let (socket, _peer) = UnixStream::pair().unwrap();
    assert!(
        b.file_change_event(&sample_write(
            socket.as_raw_fd(),
            AT_FDCWD,
            old.to_str().unwrap()
        ))
        .is_none()
    );
    let file = fs::File::open(&other).unwrap();
    assert_eq!(
        target_filename(b.file_change_event(&sample_write(
            file.as_raw_fd(),
            AT_FDCWD,
            old.to_str().unwrap()
        ))),
        Some(
            fs::canonicalize(&other)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        )
    );
}

#[test]
fn kept_path_is_used_only_for_a_regular_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("target");
    fs::File::create(&file).unwrap();
    let mut b = EventBuilder::new();

    // A descriptor closed before the event is processed has no path in /proc
    // any more: the event is written only with the path the probe kept from
    // the open of the descriptor, and only when that path names a regular
    // file: the descriptor cannot be asked any more.
    assert_eq!(
        target_filename(b.file_change_event(&sample_write(
            CLOSED_FD,
            AT_FDCWD,
            file.to_str().unwrap()
        ))),
        Some(
            fs::canonicalize(&file)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        )
    );
    for kept in ["/dev/null", "/dev/stderr", dir.path().to_str().unwrap()] {
        assert!(
            b.file_change_event(&sample_write(CLOSED_FD, AT_FDCWD, kept))
                .is_none(),
            "kept path {kept} is not a regular file"
        );
    }
    assert!(
        b.file_change_event(&sample_write(CLOSED_FD, AT_FDCWD, ""))
            .is_none()
    );
    // A file written, closed and deleted before the event is processed leaves
    // nothing to check: the event is not written.
    let deleted = dir.path().join("deleted");
    fs::File::create(&deleted).unwrap();
    fs::remove_file(&deleted).unwrap();
    assert!(
        b.file_change_event(&sample_write(
            CLOSED_FD,
            AT_FDCWD,
            deleted.to_str().unwrap()
        ))
        .is_none()
    );
}

#[test]
fn relative_kept_path_resolves_against_its_directory_descriptor() {
    let dir = tempfile::tempdir().unwrap();
    let directory = fs::File::open(dir.path()).unwrap();
    fs::File::create(dir.path().join("target")).unwrap();
    let mut b = EventBuilder::new();

    assert_eq!(
        target_filename(b.file_change_event(&sample_write(
            CLOSED_FD,
            directory.as_raw_fd(),
            "target"
        ))),
        Some(
            fs::canonicalize(dir.path())
                .unwrap()
                .join("target")
                .to_string_lossy()
                .into_owned()
        )
    );
    // The working directory stands in for the directory descriptor the
    // open did not name. The test runs from the package directory.
    assert_eq!(
        target_filename(b.file_change_event(&sample_write(
            CLOSED_FD,
            AT_FDCWD,
            "src/ebpf_event/tests.rs"
        ))),
        Some(
            fs::canonicalize("src/ebpf_event/tests.rs")
                .unwrap()
                .to_string_lossy()
                .into_owned()
        )
    );
    // A path relative to a directory that cannot be read any more (the
    // process exited, or the descriptor was closed) is not resolved against
    // another directory: the event is not written with a guessed name.
    assert!(
        b.file_change_event(&sample_write(CLOSED_FD, CLOSED_FD, "target"))
            .is_none()
    );
    assert!(
        b.file_change_event(&sample_write(CLOSED_FD, directory.as_raw_fd(), "missing"))
            .is_none()
    );
}

#[test]
fn write_through_a_descriptor_received_from_dup2_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("target");
    let file = fs::File::create(&path).unwrap();
    let mut b = EventBuilder::new();

    // The shape of a shell redirection: the file is opened on one descriptor,
    // the descriptor is copied and the first one closed at once. The write
    // goes through the copy — the probe kept the path for it, and the link of
    // the copy in /proc names the file while the process holds it.
    let copy = file.try_clone().unwrap();
    drop(file);
    let event = b
        .file_change_event(&sample_write(copy.as_raw_fd(), AT_FDCWD, "target"))
        .expect("write through a copied descriptor must be emitted");
    assert_eq!(
        event.event_json["Event"]["EventData"]["TargetFilename"],
        path.to_string_lossy().as_ref()
    );
}

#[test]
fn write_through_a_copied_descriptor_resolves_against_the_remembered_cwd() {
    let dir = tempfile::tempdir().unwrap();
    fs::File::create(dir.path().join("target")).unwrap();
    let mut b = EventBuilder::new();

    // The test process forks the writer: the builder keeps the working
    // directory of the live parent, which the child inherits.
    b.fork_event(&ForkEvent {
        kind: EVENT_FORK,
        parent_tgid: std::process::id(),
        child_pid: FAKE_PID,
        _pad0: 0,
    });

    // The writer is gone and its descriptor closed when the event is read —
    // a shell command exits at once. The kept path is relative, as the
    // redirection gives it; it resolves against the remembered working
    // directory, not against another one.
    let kept = "Cargo.toml";
    let mut ev = FileChangeEvent {
        kind: EVENT_FILE_CHANGE,
        pid: FAKE_PID,
        uid: 0,
        gid: 0,
        syscall: WRITE_WRITE,
        fd: CLOSED_FD,
        dirfd: AT_FDCWD,
        _pad0: 0,
        bytes_written: 1,
        path: [0; PATH_LEN],
        comm: [0; 16],
    };
    ev.path[..kept.len()].copy_from_slice(kept.as_bytes());
    let event = b
        .file_change_event(&ev)
        .expect("relative kept path must resolve against the remembered cwd");
    assert_eq!(
        target_filename(Some(event)).as_deref(),
        Some(fs::canonicalize(kept).unwrap().to_string_lossy().as_ref())
    );

    // Without the remembered directory the relative path has no base left and
    // the event is not written with a guessed name.
    let mut b = EventBuilder::new();
    assert!(b.file_change_event(&ev).is_none());
}

#[test]
fn ftruncate_with_a_kept_relative_path_resolves_against_the_directory_descriptor() {
    let dir = tempfile::tempdir().unwrap();
    let directory = fs::File::open(dir.path()).unwrap();
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.path().join("passwd"))
        .unwrap();

    let mut b = EventBuilder::new();
    let event = b.file_truncate_event(&sample_truncate(
        TRUNCATE_FTRUNCATE,
        file.as_raw_fd(),
        "passwd",
        directory.as_raw_fd(),
    ));
    let data = &event.event_json["Event"]["EventData"];
    assert_eq!(data["Syscall"], "ftruncate");
    assert_eq!(
        data["TargetFilename"],
        fs::canonicalize(dir.path())
            .unwrap()
            .join("passwd")
            .to_string_lossy()
            .as_ref()
    );
}

#[test]
fn truncate_with_a_path_never_resolves_against_a_zero_descriptor() {
    let cwd = fs::canonicalize(".").unwrap();
    let mut b = EventBuilder::new();
    // A `truncate(path)` record carries the zero of the cleared record in
    // its descriptor field, which is a valid descriptor number: the path is
    // relative to the working directory, as the syscall has no descriptor.
    let event = b.file_truncate_event(&sample_truncate(TRUNCATE_TRUNCATE, -1, "passwd", 0));
    let data = &event.event_json["Event"]["EventData"];
    assert_eq!(data["Syscall"], "truncate");
    assert_eq!(
        data["TargetFilename"],
        cwd.join("passwd").to_string_lossy().as_ref()
    );

    let event = b.file_truncate_event(&sample_truncate(TRUNCATE_TRUNCATE, -1, "/etc/passwd", 0));
    assert_eq!(
        event.event_json["Event"]["EventData"]["TargetFilename"],
        "/etc/passwd"
    );
    // An `ftruncate` whose open the probe did not keep names the descriptor,
    // which is still open.
    let file = tempfile::tempfile().unwrap();
    let event = b.file_truncate_event(&sample_truncate(
        TRUNCATE_FTRUNCATE,
        file.as_raw_fd(),
        "",
        AT_FDCWD,
    ));
    let link = fs::read_link(format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        file.as_raw_fd()
    ))
    .unwrap()
    .to_string_lossy()
    .into_owned();
    assert_eq!(
        event.event_json["Event"]["EventData"]["TargetFilename"],
        link.as_str()
    );
}

#[test]
fn accepted_socket_without_sockaddr_resolves_both_endpoints() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let listen_port = listener.local_addr().unwrap().port();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let client_port = client.local_addr().unwrap().port();
    let (accepted, _) = listener.accept().unwrap();

    let mut b = EventBuilder::new();
    let event = b.net_event(&NetEvent {
        kind: EVENT_NET,
        pid: std::process::id(),
        uid: 0,
        gid: 0,
        fd: accepted.as_raw_fd(),
        family: 0,
        _pad0: 0,
        port_be: 0,
        initiated: 0,
        _pad1: 0,
        _pad2: 0,
        addr: [0; 16],
        comm: [0; 16],
    });
    assert_eq!(event.event_json["Event"]["EventData"]["Initiated"], "false");
    assert_eq!(
        event.event_json["Event"]["EventData"]["SourcePort"],
        client_port.to_string()
    );
    assert_eq!(
        event.event_json["Event"]["EventData"]["DestinationPort"],
        listen_port.to_string()
    );
}

#[test]
fn udp_connection_reports_udp_protocol_and_community_id() {
    let receiver = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let sender = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let target = receiver.local_addr().unwrap();
    sender.connect(target).unwrap();
    let source_port = sender.local_addr().unwrap().port();

    let mut b = EventBuilder::new();
    let event = b.net_event(&NetEvent {
        kind: EVENT_NET,
        pid: std::process::id(),
        uid: 0,
        gid: 0,
        fd: sender.as_raw_fd(),
        family: 2,
        _pad0: 0,
        port_be: target.port().to_be(),
        initiated: 1,
        _pad1: 0,
        _pad2: 0,
        addr: [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        comm: [0; 16],
    });
    let data = &event.event_json["Event"]["EventData"];
    assert_eq!(data["Protocol"], "udp");
    assert_eq!(data["NetworkType"], "ipv4");
    assert_eq!(data["SourcePort"], source_port.to_string());
    let expected = sigmacatch_sysmon_format::community_id(
        "127.0.0.1",
        source_port,
        "127.0.0.1",
        target.port(),
        "udp",
    )
    .expect("community id");
    assert_eq!(data["CommunityId"], expected.as_str());
}

#[test]
fn dns_query_event_reports_query_type() {
    let mut payload = [0u8; 256];
    payload[0] = 0x12;
    payload[1] = 0x34;
    payload[5] = 1; // QDCOUNT
    payload[12..17].copy_from_slice(b"\x03www\x00");
    payload[17..19].copy_from_slice(&28u16.to_be_bytes()); // AAAA
    payload[19..21].copy_from_slice(&1u16.to_be_bytes()); // IN

    let mut b = EventBuilder::new();
    let event = b
        .dns_event(&DnsEvent {
            kind: EVENT_DNS,
            pid: FAKE_PID,
            uid: 0,
            gid: 0,
            payload_len: 21,
            _pad0: 0,
            comm: [0; 16],
            payload,
        })
        .expect("valid DNS query");
    assert_eq!(event.event_json["Event"]["EventData"]["QueryName"], "www");
    assert_eq!(event.event_json["Event"]["EventData"]["QueryType"], "AAAA");
}

#[test]
fn dns_response_reports_rcode_in_query_status() {
    let mut payload = [0u8; 256];
    payload[2] = 0x81;
    payload[3] = 0x83; // response, NXDOMAIN (RCODE 3)
    payload[5] = 1; // QDCOUNT
    payload[12..17].copy_from_slice(b"\x03www\x00");
    payload[17..21].copy_from_slice(&[0, 1, 0, 1]);

    let mut b = EventBuilder::new();
    let event = b
        .dns_response_event(&DnsResponseEvent {
            kind: EVENT_DNS_RESPONSE,
            pid: FAKE_PID,
            uid: 0,
            gid: 0,
            payload_len: 21,
            fd: -1,
            source_port_be: 53u16.to_be(),
            source_valid: 1,
            _pad0: 0,
            _pad1: 0,
            comm: [0; 16],
            payload,
        })
        .expect("valid DNS response");
    assert_eq!(event.event_json["Event"]["EventData"]["QueryName"], "www");
    assert_eq!(event.event_json["Event"]["EventData"]["QueryStatus"], "3");
}

#[test]
fn dns_response_without_source_address_rejects_non_dns_socket() {
    let receiver = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let sender = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    sender.connect(receiver.local_addr().unwrap()).unwrap();

    let mut payload = [0u8; 256];
    payload[2] = 0x81;
    payload[3] = 0x80;
    payload[5] = 1;
    payload[12..17].copy_from_slice(b"\x03www\x00");
    payload[17..21].copy_from_slice(&[0, 1, 0, 1]);

    let mut b = EventBuilder::new();
    assert!(
        b.dns_response_event(&DnsResponseEvent {
            kind: EVENT_DNS_RESPONSE,
            pid: std::process::id(),
            uid: 0,
            gid: 0,
            payload_len: 21,
            fd: sender.as_raw_fd(),
            source_port_be: 0,
            source_valid: 0,
            _pad0: 0,
            _pad1: 0,
            comm: [0; 16],
            payload,
        })
        .is_none()
    );
}

#[test]
fn taxonomy_file_is_embedded_and_valid_json() {
    let v: serde_json::Value = serde_json::from_str(EBPF_TAXONOMY_JSON).unwrap();
    assert_eq!(v["version"], 1);
    assert!(v["events"]["process_creation"].is_object());
    assert_eq!(
        v["events"]["process_creation"]["sigma_category"],
        "process_creation"
    );
}
