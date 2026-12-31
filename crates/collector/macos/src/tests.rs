// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

use super::*;
use serde_json::Value;

/// Stub resolver: the macOS collector never resolves channels.
struct NoChannels;

impl ChannelResolver for NoChannels {
    fn resolve_channels(&self, _custom_map: &HashMap<String, String>) -> Vec<String> {
        Vec::new()
    }
}

fn sample_exec() -> RawNotification {
    RawNotification {
        kind: Kind::Exec,
        timestamp: Some("2026-11-21T10:00:00.000000Z".to_string()),
        image: Some("/bin/zsh".to_string()),
        command_line: Some("zsh -c id".to_string()),
        parent_image: Some("/usr/bin/sshd".to_string()),
        process_id: Some(4242),
        parent_process_id: Some(4000),
        user: Some("frack113".to_string()),
        user_id: Some(501),
        ..RawNotification::default()
    }
}

#[test]
fn exec_maps_to_sigma_field_names() {
    let event = sample_exec().to_event();
    let json = &event.event_json;

    assert_eq!(json["product"], "macos");
    assert_eq!(json["category"], "process_creation");
    assert_eq!(json["Image"], "/bin/zsh");
    assert_eq!(json["CommandLine"], "zsh -c id");
    assert_eq!(json["ParentImage"], "/usr/bin/sshd");
    assert_eq!(json["ProcessId"], 4242);
    assert_eq!(json["ParentProcessId"], 4000);
    assert_eq!(json["User"], "frack113");
    assert_eq!(json["UserId"], 501);
    assert_eq!(json["Provider"], PROVIDER);
    assert_eq!(json["EventType"], "exec");

    // The raw view stays free of injected logsource fields.
    assert!(event.event_json_raw.get("product").is_none());
    assert!(event.event_json_raw.get("category").is_none());
    assert!(!event.event_raw.is_empty());
}

#[test]
fn file_event_maps_target_filename() {
    let raw = RawNotification {
        kind: Kind::Create,
        image: Some("/bin/mkdir".to_string()),
        target_filename: Some("/Library/StartupItems/evil.plist".to_string()),
        process_id: Some(7),
        ..RawNotification::default()
    };
    let event = raw.to_event();

    assert_eq!(event.event_json["category"], "file_event");
    assert_eq!(
        event.event_json["TargetFilename"],
        "/Library/StartupItems/evil.plist"
    );
    assert_eq!(event.event_json["Image"], "/bin/mkdir");
}

#[test]
fn rename_maps_source_and_target() {
    let raw = RawNotification {
        kind: Kind::Rename,
        source_filename: Some("/tmp/a".to_string()),
        target_filename: Some("/tmp/b".to_string()),
        ..RawNotification::default()
    };
    let event = raw.to_event();

    assert_eq!(event.event_json["category"], "file_rename");
    assert_eq!(event.event_json["SourceFilename"], "/tmp/a");
    assert_eq!(event.event_json["TargetFilename"], "/tmp/b");
}

#[test]
fn kinds_without_taxonomy_category_fail_open() {
    for kind in [Kind::Setuid, Kind::Sudo, Kind::Login] {
        let event = RawNotification::new(kind).to_event();
        assert!(
            event.event_json.get("category").is_none(),
            "{kind:?} must not inject a category"
        );
        assert_eq!(event.event_json["EventType"], kind.as_str());
    }
}

#[test]
fn kext_load_maps_driver_name() {
    let raw = RawNotification {
        kind: Kind::KextLoad,
        driver_name: Some("com.example.driver".to_string()),
        ..RawNotification::default()
    };
    let event = raw.to_event();

    assert_eq!(event.event_json["category"], "driver_load");
    assert_eq!(event.event_json["DriverName"], "com.example.driver");
}

#[test]
fn default_kinds_avoid_high_volume_file_events() {
    assert!(DEFAULT_KINDS.contains(&Kind::Exec));
    assert!(DEFAULT_KINDS.contains(&Kind::Create));
    assert!(!DEFAULT_KINDS.contains(&Kind::Open));
    assert!(!DEFAULT_KINDS.contains(&Kind::Write));
}

#[test]
fn collector_kind_contract() {
    let resolver = NoChannels;
    let collector = MacosEsCollector::new();

    assert_eq!(collector.name(), "macos-es");
    assert!(collector.mode().contains("Endpoint Security"));
    assert!(collector.channels(&resolver, &HashMap::new()).is_none());
    assert!(collector.live_capture());
    assert_eq!(collector.rule_product(), "macos");
    assert!(matches!(collector.regression_format(), DataFormat::Json));
}

#[test]
fn with_kinds_overrides_defaults() {
    let collector = MacosEsCollector::with_kinds(vec![Kind::Exec]);
    assert_eq!(collector.kinds, vec![Kind::Exec]);
    assert_eq!(collector.backend, Backend::Auto);
}

// ─── eslogger NDJSON parser ──────────────────────────────────────────────

/// Minimal `eslogger` `exec` document in the exact shape Apple's client
/// emits (see `eslogger exec`).
fn eslogger_exec() -> Value {
    serde_json::json!({
        "time": "2026-11-21T10:00:00.000000Z",
        "process": {
            "executable": { "path": "/usr/bin/sshd" },
            "audit_token": { "pid": 4242, "ruid": 0, "euid": 0 },
            "ppid": 4000
        },
        "event": {
            "exec": {
                "args": ["zsh", "-c", "id"],
                "target": {
                    "executable": { "path": "/bin/zsh" },
                    "audit_token": { "pid": 4242, "ruid": 501, "euid": 501 }
                }
            }
        }
    })
}

#[test]
fn eslogger_exec_maps_to_sigma_fields() {
    let raw = RawNotification::from_eslogger_json(&eslogger_exec()).expect("exec parses");
    assert_eq!(raw.kind, Kind::Exec);
    assert_eq!(raw.image.as_deref(), Some("/bin/zsh"));
    assert_eq!(raw.command_line.as_deref(), Some("zsh -c id"));
    assert_eq!(raw.parent_image.as_deref(), Some("/usr/bin/sshd"));
    assert_eq!(raw.process_id, Some(4242));
    // The process that ran execve keeps its pid: the parent is its ppid.
    assert_eq!(raw.parent_process_id, Some(4000));
    assert_ne!(raw.parent_process_id, raw.process_id);
    assert_eq!(raw.user_id, Some(501));
    assert_eq!(
        raw.timestamp.as_deref(),
        Some("2026-11-21T10:00:00.000000Z")
    );

    let event = raw.to_event();
    assert_eq!(event.event_json["product"], "macos");
    assert_eq!(event.event_json["category"], "process_creation");
    assert_eq!(event.event_json["Image"], "/bin/zsh");
    assert_eq!(event.event_json["CommandLine"], "zsh -c id");
    assert_eq!(event.event_json["ParentImage"], "/usr/bin/sshd");
}

#[test]
fn eslogger_create_existing_file() {
    let doc = serde_json::json!({
        "time": "2026-11-21T10:00:00.000000Z",
        "process": {
            "executable": { "path": "/bin/touch" },
            "audit_token": { "pid": 7, "ruid": 501, "euid": 501 },
            "ppid": 5
        },
        "event": {
            "create": {
                "destination_type": 0,
                "destination": {
                    "existing_file": { "path": "/tmp/a.txt" }
                }
            }
        }
    });
    let raw = RawNotification::from_eslogger_json(&doc).expect("create parses");
    assert_eq!(raw.kind, Kind::Create);
    assert_eq!(raw.image.as_deref(), Some("/bin/touch"));
    assert_eq!(raw.process_id, Some(7));
    assert_eq!(raw.parent_process_id, Some(5));
    assert_eq!(raw.target_filename.as_deref(), Some("/tmp/a.txt"));
}

#[test]
fn eslogger_rename_new_path() {
    let doc = serde_json::json!({
        "time": "2026-11-21T10:00:00.000000Z",
        "process": {
            "executable": { "path": "/bin/mv" },
            "audit_token": { "pid": 9, "ruid": 501, "euid": 501 },
            "ppid": 5
        },
        "event": {
            "rename": {
                "destination_type": 1,
                "source": { "path": "/tmp/a.txt" },
                "destination": {
                    "new_path": {
                        "dir": { "path": "/tmp" },
                        "filename": "b.txt"
                    }
                }
            }
        }
    });
    let raw = RawNotification::from_eslogger_json(&doc).expect("rename parses");
    assert_eq!(raw.kind, Kind::Rename);
    assert_eq!(raw.source_filename.as_deref(), Some("/tmp/a.txt"));
    assert_eq!(raw.target_filename.as_deref(), Some("/tmp/b.txt"));
}

#[test]
fn eslogger_unlink_maps_target() {
    let doc = serde_json::json!({
        "time": "2026-11-21T10:00:00.000000Z",
        "process": {
            "executable": { "path": "/bin/rm" },
            "audit_token": { "pid": 11, "ruid": 0, "euid": 0 },
            "ppid": 5
        },
        "event": {
            "unlink": {
                "target": { "path": "/tmp/b.txt" },
                "parent_dir": { "path": "/tmp" }
            }
        }
    });
    let raw = RawNotification::from_eslogger_json(&doc).expect("unlink parses");
    assert_eq!(raw.kind, Kind::Unlink);
    assert_eq!(raw.image.as_deref(), Some("/bin/rm"));
    assert_eq!(raw.process_id, Some(11));
    assert_eq!(raw.target_filename.as_deref(), Some("/tmp/b.txt"));
}

#[test]
fn eslogger_unknown_event_is_ignored() {
    let doc = serde_json::json!({
        "time": "2026-11-21T10:00:00.000000Z",
        "event": { "mmap": { "address": 0 } }
    });
    assert!(RawNotification::from_eslogger_json(&doc).is_none());
}

#[test]
fn eslogger_kind_names_match_eslogger() {
    assert_eq!(Kind::Exec.eslogger_name(), Some("exec"));
    assert_eq!(Kind::Create.eslogger_name(), Some("create"));
    assert_eq!(Kind::Rename.eslogger_name(), Some("rename"));
    assert_eq!(Kind::Unlink.eslogger_name(), Some("unlink"));
    assert_eq!(Kind::Setuid.eslogger_name(), Some("setuid"));
    assert_eq!(Kind::Sudo.eslogger_name(), Some("sudo"));
    assert_eq!(Kind::KextLoad.eslogger_name(), Some("kextload"));
    assert_eq!(Kind::Login.eslogger_name(), Some("login_login"));
}

#[test]
fn user_resolves_from_id_only_when_absent() {
    let mut raw = RawNotification::from_eslogger_json(&eslogger_exec()).expect("exec parses");
    raw.fill_user_from_id(|uid| Some(format!("user-{uid}")));
    assert_eq!(raw.user.as_deref(), Some("user-501"));
    assert_eq!(raw.to_event().event_json["User"], "user-501");

    raw.user = Some("explicit".to_string());
    raw.fill_user_from_id(|_| Some("overwritten".to_string()));
    assert_eq!(raw.user.as_deref(), Some("explicit"));
}
