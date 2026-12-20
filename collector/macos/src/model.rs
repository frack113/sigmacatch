// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! The platform-independent notification model: kinds, backends, and one notification as owned data and as a Sigma event.

use super::PROVIDER;
use serde_json::{Map, Value};
use sigmacatch_core::types::Event;

/// Kind of Endpoint Security notification this collector understands.
///
/// The kind drives the emitted `EventType`, and (when it exists in the Sigma
/// taxonomy) the `category` used for rule pruning. Kinds without a matching
/// category stay category-less so the engine fails open instead of pruning
/// rules that might match them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Kind {
    /// `ES_EVENT_TYPE_NOTIFY_EXEC` — process execution.
    #[default]
    Exec,
    /// `ES_EVENT_TYPE_NOTIFY_CREATE` — file or directory creation.
    Create,
    /// `ES_EVENT_TYPE_NOTIFY_OPEN` — file open.
    Open,
    /// `ES_EVENT_TYPE_NOTIFY_WRITE` — file write.
    Write,
    /// `ES_EVENT_TYPE_NOTIFY_RENAME` — file rename.
    Rename,
    /// `ES_EVENT_TYPE_NOTIFY_UNLINK` — file deletion.
    Unlink,
    /// `ES_EVENT_TYPE_NOTIFY_SETUID` — privilege change.
    Setuid,
    /// `ES_EVENT_TYPE_NOTIFY_SUDO` — `sudo` invocation (macOS 13+).
    Sudo,
    /// `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` — kernel extension load.
    KextLoad,
    /// `ES_EVENT_TYPE_NOTIFY_LOGIN_LOGIN` — console login (macOS 13+).
    Login,
}

impl Kind {
    /// Stable `EventType` string written to the event JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Create => "create",
            Self::Open => "open",
            Self::Write => "write",
            Self::Rename => "rename",
            Self::Unlink => "unlink",
            Self::Setuid => "setuid",
            Self::Sudo => "sudo",
            Self::KextLoad => "kextload",
            Self::Login => "login",
        }
    }

    /// `eslogger` short name for this kind, when the backend is `eslogger`.
    ///
    /// `eslogger` takes event types by lowercase short name
    /// (`exec`, `create`, …); `login_login` is the console-login name.
    pub fn eslogger_name(self) -> Option<&'static str> {
        match self {
            Self::Exec => Some("exec"),
            Self::Create => Some("create"),
            Self::Open => Some("open"),
            Self::Write => Some("write"),
            Self::Rename => Some("rename"),
            Self::Unlink => Some("unlink"),
            Self::Setuid => Some("setuid"),
            Self::Sudo => Some("sudo"),
            Self::KextLoad => Some("kextload"),
            Self::Login => Some("login_login"),
        }
    }

    /// Sigma `category` for this notification, when the taxonomy has one.
    pub fn category(self) -> Option<&'static str> {
        match self {
            Self::Exec => Some("process_creation"),
            Self::Create | Self::Open | Self::Write | Self::Unlink => Some("file_event"),
            Self::Rename => Some("file_rename"),
            Self::KextLoad => Some("driver_load"),
            Self::Setuid | Self::Sudo | Self::Login => None,
        }
    }
}

/// Kinds subscribed to by default.
///
/// `Open` and `Write` are intentionally absent: on a live macOS system they
/// fire thousands of times per second and would drown the runner channel. They
/// remain available through [`MacosEsCollector::with_kinds`] for targeted
/// captures.
pub const DEFAULT_KINDS: &[Kind] = &[
    Kind::Exec,
    Kind::Create,
    Kind::Rename,
    Kind::Unlink,
    Kind::Setuid,
    Kind::Sudo,
    Kind::KextLoad,
    Kind::Login,
];

/// Which Endpoint Security source the collector uses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Backend {
    /// sigmacatch's own `endpoint-sec` client (requires the Apple-granted
    /// entitlement on the binary).
    Native,
    /// Apple's first-party `eslogger` ES client (`/usr/bin/eslogger`), which
    /// is itself entitled and needs no entitlement on sigmacatch.
    Eslogger,
    /// Try [`Backend::Native`] first and fall back to [`Backend::Eslogger`]
    /// when the native client is not entitled.
    #[default]
    Auto,
}

/// Owned snapshot of one Endpoint Security notification.
///
/// Built by the macOS-only ES layer and converted into an [`Event`] here, so
/// the field mapping is testable on any platform.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawNotification {
    /// Notification kind (drives `EventType` and `category`).
    pub kind: Kind,
    /// Event time, RFC 3339 UTC.
    pub timestamp: Option<String>,
    /// Executable image of the process that acted (`Image`).
    pub image: Option<String>,
    /// Arguments of the executed process (`CommandLine`).
    pub command_line: Option<String>,
    /// Pre-exec image of the process that called `execve` (`ParentImage`).
    pub parent_image: Option<String>,
    /// Acting process id (`ProcessId`).
    pub process_id: Option<i32>,
    /// Parent process id (`ParentProcessId`).
    pub parent_process_id: Option<i32>,
    /// Resolved account name of the acting process (`User`).
    pub user: Option<String>,
    /// Numeric account id of the acting process (`UserId`).
    pub user_id: Option<u32>,
    /// File path created/opened/written/deleted (`TargetFilename`).
    pub target_filename: Option<String>,
    /// Source path of a rename (`SourceFilename`).
    pub source_filename: Option<String>,
    /// Kernel extension identifier (`DriverName`).
    pub driver_name: Option<String>,
}

impl RawNotification {
    /// Start an empty notification of the given kind.
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            ..Self::default()
        }
    }

    /// Build a notification from one `eslogger` NDJSON document.
    ///
    /// `eslogger` (Apple's Endpoint Security client) emits one JSON object per
    /// notification. The shape mirrors the ES C structures: `process` is the
    /// acting (pre-exec) process and `event` carries the typed payload. This
    /// parser is pure and platform-independent so the field mapping is
    /// testable on any host.
    pub fn from_eslogger_json(doc: &Value) -> Option<Self> {
        let (kind, typed) = match doc.get("event")?.as_object()? {
            obj if obj.contains_key("exec") => (Kind::Exec, &obj["exec"]),
            obj if obj.contains_key("create") => (Kind::Create, &obj["create"]),
            obj if obj.contains_key("open") => (Kind::Open, &obj["open"]),
            obj if obj.contains_key("write") => (Kind::Write, &obj["write"]),
            obj if obj.contains_key("rename") => (Kind::Rename, &obj["rename"]),
            obj if obj.contains_key("unlink") => (Kind::Unlink, &obj["unlink"]),
            obj if obj.contains_key("setuid") => (Kind::Setuid, &obj["setuid"]),
            obj if obj.contains_key("sudo") => (Kind::Sudo, &obj["sudo"]),
            obj if obj.contains_key("kextload") => (Kind::KextLoad, &obj["kextload"]),
            obj if obj.contains_key("login_login") => (Kind::Login, &obj["login_login"]),
            _ => return None,
        };

        let mut notification = Self::new(kind);
        notification.timestamp = doc.get("time").and_then(|t| t.as_str()).map(str::to_string);

        // The acting (pre-exec) process is the `process` block.
        let process = doc.get("process");
        let process_image = process
            .and_then(|p| p.get("executable"))
            .and_then(|e| e.get("path"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let process_id = process
            .and_then(|p| p.get("audit_token"))
            .and_then(|t| t.get("pid"))
            .and_then(|v| v.as_i64())
            .map(|v| v as i32);
        let process_uid = process
            .and_then(|p| p.get("audit_token"))
            .and_then(|t| t.get("ruid"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);
        let process_ppid = process
            .and_then(|p| p.get("ppid"))
            .and_then(|v| v.as_i64())
            .map(|v| v as i32);

        match kind {
            Kind::Exec => {
                let target = typed.get("target");
                notification.image = target
                    .and_then(|t| t.get("executable"))
                    .and_then(|e| e.get("path"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                notification.process_id = target
                    .and_then(|t| t.get("audit_token"))
                    .and_then(|t| t.get("pid"))
                    .and_then(|v| v.as_i64())
                    .map(|v| v as i32);
                notification.user_id = target
                    .and_then(|t| t.get("audit_token"))
                    .and_then(|t| t.get("ruid"))
                    .and_then(|v| v.as_u64())
                    .map(|v| v as u32);
                notification.command_line = typed
                    .get("args")
                    .and_then(|a| a.as_array())
                    .map(|args| {
                        args.iter()
                            .filter_map(|a| a.as_str())
                            .map(str::to_string)
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .filter(|s| !s.is_empty());
                notification.parent_image = process_image.clone();
                notification.parent_process_id = process_id;
            }
            Kind::Create => {
                notification.image = process_image.clone();
                notification.process_id = process_id;
                notification.parent_process_id = process_ppid;
                notification.target_filename = eslogger_destination(typed.get("destination"));
            }
            Kind::Open => {
                notification.image = process_image.clone();
                notification.process_id = process_id;
                notification.parent_process_id = process_ppid;
                notification.target_filename = typed
                    .get("file")
                    .and_then(|f| f.get("path"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
            }
            Kind::Write => {
                notification.image = process_image.clone();
                notification.process_id = process_id;
                notification.parent_process_id = process_ppid;
                notification.target_filename = typed
                    .get("target")
                    .and_then(|f| f.get("path"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
            }
            Kind::Unlink => {
                notification.image = process_image.clone();
                notification.process_id = process_id;
                notification.parent_process_id = process_ppid;
                notification.target_filename = typed
                    .get("target")
                    .and_then(|f| f.get("path"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
            }
            Kind::Rename => {
                notification.image = process_image.clone();
                notification.process_id = process_id;
                notification.parent_process_id = process_ppid;
                notification.source_filename = typed
                    .get("source")
                    .and_then(|f| f.get("path"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                notification.target_filename = eslogger_destination(typed.get("destination"));
            }
            Kind::Setuid => {
                notification.image = process_image.clone();
                notification.process_id = process_id;
                notification.user_id = typed.get("uid").and_then(|v| v.as_u64()).map(|v| v as u32);
            }
            Kind::Sudo => {
                notification.image = process_image.clone();
                notification.process_id = process_id;
                notification.user = typed
                    .get("to_username")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                notification.user_id = typed
                    .get("to_uid")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as u32);
                notification.command_line = typed
                    .get("command")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
            }
            Kind::KextLoad => {
                notification.image = process_image.clone();
                notification.process_id = process_id;
                notification.driver_name = typed
                    .get("identifier")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
            }
            Kind::Login => {
                notification.image = process_image.clone();
                notification.process_id = process_id;
                notification.user = typed
                    .get("username")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                notification.user_id = typed.get("uid").and_then(|v| v.as_u64()).map(|v| v as u32);
            }
        }

        // Fallbacks shared by all kinds: fall back to the acting process.
        if notification.process_id.is_none() {
            notification.process_id = process_id;
        }
        if notification.user_id.is_none() {
            notification.user_id = process_uid;
        }
        if notification.image.is_none() {
            notification.image = process_image;
        }

        Some(notification)
    }

    /// Raw JSON view: the captured fields only, without logsource injection.
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("Provider".to_string(), Value::String(PROVIDER.to_string()));
        map.insert(
            "EventType".to_string(),
            Value::String(self.kind.as_str().to_string()),
        );
        insert_opt_str(&mut map, "UtcTime", &self.timestamp);
        insert_opt_str(&mut map, "Image", &self.image);
        insert_opt_str(&mut map, "CommandLine", &self.command_line);
        insert_opt_str(&mut map, "ParentImage", &self.parent_image);
        insert_opt_str(&mut map, "User", &self.user);
        insert_opt_str(&mut map, "TargetFilename", &self.target_filename);
        insert_opt_str(&mut map, "SourceFilename", &self.source_filename);
        insert_opt_str(&mut map, "DriverName", &self.driver_name);
        if let Some(v) = self.process_id {
            map.insert("ProcessId".to_string(), Value::from(v));
        }
        if let Some(v) = self.parent_process_id {
            map.insert("ParentProcessId".to_string(), Value::from(v));
        }
        if let Some(v) = self.user_id {
            map.insert("UserId".to_string(), Value::from(v));
        }
        Value::Object(map)
    }

    /// Build the sigmacatch [`Event`] for this notification.
    ///
    /// The detection view carries `product: macos` and, when available, the
    /// Sigma `category`; the raw view stays logsource-free for regression data.
    pub fn to_event(&self) -> Event {
        let raw = self.to_json();
        let mut detection = raw.clone();
        if let (Some(map), Some(category)) = (detection.as_object_mut(), self.kind.category()) {
            map.insert("category".to_string(), Value::String(category.to_string()));
        }
        let raw_bytes = serde_json::to_vec(&raw).unwrap_or_default();
        Event::new_injected(raw, detection, raw_bytes, "macos", None)
    }

    /// Resolve `User` from `UserId` when the source supplied no account name.
    ///
    /// Both backends carry the acting uid, but only the native one resolves it
    /// on its own. Keeping the fallback here makes both paths agree and keeps
    /// the behaviour testable without a macOS host.
    pub fn fill_user_from_id(&mut self, resolve: impl Fn(u32) -> Option<String>) {
        if self.user.is_none() {
            self.user = self.user_id.and_then(resolve);
        }
    }
}

/// Resolve an eslogger `destination` object (existing file or new path).
fn eslogger_destination(destination: Option<&Value>) -> Option<String> {
    let obj = destination?.as_object()?;
    if let Some(existing) = obj.get("existing_file") {
        return existing
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::to_string);
    }
    let new_path = obj.get("new_path")?;
    let dir = new_path.get("dir")?.get("path")?.as_str()?;
    let filename = new_path.get("filename")?.as_str()?;
    Some(format!("{dir}/{filename}"))
}

/// Insert a string field when present.
fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: &Option<String>) {
    if let Some(v) = value {
        map.insert(key.to_string(), Value::String(v.clone()));
    }
}

impl Backend {
    /// Short name for log messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Eslogger => "eslogger",
            Self::Auto => "auto",
        }
    }
}
