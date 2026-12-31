// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

use std::ffi::OsStr;
use std::panic::RefUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use endpoint_sec::sys::es_event_type_t;
use endpoint_sec::{Client, Event as EsEvent, Message};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{info, warn};

use super::{Kind, NativeOutcome, RawNotification, user_name};
use sigmacatch_core::types::{Event, ProducerError};

/// Why the native client could not be created.
enum ConnectError {
    /// Recoverable: the binary lacks the entitlement (or is not root). An
    /// alternative source should be used.
    NotEntitled,
    /// Fatal: no fallback is appropriate.
    Other(String),
}

/// Delivery handle shared with the ES message handler.
///
/// `RefUnwindSafe` is asserted manually: the handler is wrapped in
/// `catch_unwind` by the crate, and a panic while holding the channel
/// sender has no observable effect on it.
#[derive(Clone)]
struct EventSink {
    /// Runner event channel.
    tx: mpsc::Sender<Event>,
    /// Events dropped because the channel was full.
    dropped: Arc<AtomicU64>,
    /// Whether the "channel full" warning was already emitted.
    warned: Arc<AtomicBool>,
}

impl RefUnwindSafe for EventSink {}

impl EventSink {
    /// Non-blocking send: the ES handler thread must never wait on the
    /// runner, or shutdown could deadlock on a full channel.
    fn deliver(&self, event: Event) {
        match self.tx.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if !self.warned.swap(true, Ordering::Relaxed) || dropped.is_multiple_of(10_000) {
                    warn!(
                        dropped,
                        "Event channel full — Endpoint Security notifications are being dropped"
                    );
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
}

/// Detect the running macOS version and publish it to the ES bindings.
///
/// The bindings default to 10.15 and refuse version-gated calls otherwise;
/// `sw_vers` is the single source of truth here (no SDK dependency).
fn init_runtime_version() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let (major, minor, patch) = detect_macos_version().unwrap_or((10, 15, 0));
        endpoint_sec::version::set_runtime_version(major, minor, patch);
        info!(
            macOS = format!("{major}.{minor}.{patch}"),
            "Endpoint Security runtime version"
        );
    });
}

/// Parse `sw_vers -productVersion` into a `(major, minor, patch)` tuple.
fn detect_macos_version() -> Option<(u64, u64, u64)> {
    let output = std::process::Command::new("/usr/bin/sw_vers")
        .arg("-productVersion")
        .output()
        .ok()?;
    let text = String::from_utf8(output.stdout).ok()?;
    let mut parts = text.trim().split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

/// ES event type and the minimum macOS version that delivers it.
fn es_event_type(kind: Kind) -> (es_event_type_t, (u64, u64, u64)) {
    match kind {
        Kind::Exec => (es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXEC, (10, 15, 0)),
        Kind::Create => (es_event_type_t::ES_EVENT_TYPE_NOTIFY_CREATE, (10, 15, 0)),
        Kind::Open => (es_event_type_t::ES_EVENT_TYPE_NOTIFY_OPEN, (10, 15, 0)),
        Kind::Write => (es_event_type_t::ES_EVENT_TYPE_NOTIFY_WRITE, (10, 15, 0)),
        Kind::Rename => (es_event_type_t::ES_EVENT_TYPE_NOTIFY_RENAME, (10, 15, 0)),
        Kind::Unlink => (es_event_type_t::ES_EVENT_TYPE_NOTIFY_UNLINK, (10, 15, 0)),
        Kind::KextLoad => (es_event_type_t::ES_EVENT_TYPE_NOTIFY_KEXTLOAD, (10, 15, 0)),
        Kind::Setuid => (es_event_type_t::ES_EVENT_TYPE_NOTIFY_SETUID, (12, 0, 0)),
        Kind::Sudo => (es_event_type_t::ES_EVENT_TYPE_NOTIFY_SUDO, (13, 0, 0)),
        Kind::Login => (
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_LOGIN_LOGIN,
            (13, 0, 0),
        ),
    }
}

/// Resolve the requested kinds to the subscriptions this OS supports.
fn subscription_types(kinds: &[Kind]) -> Vec<es_event_type_t> {
    let mut types = Vec::with_capacity(kinds.len());
    for kind in kinds {
        let (event_type, (major, minor, patch)) = es_event_type(*kind);
        let supported = endpoint_sec::version::is_version_or_more(major, minor, patch);
        if supported {
            types.push(event_type);
        } else {
            warn!(
                kind = kind.as_str(),
                required = format!("{major}.{minor}.{patch}"),
                "Endpoint Security event kind unavailable on this macOS version — skipped"
            );
        }
    }
    types
}

/// Convert one ES message into the platform-independent notification.
fn notification(message: &Message) -> Option<RawNotification> {
    let event = message.event()?;
    let actor = message.process();
    let actor_token = actor.audit_token();
    let mut notification = match event {
        EsEvent::NotifyExec(exec) => {
            let target = exec.target();
            let target_token = target.audit_token();
            let mut notification = RawNotification::new(Kind::Exec);
            notification.process_id = Some(target_token.pid());
            notification.user_id = Some(target_token.ruid());
            notification.image = process_image(&target);
            notification.command_line = join_args(exec.args());
            // The actor of an exec is the process that ran execve and keeps
            // its pid: the parent is the parent of the new process.
            notification.parent_process_id = Some(target.ppid());
            notification.parent_image = process_image(&actor);
            notification
        }
        EsEvent::NotifyCreate(create) => {
            let mut notification = RawNotification::new(Kind::Create);
            notification.target_filename = create_destination(&create);
            notification
        }
        EsEvent::NotifyOpen(open) => {
            let mut notification = RawNotification::new(Kind::Open);
            notification.target_filename = path_string(open.file().path());
            notification
        }
        EsEvent::NotifyWrite(write) => {
            let mut notification = RawNotification::new(Kind::Write);
            notification.target_filename = path_string(write.target().path());
            notification
        }
        EsEvent::NotifyUnlink(unlink) => {
            let mut notification = RawNotification::new(Kind::Unlink);
            notification.target_filename = path_string(unlink.target().path());
            notification
        }
        EsEvent::NotifyRename(rename) => {
            let mut notification = RawNotification::new(Kind::Rename);
            notification.source_filename = path_string(rename.source().path());
            notification.target_filename = rename_destination(&rename);
            notification
        }
        EsEvent::NotifyKextLoad(kext) => {
            let mut notification = RawNotification::new(Kind::KextLoad);
            notification.driver_name = path_string(kext.identifier());
            notification
        }
        EsEvent::NotifySetuid(setuid) => {
            let mut notification = RawNotification::new(Kind::Setuid);
            notification.user_id = Some(setuid.uid());
            notification
        }
        EsEvent::NotifySudo(sudo) => {
            let mut notification = RawNotification::new(Kind::Sudo);
            notification.user = sudo.to_username().and_then(non_empty);
            notification.user_id = sudo.to_uid();
            notification.command_line = sudo.command().and_then(non_empty);
            notification
        }
        EsEvent::NotifyLoginLogin(login) => {
            let mut notification = RawNotification::new(Kind::Login);
            notification.user = non_empty(login.username());
            notification.user_id = login.uid();
            notification
        }
        _ => return None,
    };

    notification.timestamp = Some(rfc3339(message.time()));
    if notification.process_id.is_none() {
        notification.process_id = Some(actor_token.pid());
    }
    if notification.user_id.is_none() {
        notification.user_id = Some(actor_token.ruid());
    }
    if notification.image.is_none() {
        notification.image = process_image(&actor);
    }
    notification.fill_user_from_id(user_name);
    Some(notification)
}

/// `Image` of a process, or `None` for an empty path.
fn process_image(process: &endpoint_sec::Process<'_>) -> Option<String> {
    path_string(process.executable().path())
}

/// Lossy, non-empty string for an `OsStr`.
fn non_empty(value: &OsStr) -> Option<String> {
    let text = value.to_string_lossy();
    (!text.is_empty()).then(|| text.into_owned())
}

/// Lossy string for a path, or `None` for an empty path.
fn path_string(value: &OsStr) -> Option<String> {
    non_empty(value)
}

/// Join exec arguments with spaces (argv[0] included when ES provides it).
fn join_args<'a>(args: impl Iterator<Item = &'a OsStr>) -> Option<String> {
    let parts: Vec<String> = args.map(|arg| arg.to_string_lossy().into_owned()).collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// Full path of a create destination.
fn create_destination(create: &endpoint_sec::EventCreate<'_>) -> Option<String> {
    use endpoint_sec::EventCreateDestinationFile as Destination;
    match create.destination()? {
        Destination::ExistingFile { file, .. } => path_string(file.path()),
        Destination::NewPath {
            directory,
            filename,
            ..
        } => Some(
            std::path::Path::new(directory.path())
                .join(filename)
                .to_string_lossy()
                .into_owned(),
        ),
        _ => None,
    }
}

/// Full path of a rename destination.
fn rename_destination(rename: &endpoint_sec::EventRename<'_>) -> Option<String> {
    use endpoint_sec::EventRenameDestinationFile as Destination;
    match rename.destination()? {
        Destination::ExistingFile { file, .. } => path_string(file.path()),
        Destination::NewPath {
            directory,
            filename,
            ..
        } => Some(
            std::path::Path::new(directory.path())
                .join(filename)
                .to_string_lossy()
                .into_owned(),
        ),
        _ => None,
    }
}

/// RFC 3339 UTC timestamp with microsecond precision.
fn rfc3339(time: std::time::SystemTime) -> String {
    let nanos = time
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let datetime =
        time::OffsetDateTime::from_unix_timestamp_nanos(i128::try_from(nanos).unwrap_or_default())
            .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    sigmacatch_sysmon_format::rfc3339_micros(datetime)
}

/// Create the client, subscribe, and hold it until `stop` is set.
fn client_loop(
    types: Vec<es_event_type_t>,
    sink: EventSink,
    stop: &AtomicBool,
    ready: oneshot::Sender<Result<(), ConnectError>>,
) {
    let handler_sink = sink.clone();
    let handler = move |_client: &mut Client<'_>, message: Message| {
        if let Some(notification) = notification(&message) {
            handler_sink.deliver(notification.to_event());
        }
    };

    let mut client = match Client::new(handler) {
        Ok(client) => client,
        Err(error) => {
            let connect_error = match &error {
                endpoint_sec::sys::NewClientError::NotEntitled
                | endpoint_sec::sys::NewClientError::NotPermitted
                | endpoint_sec::sys::NewClientError::NotPrivileged => ConnectError::NotEntitled,
                _ => ConnectError::Other(format!(
                    "es_new_client failed ({error:?}) — sign the binary with the \
                         com.apple.developer.endpoint-security.client entitlement \
                         (crates/collector/macos/sign.sh), run it as root, then approve it in \
                         System Settings > Privacy & Security"
                )),
            };
            let _ = ready.send(Err(connect_error));
            return;
        }
    };

    if let Err(error) = client.subscribe(&types) {
        let _ = ready.send(Err(ConnectError::Other(format!(
            "es_subscribe failed: {error:?}"
        ))));
        return;
    }
    let _ = ready.send(Ok(()));

    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = client.unsubscribe_all();
    drop(client);
}

/// Run the native ES client on its own thread and bridge it to the async
/// runner. Returns [`NativeOutcome`] so the caller can fall back to
/// `eslogger` when the client is not entitled.
pub(super) async fn run(
    kinds: Vec<Kind>,
    tx: mpsc::Sender<Event>,
    mut stop: watch::Receiver<bool>,
) -> NativeOutcome {
    init_runtime_version();
    let types = subscription_types(&kinds);
    if types.is_empty() {
        return NativeOutcome::Fatal(ProducerError::Message(
            "no Endpoint Security event kind is available on this macOS version".to_string(),
        ));
    }

    let sink = EventSink {
        tx,
        dropped: Arc::new(AtomicU64::new(0)),
        warned: Arc::new(AtomicBool::new(false)),
    };
    let stop_flag = Arc::new(AtomicBool::new(false));
    let finished = Arc::new(AtomicBool::new(false));
    let (ready_tx, ready_rx) = oneshot::channel();

    let handle = match std::thread::Builder::new()
        .name("macos-endpoint-security".to_string())
        .spawn({
            let stop_flag = Arc::clone(&stop_flag);
            let finished = Arc::clone(&finished);
            move || {
                client_loop(types, sink, &stop_flag, ready_tx);
                finished.store(true, Ordering::SeqCst);
            }
        }) {
        Ok(handle) => handle,
        Err(error) => {
            return NativeOutcome::Fatal(ProducerError::Message(format!(
                "failed to spawn the Endpoint Security thread: {error}"
            )));
        }
    };

    match ready_rx.await {
        Ok(Ok(())) => info!("macOS Endpoint Security client connected"),
        Ok(Err(ConnectError::NotEntitled)) => {
            stop_flag.store(true, Ordering::SeqCst);
            let _ = tokio::task::spawn_blocking(|| handle.join()).await;
            return NativeOutcome::Fallback(
                "not entitled — the binary lacks the \
                     com.apple.developer.endpoint-security.client entitlement"
                    .to_string(),
            );
        }
        Ok(Err(ConnectError::Other(error))) => {
            stop_flag.store(true, Ordering::SeqCst);
            let _ = tokio::task::spawn_blocking(|| handle.join()).await;
            return NativeOutcome::Fatal(ProducerError::Message(error));
        }
        Err(_) => {
            stop_flag.store(true, Ordering::SeqCst);
            let _ = tokio::task::spawn_blocking(|| handle.join()).await;
            return NativeOutcome::Fatal(ProducerError::Message(
                "the Endpoint Security thread exited before connecting".to_string(),
            ));
        }
    }

    while !*stop.borrow() && !finished.load(Ordering::SeqCst) {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            () = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
    }

    stop_flag.store(true, Ordering::SeqCst);
    let _ = tokio::task::spawn_blocking(|| handle.join()).await;
    NativeOutcome::Served
}
