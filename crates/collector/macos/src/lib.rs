// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! macOS Endpoint Security collector (feature `macos`).
//!
//! The sole macOS input: selected by `main.rs` on macOS when the `macos`
//! cargo feature is built in.
//!
//! # Why Endpoint Security
//!
//! Endpoint Security (`ESClient`) is Apple's official kernel-telemetry API for
//! security products. It needs no kernel extension, no DTrace and no SIP
//! change. A client process must, however,
//!
//! 1. be signed with the `com.apple.developer.endpoint-security.client`
//!    entitlement (a *restricted* entitlement that Apple must grant),
//! 2. be approved by the user (a TCC prompt on first connection), and
//! 3. run as root.
//!
//! Point 1 is the hard part: Apple grants that entitlement to specific
//! binaries (Fleet, Santa, …), and an ad-hoc- or self-signed local build is
//! **killed by AMFI at launch** when it carries the entitlement. So a generic
//! sigmacatch binary cannot create its own ES client on a stock machine.
//!
//! This collector therefore offers two backends:
//!
//! * [`Backend::Native`] — sigmacatch's own `endpoint-sec` client. Used when
//!   the binary *is* entitled (a vendor build, or a machine where Apple has
//!   granted the entitlement). No fallback is possible if it fails for a
//!   reason other than the missing entitlement.
//! * [`Backend::Eslogger`] — Apple's first-party `eslogger` ES client
//!   (`/usr/bin/eslogger`), which is itself entitled and runs as root. It
//!   emits one NDJSON object per notification, which we parse with the pure,
//!   cross-platform [`RawNotification::from_eslogger_json`]. This is the
//!   backend that works out of the box on a stock machine with SIP enabled.
//! * [`Backend::Auto`] (default) — try the native client first and fall back
//!   to `eslogger` when the native client reports that it is not entitled.
//!
//! # Shape
//!
//! Each notification becomes a [`RawNotification`] (owned, testable on any
//! platform) and is converted into a [`Event`] pushed into the shared runner
//! channel.
//!
//! # Event model
//!
//! JSON keeps the Sigma field names the `product: macos` rules use (`Image`,
//! `CommandLine`, `ParentImage`, `TargetFilename`) plus `UtcTime`,
//! `ProcessId`/`ParentProcessId`, `User`/`UserId`, `Provider` and
//! `EventType`. `ParentImage` is the pre-exec image of the exec'ing process
//! (`Message::process()`), which is the shell that spawned the new image in the
//! usual fork+exec sequence.
//!
//! Regression data is written as JSON (`DataFormat::Json`): one document per
//! matched event, no binary container needed.

use std::collections::HashMap;

use anyhow::Result;
use async_trait::async_trait;
use sigmacatch_core::regression::DataFormat;
use sigmacatch_core::types::ChannelResolver;
use sigmacatch_core::types::CollectorKind;
use sigmacatch_core::types::{Event, EventProducer, ProducerError};
use tokio::sync::{mpsc, watch};

mod model;
pub use model::{Backend, DEFAULT_KINDS, Kind, RawNotification};

/// Provider recorded in `info.yml` for Endpoint Security regression data.
pub const PROVIDER: &str = "sigmacatch-endpoint-security";

/// Endpoint Security collector: one live source, one event channel.
#[derive(Debug, Clone)]
pub struct MacosEsCollector {
    /// Notification kinds to subscribe to.
    pub kinds: Vec<Kind>,
    /// Which Endpoint Security source to use.
    pub backend: Backend,
}

impl Default for MacosEsCollector {
    fn default() -> Self {
        Self {
            kinds: DEFAULT_KINDS.to_vec(),
            backend: Backend::default(),
        }
    }
}

impl MacosEsCollector {
    /// Collector with the default kinds and backend (`Auto`: native client
    /// first, `eslogger` fallback).
    pub fn new() -> Self {
        Self::default()
    }

    /// Collector subscribing to a custom kind set (default backend).
    pub fn with_kinds(kinds: Vec<Kind>) -> Self {
        Self {
            kinds,
            ..Self::default()
        }
    }
}

impl CollectorKind for MacosEsCollector {
    fn name(&self) -> &'static str {
        "macos-es"
    }

    fn mode(&self) -> String {
        format!(
            "macOS Endpoint Security ({} kind{}, backend {})",
            self.kinds.len(),
            if self.kinds.len() == 1 { "" } else { "s" },
            self.backend.as_str()
        )
    }

    fn channels(
        &self,
        _resolver: &dyn ChannelResolver,
        _custom_map: &HashMap<String, String>,
    ) -> Option<Vec<String>> {
        // Endpoint Security has no channel resolution.
        None
    }

    fn build(&self, _channels: &[String]) -> Result<Box<dyn EventProducer>> {
        Ok(Box::new(self.clone()))
    }

    fn regression_format(&self) -> DataFormat {
        DataFormat::Json
    }

    fn rule_product(&self) -> &'static str {
        "macos"
    }
}

/// Outcome of attempting the native Endpoint Security client.
pub enum NativeOutcome {
    /// The native client served events until stop; nothing more to do.
    Served,
    /// The native client could not be created (missing entitlement, not
    /// running as root, …). An alternative source should be used.
    Fallback(String),
    /// A fatal error; no fallback is appropriate.
    Fatal(ProducerError),
}

#[async_trait]
impl EventProducer for MacosEsCollector {
    async fn run(
        self: Box<Self>,
        tx: mpsc::Sender<Event>,
        stop: watch::Receiver<bool>,
    ) -> Result<(), ProducerError> {
        #[cfg(target_os = "macos")]
        {
            match self.backend {
                Backend::Native => match es::run(self.kinds, tx, stop).await {
                    NativeOutcome::Served => Ok(()),
                    NativeOutcome::Fallback(reason) => Err(ProducerError::Message(reason)),
                    NativeOutcome::Fatal(e) => Err(e),
                },
                Backend::Eslogger => eslogger::run(self.kinds, tx, stop).await,
                Backend::Auto => {
                    match es::run(self.kinds.clone(), tx.clone(), stop.clone()).await {
                        NativeOutcome::Served => Ok(()),
                        NativeOutcome::Fallback(reason) => {
                            tracing::warn!(
                                "native Endpoint Security client unavailable ({reason}); \
                             falling back to eslogger"
                            );
                            eslogger::run(self.kinds, tx, stop).await
                        }
                        NativeOutcome::Fatal(e) => Err(e),
                    }
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (self, tx, stop);
            Err(ProducerError::Message(
                "the Endpoint Security input is only available in a macOS build".to_string(),
            ))
        }
    }
}

/// macOS-only native Endpoint Security plumbing.
#[cfg(target_os = "macos")]
mod es;

/// macOS-only `eslogger` backend: spawn Apple's entitled ES client and forward
/// its NDJSON to the runner channel.
#[cfg(target_os = "macos")]
mod eslogger;

/// Resolve a numeric uid to an account name, with a per-process cache.
#[cfg(target_os = "macos")]
fn user_name(uid: u32) -> Option<String> {
    use std::sync::{Mutex, OnceLock};

    static CACHE: OnceLock<Mutex<HashMap<u32, Option<String>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    if let Some(cached) = cache.lock().ok().and_then(|cache| cache.get(&uid).cloned()) {
        return cached;
    }

    let resolved = resolve_user_name(uid);
    if let Ok(mut cache) = cache.lock() {
        cache.insert(uid, resolved.clone());
    }
    resolved
}

/// `getpwuid_r` wrapper; `None` when the uid has no passwd entry.
#[cfg(target_os = "macos")]
fn resolve_user_name(uid: u32) -> Option<String> {
    use std::ffi::CStr;

    let mut passwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = vec![0u8; 16 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();

    // SAFETY: every pointer is valid for the call: `passwd` and `result` are
    // stack slots, `buffer` owns `buffer.len()` writable bytes. The return
    // code is checked before `passwd` is assumed initialised.
    let code = unsafe {
        libc::getpwuid_r(
            uid,
            passwd.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if code != 0 || result.is_null() {
        return None;
    }

    // SAFETY: `getpwuid_r` returned 0 and set `result`, so `passwd` is
    // initialised and `pw_name` points to a NUL-terminated string inside
    // `buffer`, which is still alive here.
    let name = unsafe {
        let passwd = passwd.assume_init();
        CStr::from_ptr(passwd.pw_name)
    }
    .to_string_lossy()
    .into_owned();
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests;
