// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Multi-channel Windows Event Log collector that sends events into an mpsc channel.
//!
//! # API
//! - `EventCollector::new(channels)` → creates collector for specified channels
//! - Implements `EventProducer` trait — calls `run(tx, stop)` to collect and send events

use std::sync::Arc;

use async_trait::async_trait;
use sigmacatch_core::types::{Event, EventProducer, ProducerError};
use tokio::sync::mpsc;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::info;

/// Timeout in ms for each EvtNext call. Kept short so the collector can
/// respond to shutdown signals within a bounded window even while blocked
/// inside the native Winevt API.
#[cfg(windows)]
const EVT_NEXT_TIMEOUT_MS: u32 = 1000;

/// Maximum events to collect per channel before the initial drain is capped.
#[cfg(windows)]
const MAX_EVENTS: usize = 100_000;

/// Backoff in ms when EvtNext returns a real error.
#[cfg(windows)]
const ERROR_BACKOFF_MS: u64 = 5_000;

/// Idle poll interval in ms when a channel has no new events (normal state).
/// Kept short so the collector checks the shutdown signal frequently.
#[cfg(windows)]
const IDLE_POLL_MS: u64 = 100;

/// Number of consecutive empty incremental cycles before probing for a record-id rollover.
#[cfg(windows)]
const ROLLOVER_CHECK_CYCLES: u32 = 30;

/// Minimum interval between per-channel collection progress logs.
#[cfg(windows)]
const COLLECT_LOG_INTERVAL_MS: u64 = 10_000;

/// Interval between "still alive" heartbeats when a channel has no new events.
#[cfg(windows)]
const IDLE_LOG_INTERVAL_SECS: u64 = 60;

/// Multi-channel Windows Event Log collector.
///
/// Spawns one task per channel. Each task continuously polls for new events
/// via the Winevt API until `stop` is set or the receiver is dropped.
pub struct EventCollector {
    channels: Vec<String>,
}

impl EventCollector {
    /// Create a new collector for all configured channels.
    pub fn new(channels: Vec<String>) -> Self {
        Self { channels }
    }
}

#[async_trait]
impl EventProducer for EventCollector {
    async fn run(
        self: Box<Self>,
        tx: mpsc::Sender<Event>,
        stop: watch::Receiver<bool>,
    ) -> Result<(), ProducerError> {
        let tx = Arc::new(tx);
        let mut handles = JoinSet::new();
        let total = self.channels.len();

        for channel in &self.channels {
            let tx = Arc::clone(&tx);
            let stop = stop.clone();
            let channel = channel.to_string();

            handles.spawn(async move { Self::collect_channel(channel, tx, stop).await });
        }

        let mut failures = Vec::new();
        while let Some(res) = handles.join_next().await {
            match res {
                Ok(Ok(())) => {}
                Ok(Err(reason)) => failures.push(reason),
                Err(e) => {
                    tracing::warn!("Collector task failed: {e}");
                    failures.push(format!("collector task failed: {e}"));
                }
            }
        }

        if let Some(error) = all_channels_failed(total, failures) {
            tracing::error!("{error}");
            return Err(error);
        }
        info!("EventCollector stopped");
        Ok(())
    }
}

/// The error to fail the collector with when every channel task failed, or
/// `None` when at least one stopped normally or there was no channel.
fn all_channels_failed(total: usize, failures: Vec<String>) -> Option<ProducerError> {
    (total > 0 && failures.len() == total).then(|| {
        ProducerError::Message(format!(
            "all {total} Event Log channel(s) failed: {}",
            failures.join("; ")
        ))
    })
}

impl EventCollector {
    /// Collect events from a single channel via Winevt API (continuous).
    /// `Ok(())` when the channel stopped normally (`stop` set or receiver
    /// dropped), `Err(reason)` when it could not be collected.
    #[cfg(windows)]
    async fn collect_channel(
        channel: String,
        tx: Arc<mpsc::Sender<Event>>,
        stop: watch::Receiver<bool>,
    ) -> Result<(), String> {
        let channel_worker = channel.clone();
        let result = tokio::task::spawn_blocking(move || {
            Self::collect_continuous(&channel_worker, &tx, &stop)
        })
        .await;
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(reason)) => Err(format!("{channel}: {reason}")),
            Err(e) => {
                tracing::warn!("Channel '{channel}' collector panicked: {e}");
                Err(format!("{channel}: collector panicked: {e}"))
            }
        }
    }

    /// Close unprocessed event handles remaining in the batch after index `skip`.
    #[cfg(windows)]
    fn close_remaining_handles(event_handles: &mut [isize], events_fetched: u32, skip: usize) {
        use windows::Win32::System::EventLog::{EVT_HANDLE, EvtClose};
        for handle in event_handles
            .iter_mut()
            .take(events_fetched as usize)
            .skip(skip)
        {
            if *handle != 0 {
                // SAFETY: non-zero entries are live EVT_HANDLEs from EvtNext
                // this cycle, not yet closed nor zeroed; each is closed
                // exactly once here.
                unsafe {
                    let _ = EvtClose(EVT_HANDLE(*handle));
                }
                *handle = 0;
            }
        }
    }

    /// Continuous event collection from a single channel using Winevt API.
    ///
    /// Polls the channel in a loop, using XPath `*[System[EventRecordID > {last}]]`
    /// to fetch only new events. Events are sent through `tx` as they arrive.
    /// Returns when `stop` is set, `tx.try_send()` fails (receiver dropped),
    /// or an unrecoverable error occurs.
    #[cfg(windows)]
    fn collect_continuous(
        channel: &str,
        tx: &mpsc::Sender<Event>,
        stop: &watch::Receiver<bool>,
    ) -> Result<(), String> {
        use windows::Win32::System::EventLog::{EVT_HANDLE, EvtClose};

        let _com_guard = match Self::init_com() {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!("CoInitializeEx failed for channel '{channel}': {e}");
                return Err(format!("CoInitializeEx failed: {e}"));
            }
        };

        let mut last_record_id: u64 = 0;
        let mut empty_cycles: u32 = 0;
        let mut sent_lifetime: u64 = 0;
        let mut is_initial_drain = true;
        let drain_start = std::time::Instant::now();
        let mut last_log = std::time::Instant::now();
        let mut last_idle_log = std::time::Instant::now();

        let channel_wide = str_to_wide(channel);

        // A query result set does not deliver the records written to the
        // channel after EvtNext reported it exhausted: kept open, it never
        // sees them (#276). The handle is released after an idle cycle and the
        // next cycle issues a fresh query, which sees every record written so
        // far. The XPath only changes when the record-id cursor moves.
        let mut query_handle: Option<windows::Win32::System::EventLog::EVT_HANDLE> = None;
        let mut query_wide: Vec<u16> = Vec::new();

        while !*stop.borrow() {
            // Recreate the query only when the XPath actually differs from the
            // one currently bound to `query_handle`.
            let new_query = if last_record_id == 0 {
                str_to_wide("*")
            } else {
                str_to_wide(&format!("*[System[EventRecordID > {}]]", last_record_id))
            };
            if new_query != query_wide {
                if let Some(h) = query_handle.take() {
                    // SAFETY: sole owner of the query handle on this path;
                    // dropped before rebinding below.
                    unsafe {
                        let _ = EvtClose(h);
                    }
                }
                if let Err(e) = bind_query(&mut query_wide, &mut query_handle, new_query, |q| {
                    Self::evt_query(&channel_wide, q)
                }) {
                    if Self::is_channel_not_found(&e) {
                        tracing::error!(
                            "Channel '{channel}' not found — excluding permanently (role/service not installed)"
                        );
                        return Err("channel not found".to_string());
                    }
                    tracing::warn!("EvtQuery failed for channel '{channel}': {e}");
                    std::thread::sleep(std::time::Duration::from_millis(ERROR_BACKOFF_MS));
                    continue;
                }
            }

            let Some(query_handle_value) = query_handle else {
                // Query failed above and was not rebound.
                std::thread::sleep(std::time::Duration::from_millis(ERROR_BACKOFF_MS));
                continue;
            };

            let mut event_handles: [isize; 32] = [0; 32];
            let mut total_sent: usize = 0;
            let mut cycle_fetched: usize = 0;
            loop {
                if *stop.borrow() {
                    break;
                }

                let events_fetched = match Self::evt_next(query_handle_value, &mut event_handles) {
                    Ok(n) => n,
                    Err(e) => {
                        if Self::is_idle_error(&e) {
                            break; // normal idle timeout / no more items — re-query
                        }
                        tracing::warn!("EvtNext failed for channel '{channel}': {e}");
                        std::thread::sleep(std::time::Duration::from_millis(ERROR_BACKOFF_MS));
                        break;
                    }
                };
                if events_fetched == 0 {
                    break;
                }
                cycle_fetched += events_fetched as usize;

                for i in 0..events_fetched as usize {
                    let handle_value = event_handles[i];
                    if handle_value == 0 {
                        continue;
                    }

                    let event_handle = EVT_HANDLE(handle_value);
                    let render_result = Self::render_event(event_handle);
                    // SAFETY: `event_handle` is a live EVT_HANDLE returned by
                    // EvtNext this cycle; EvtClose releases it exactly once and
                    // the slot is zeroed below so the batch-close loops cannot
                    // double-free.
                    unsafe {
                        let _ = EvtClose(event_handle);
                    }
                    event_handles[i] = 0;

                    // An unparsable record still moves the cursor past itself;
                    // otherwise every fresh query would return it again.
                    if let Some((_, rid)) = &render_result
                        && let Some(rid) = rid
                        && *rid > last_record_id
                    {
                        last_record_id = *rid;
                    }
                    if let Some((Some(event), _)) = render_result {
                        if let Some(rid) = event.record_id()
                            && rid > last_record_id
                        {
                            last_record_id = rid;
                        }
                        match tx.try_send(event) {
                            Ok(()) => {}
                            // The channel is full: wait for room and go on. The
                            // query handle and the rest of the fetched batch
                            // stay valid, so nothing is closed here: closing
                            // the query handle while the batch is still read
                            // made the next EvtNext fail with an invalid
                            // handle.
                            Err(tokio::sync::mpsc::error::TrySendError::Full(e)) => {
                                if tx.blocking_send(e).is_err() {
                                    Self::close_remaining_handles(
                                        &mut event_handles,
                                        events_fetched,
                                        i + 1,
                                    );
                                    return Ok(());
                                }
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                Self::close_remaining_handles(
                                    &mut event_handles,
                                    events_fetched,
                                    i + 1,
                                );
                                if let Some(h) = query_handle.take() {
                                    // SAFETY: sole owner of the query handle on
                                    // this error path.
                                    unsafe {
                                        let _ = EvtClose(h);
                                    }
                                }
                                return Ok(());
                            }
                        }
                        total_sent += 1;
                        if total_sent >= MAX_EVENTS {
                            // Zero out unprocessed handles in the current batch to
                            // avoid leaking Winevt handles on break.
                            Self::close_remaining_handles(
                                &mut event_handles,
                                events_fetched,
                                i + 1,
                            );
                            tracing::warn!(
                                "Channel '{channel}' reached MAX_EVENTS ({MAX_EVENTS}), stopping initial drain"
                            );
                            break;
                        }
                    }
                }
            }

            if total_sent == 0 {
                empty_cycles += 1;
                if cycle_fetched > 0 {
                    tracing::warn!(
                        "Channel '{channel}': fetched {cycle_fetched} events but 0 sent — events dropped during render/parse"
                    );
                }
                // Release the exhausted result set so that the next cycle reads
                // the channel again instead of an exhausted query.
                if let Some(h) = query_handle.take() {
                    // SAFETY: sole owner of the query handle on this path;
                    // the loop recreates it before the next EvtNext.
                    unsafe {
                        let _ = EvtClose(h);
                    }
                }
                query_wide.clear();
                if is_initial_drain {
                    tracing::info!(
                        "Channel '{channel}': initial query OK — 0 events (channel exists but empty)"
                    );
                    is_initial_drain = false;
                } else if last_idle_log.elapsed()
                    >= std::time::Duration::from_secs(IDLE_LOG_INTERVAL_SECS)
                {
                    tracing::info!("Channel '{channel}': still alive — 0 new events since startup");
                    last_idle_log = std::time::Instant::now();
                }
                if empty_cycles >= ROLLOVER_CHECK_CYCLES {
                    empty_cycles = 0;
                    let max_record_id = Self::probe_max_record_id(channel);
                    if should_reset_after_idle(max_record_id, last_record_id) {
                        tracing::warn!(
                            "Channel '{channel}' record-id rollover detected (last={last_record_id}, max={max_record_id}); resetting to 0"
                        );
                        last_record_id = 0;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(IDLE_POLL_MS));
                if *stop.borrow() {
                    break;
                }
            } else {
                empty_cycles = 0;
                sent_lifetime += total_sent as u64;
                if is_initial_drain {
                    tracing::info!(
                        "Channel '{channel}': initial drain collected {total_sent} events in {:?}",
                        drain_start.elapsed()
                    );
                    is_initial_drain = false;
                    last_log = std::time::Instant::now();
                } else if last_log.elapsed()
                    >= std::time::Duration::from_millis(COLLECT_LOG_INTERVAL_MS)
                {
                    tracing::info!(
                        "Channel '{channel}': {sent_lifetime} events collected so far (recent cycle: {total_sent})"
                    );
                    last_log = std::time::Instant::now();
                }
            }

            if *stop.borrow() {
                break;
            }
        }

        // Close the persistent query handle on exit (if still open).
        if let Some(h) = query_handle.take() {
            // SAFETY: sole owner of the persistent query handle at shutdown.
            unsafe {
                let _ = EvtClose(h);
            }
        }

        if sent_lifetime > 0 {
            tracing::info!(
                "Channel '{channel}': collector stopped after collecting {sent_lifetime} events"
            );
        }
        Ok(())
    }

    /// True when `EvtNext` failed due to normal idle conditions (ERROR_TIMEOUT,
    /// ERROR_NO_MORE_ITEMS) — not an actual error worth logging.
    #[cfg(windows)]
    fn is_idle_error(e: &windows::core::Error) -> bool {
        use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT};

        Self::is_win32_error(e, ERROR_TIMEOUT.0) || Self::is_win32_error(e, ERROR_NO_MORE_ITEMS.0)
    }

    /// ERROR_EVT_CHANNEL_NOT_FOUND — the channel does not exist on this
    /// machine (the corresponding role/service is not installed). This is
    /// permanent, so the channel should be excluded rather than retried.
    #[cfg(windows)]
    fn is_channel_not_found(e: &windows::core::Error) -> bool {
        use windows::Win32::Foundation::ERROR_EVT_CHANNEL_NOT_FOUND;

        Self::is_win32_error(e, ERROR_EVT_CHANNEL_NOT_FOUND.0)
    }

    /// True when `e` carries the given Win32 error code.
    #[cfg(windows)]
    fn is_win32_error(e: &windows::core::Error, code: u32) -> bool {
        e.code() == windows::core::HRESULT::from(windows::core::WIN32_ERROR(code))
    }

    /// Extract the event record id directly from the raw rendered XML as a
    /// fallback when the structured parse did not carry it (avoids re-fetching
    /// duplicates on the next incremental query).
    #[cfg_attr(not(windows), allow(dead_code))]
    fn extract_record_id_from_raw(raw: &[u8]) -> Option<u64> {
        const MARKER: &str = "<EventRecordID>";
        const END: &str = "</EventRecordID>";
        let s = std::str::from_utf8(raw).ok()?;
        let start = s.find(MARKER)? + MARKER.len();
        let rest = &s[start..];
        let end = rest.find(END)?;
        rest[..end].trim().parse().ok()
    }

    /// Probe the current maximum record id of the channel via a reverse-direction
    /// query (first result is the newest event). Returns 0 when the channel is
    /// empty or the query fails.
    #[cfg(windows)]
    fn probe_max_record_id(channel: &str) -> u64 {
        use windows::Win32::System::EventLog::{
            EVT_HANDLE, EvtClose, EvtNext, EvtQueryReverseDirection,
        };

        let channel_wide = str_to_wide(channel);
        let query_wide = str_to_wide("*");

        let query_handle =
            match Self::evt_query_flags(&channel_wide, &query_wide, EvtQueryReverseDirection.0) {
                Ok(h) => h,
                Err(_) => return 0,
            };

        let mut event_handles = [0isize; 1];
        let mut events_fetched: u32 = 0;
        let mut max_record_id: u64 = 0;

        // SAFETY: `query_handle` is a live reverse-direction query handle;
        // `event_handles` is a 1-slot writable buffer and `events_fetched` a
        // valid out-parameter per the EvtNext contract.
        let result = unsafe {
            EvtNext(
                query_handle,
                &mut event_handles,
                EVT_NEXT_TIMEOUT_MS,
                0,
                &mut events_fetched,
            )
        };

        if result.is_ok() && events_fetched > 0 && event_handles[0] != 0 {
            let event_handle = EVT_HANDLE(event_handles[0]);
            if let Some((Some(event), _)) = Self::render_event(event_handle) {
                max_record_id = event.record_id().unwrap_or(0);
            }
            // SAFETY: handle validated non-zero above, fetched by EvtNext,
            // closed exactly once.
            unsafe {
                let _ = EvtClose(event_handle);
            }
        }

        // SAFETY: sole owner of the query handle on this path.
        unsafe {
            let _ = EvtClose(query_handle);
        }
        max_record_id
    }

    /// Query events from a channel with the given XPath query.
    #[cfg(windows)]
    fn evt_query(
        channel_wide: &[u16],
        query_wide: &[u16],
    ) -> Result<windows::Win32::System::EventLog::EVT_HANDLE, windows::core::Error> {
        use windows::Win32::System::EventLog::EvtQueryChannelPath;
        Self::evt_query_flags(channel_wide, query_wide, EvtQueryChannelPath.0)
    }

    /// Query events from a channel with the given XPath query and flags.
    #[cfg(windows)]
    fn evt_query_flags(
        channel_wide: &[u16],
        query_wide: &[u16],
        flags: u32,
    ) -> Result<windows::Win32::System::EventLog::EVT_HANDLE, windows::core::Error> {
        use windows::Win32::System::EventLog::EvtQuery;
        use windows::core::PCWSTR;

        let path = PCWSTR::from_raw(channel_wide.as_ptr());
        let query = PCWSTR::from_raw(query_wide.as_ptr());

        // SAFETY: both slices are NUL-terminated UTF-16 built by `str_to_wide`
        // and outlive the call; `flags` is an EvtQueryFlags mask forwarded by
        // the caller.
        unsafe { EvtQuery(None, path, query, flags) }
    }

    /// Initialize COM apartment for the current thread.
    #[cfg(windows)]
    fn init_com() -> Result<ComGuard, String> {
        use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};

        // SAFETY: standard COM apartment init for this thread; the reserved
        // parameter must be NULL per the API contract.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };

        if hr.is_ok() {
            Ok(ComGuard)
        } else {
            Err(format!("CoInitializeEx failed: {hr}"))
        }
    }

    /// Fetch the next batch of events.
    #[cfg(windows)]
    fn evt_next(
        query_handle: windows::Win32::System::EventLog::EVT_HANDLE,
        event_handles: &mut [isize],
    ) -> Result<u32, windows::core::Error> {
        use windows::Win32::System::EventLog::EvtNext;

        let mut events_fetched: u32 = 0;

        // SAFETY: `query_handle` is live; `event_handles` is caller-allocated
        // writable storage whose length bounds the batch; `events_fetched` is
        // the required out-parameter.
        unsafe {
            EvtNext(
                query_handle,
                event_handles,
                EVT_NEXT_TIMEOUT_MS,
                0,
                &mut events_fetched,
            )?;
        }

        Ok(events_fetched)
    }

    /// Initial buffer size for `EvtRender` — covers 99 % of Windows event
    /// XML without a size-probe syscall. When the XML is larger, the
    /// `ERROR_INSUFFICIENT_BUFFER` fallback reallocates to the exact size
    /// reported by the API.
    #[cfg(windows)]
    const INITIAL_RENDER_BUF: u32 = 32 * 1024;

    /// Render event handle to XML and parse into an Event.
    ///
    /// Attempts a single-pass render with a pre-allocated buffer. Falls back
    /// to the two-pass size-probe only when the XML exceeds
    /// `INITIAL_RENDER_BUF`.
    #[cfg(windows)]
    /// Render one fetched event to XML. Returns the parsed event when the XML
    /// parses, and the record id read from the XML itself (found even when the
    /// XML does not parse, so that the cursor moves past the record), or `None`
    /// when the rendering failed.
    fn render_event(
        event_handle: windows::Win32::System::EventLog::EVT_HANDLE,
    ) -> Option<(Option<Event>, Option<u64>)> {
        use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
        use windows::Win32::System::EventLog::{EvtRender, EvtRenderEventXml};

        let mut buffer: Vec<u8> = vec![0u8; Self::INITIAL_RENDER_BUF as usize];
        let mut bytes_used: u32 = 0;
        // SAFETY: `buffer` is caller-allocated with `INITIAL_RENDER_BUF` bytes;
        // `bytes_used` receives the written length. When the XML fits, this is
        // a single syscall instead of the classic two-pass size-probe.
        let result = unsafe {
            EvtRender(
                None,
                event_handle,
                EvtRenderEventXml.0,
                Self::INITIAL_RENDER_BUF,
                Some(buffer.as_mut_ptr().cast()),
                &mut bytes_used,
                std::ptr::null_mut(),
            )
        };

        // Fast path: render succeeded in one pass.
        if result.is_ok() && bytes_used > 0 {
            let xml = Self::rendered_text(&buffer, bytes_used);
            return Some(Self::read_rendered_xml(&xml));
        }

        // Slow path: buffer too small — reallocate to the exact size the API
        // reported, then render again.
        let insufficient_code =
            windows::core::HRESULT::from(windows::core::WIN32_ERROR(ERROR_INSUFFICIENT_BUFFER.0));
        let insufficient_buffer = result
            .as_ref()
            .err()
            .is_some_and(|e| e.code() == insufficient_code);

        if !insufficient_buffer || bytes_used == 0 {
            return None;
        }

        buffer.resize(bytes_used as usize, 0);
        let mut bytes_used: u32 = 0;
        // SAFETY: `buffer` is now exactly the size reported by the first
        // `EvtRender` call; `bytes_used` receives the written length.
        let result = unsafe {
            EvtRender(
                None,
                event_handle,
                EvtRenderEventXml.0,
                buffer.len() as u32,
                Some(buffer.as_mut_ptr().cast()),
                &mut bytes_used,
                std::ptr::null_mut(),
            )
        };

        if result.is_err() || bytes_used == 0 {
            return None;
        }

        let xml = Self::rendered_text(&buffer, bytes_used);
        Some(Self::read_rendered_xml(&xml))
    }

    /// The UTF-16LE buffer produced by `EvtRender` as text.
    #[cfg(windows)]
    fn rendered_text(buffer: &[u8], bytes_used: u32) -> String {
        let mut units: Vec<u16> = buffer[..bytes_used as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if units.last() == Some(&0) {
            units.pop();
        }
        String::from_utf16_lossy(&units)
    }

    /// The parsed event and the record id of one rendered XML text.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn read_rendered_xml(xml: &str) -> (Option<Event>, Option<u64>) {
        let record_id = Self::extract_record_id_from_raw(xml.as_bytes());
        let event = Event::from_xml_injected(xml, "windows", None).ok();
        (event, record_id)
    }

    /// Non-Windows stub: continuous collection is a no-op.
    #[cfg(not(windows))]
    async fn collect_channel(
        _channel: String,
        _tx: Arc<mpsc::Sender<Event>>,
        _stop: watch::Receiver<bool>,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// COM initialization guard — calls `CoUninitialize` on drop.
#[cfg(windows)]
struct ComGuard;

#[cfg(windows)]
impl Drop for ComGuard {
    fn drop(&mut self) {
        use windows::Win32::System::Com::CoUninitialize;
        // SAFETY: ComGuard is only constructed after a successful
        // CoInitializeEx, so this balances exactly one init per thread.
        unsafe { CoUninitialize() };
    }
}

/// Convert a string to a null-terminated wide string for the Winevt API.
#[cfg(windows)]
fn str_to_wide(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

/// Bind a fresh query to a channel: `open` issues `new_query`, and the
/// XPath and its handle are recorded only when it succeeds (#304).
///
/// The collector re-queries when the XPath it wants differs from the one
/// recorded here. Recording the XPath of a failed query would make the next
/// cycle believe the query is already bound, and the channel would deliver
/// nothing more for the rest of the run. On failure the previous pair stays,
/// so the next cycle issues the new query again.
#[cfg_attr(not(windows), allow(dead_code))]
fn bind_query<T, E>(
    bound_query: &mut Vec<u16>,
    handle: &mut Option<T>,
    new_query: Vec<u16>,
    open: impl FnOnce(&[u16]) -> Result<T, E>,
) -> Result<(), E> {
    let new_handle = open(&new_query)?;
    *handle = Some(new_handle);
    *bound_query = new_query;
    Ok(())
}

/// Decide whether an idle channel needs its record-id cursor reset.
///
/// A genuine rollover (log cleared) means the channel's newest record id is
/// strictly below the last id we processed — new events restart at low ids.
/// `max == last` is the normal idle state (no new events) and must NOT reset,
/// otherwise the whole log is re-fetched on every idle probe.
#[cfg_attr(not(windows), allow(dead_code))]
fn should_reset_after_idle(max_record_id: u64, last_record_id: u64) -> bool {
    max_record_id > 0 && max_record_id < last_record_id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_no_reset_when_log_grew() {
        assert!(!should_reset_after_idle(200, 100));
    }

    #[test]
    fn test_no_reset_when_idle() {
        assert!(!should_reset_after_idle(1152, 1152));
    }

    #[test]
    fn test_reset_on_genuine_rollover() {
        assert!(should_reset_after_idle(7, 31545));
    }

    #[test]
    fn test_no_reset_when_channel_empty() {
        assert!(!should_reset_after_idle(0, 31545));
    }

    #[test]
    fn test_all_channels_failed_reports_every_failure() {
        let error = all_channels_failed(2, vec!["a: gone".to_string(), "b: gone".to_string()])
            .expect("every channel failed")
            .to_string();
        assert!(
            error.contains("all 2 Event Log channel(s) failed"),
            "{error}"
        );
        assert!(error.contains("a: gone; b: gone"), "{error}");
    }

    #[test]
    fn test_one_channel_left_keeps_the_collector_running() {
        assert!(all_channels_failed(2, vec!["a: gone".to_string()]).is_none());
        assert!(all_channels_failed(2, Vec::new()).is_none());
        assert!(all_channels_failed(0, Vec::new()).is_none());
    }

    #[test]
    fn test_a_failed_query_is_issued_again_on_the_next_cycle() {
        let mut bound_query = Vec::new();
        let mut handle = None;
        let xpath: Vec<u16> = "*".encode_utf16().chain([0]).collect();

        // The first query fails: nothing is recorded, so the collector
        // still sees a query to issue on the next cycle.
        let failure = bind_query(&mut bound_query, &mut handle, xpath.clone(), |_| {
            Err::<u32, _>("service busy")
        });
        assert_eq!(failure, Err("service busy"));
        assert!(bound_query.is_empty());
        assert!(handle.is_none());
        assert_ne!(xpath, bound_query, "the next cycle must issue the query");

        // The second one succeeds and is recorded: the same query is not
        // issued again.
        bind_query(&mut bound_query, &mut handle, xpath.clone(), |_| {
            Ok::<u32, ()>(7)
        })
        .expect("the query succeeds");
        assert_eq!(bound_query, xpath);
        assert_eq!(handle, Some(7));
    }

    #[test]
    fn test_a_failed_rebind_keeps_the_previous_binding() {
        let first: Vec<u16> = "*".encode_utf16().chain([0]).collect();
        let next: Vec<u16> = "*[System[EventRecordID > 5]]"
            .encode_utf16()
            .chain([0])
            .collect();
        let mut bound_query = Vec::new();
        let mut handle = None;
        bind_query(&mut bound_query, &mut handle, first.clone(), |_| {
            Ok::<u32, ()>(1)
        })
        .expect("the first query succeeds");

        // The rebind fails: the wanted query is not the recorded one, so
        // it is issued again.
        let failure = bind_query(&mut bound_query, &mut handle, next.clone(), |_| {
            Err::<u32, _>("service busy")
        });
        assert_eq!(failure, Err("service busy"));
        assert_eq!(bound_query, first);
        assert_ne!(next, bound_query);
    }

    #[test]
    fn test_the_record_id_is_read_from_an_unparsable_event() {
        let xml = "<Event><System><EventRecordID>41</EventRecordID></System><broken>";
        let (event, record_id) = EventCollector::read_rendered_xml(xml);
        assert_eq!(record_id, Some(41));
        assert!(event.is_none(), "the event does not parse");
    }
}
