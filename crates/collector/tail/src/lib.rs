// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Shared tail driver for the Linux collectors (auditd, syslog, sysmon).

#![cfg(target_os = "linux")]
//!
//! Reads appended lines from a log file, detects log rotation (a new inode at
//! the path, or a truncation in place) and hands each complete line to a
//! [`LineHandler`]. The handler is pure — it turns whole lines into events and
//! returns them — while this module owns the channel, the file handle and the
//! poll/rotation lifecycle. Runs in a blocking task (callers use
//! `spawn_blocking`).
//!
//! # Test contract (determinism by construction)
//!
//! - Tail starts at end-of-file: pre-existing content is never emitted.
//! - A poll reads until end-of-file or until the byte budget of the tick is
//!   spent; a spent budget skips the sleep before the next poll, so a burst is
//!   read at parsing speed instead of one buffer per tick.
//! - Rotation is detected by `(dev, ino)` identity change. The unread tail of
//!   the replaced file is drained first, within the same budget, then the new
//!   file is read from offset 0; [`LineHandler::on_rotate`] fires in between.
//! - A truncation in place (same identity, size below the read offset) is
//!   detected on the next poll: the read restarts at offset 0 and
//!   [`LineHandler::on_rotate`] fires.
//! - Complete lines are emitted in order; a partial trailing line stays
//!   buffered until its newline arrives, up to the line bound. A longer line
//!   is dropped up to its newline with a warning. The unterminated tail of a
//!   replaced or truncated file is dropped.
//! - `on_idle` fires on every poll where no new byte was read and no partial
//!   line is pending — this is the audited "record group complete" signal —
//!   and at the end of a replaced or truncated file, before `on_rotate`, so
//!   that an audit event still grouped there is emitted.
//! - Stop is honoured within one poll of `stop` being set or the receiver
//!   being dropped, whatever the backlog: one poll never reads more than the
//!   tick budget.
//! - The `LineHandler` is pure: it never touches the channel or the file.
//!
//! Tests therefore wait on the one-shot [`TailOptions::ready`] after open +
//! seek-to-EOF + first poll instead of a blind sleep (a write landing before
//! the tail is attached is lost silently), narrow the semantic idle window to
//! `with_poll_interval` when a record-group flush is under test, and wait on
//! `timeout(…, rx.recv())` everywhere else. A deadline paired with a
//! predicate is a bound; an unguarded `sleep` is a gamble.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;

use sigmacatch_core::types::Event;
use tokio::sync::{mpsc, oneshot, watch};

/// Poll interval of the tail loop (how often new bytes are read from the file).
const TAIL_POLL_MS: u64 = 100;

/// Most bytes one poll reads. 1 MiB per tick keeps up with any log the
/// collectors read while bounding the work — and the stop latency — of one
/// poll.
const TICK_BYTE_BUDGET: usize = 1 << 20;

/// Size of one read.
const READ_CHUNK: usize = 64 << 10;

/// Longest unterminated line kept in memory. A longer one is not a record
/// anybody writes whole: it is dropped up to its newline.
const MAX_LINE_LEN: usize = 1 << 20;

/// Most replaced files drained at once. Beyond it the oldest is dropped, with
/// the lines it still held, so a rotation storm cannot exhaust the descriptors.
const MAX_RETIRING_FILES: usize = 8;

/// Process lines read by the shared tail driver.
///
/// Implementations are pure: they return the events to emit and never talk to
/// the channel themselves. `Event` return values are only sent when a full
/// line arrives (or, in auditd, when an idle poll closes a record group).
pub trait LineHandler {
    /// Called for every complete line (including the trailing newline).
    ///
    /// Normally yields zero or one event; grouped audit records may flush the
    /// previous group on a line boundary.
    fn on_line(&mut self, line: &[u8]) -> anyhow::Result<Vec<Event>>;

    /// Called when the file is idle: no new bytes and no partial line. Also
    /// called at the end of a replaced or truncated file, right before
    /// [`on_rotate`](Self::on_rotate) drops the in-flight state, so a group
    /// still in progress is emitted instead of lost.
    /// Used by auditd to flush an in-progress record group.
    fn on_idle(&mut self) -> anyhow::Result<Vec<Event>> {
        Ok(Vec::new())
    }

    /// Called once the tailed file was replaced — by a rotation or by a
    /// truncation in place — after the last line of the old content and
    /// before the first one of the new. Used to drop in-flight grouping state.
    fn on_rotate(&mut self) {}
}

/// Tail-loop timing and test hook carried by [`run`].
///
/// [`Default`] is the historic production behaviour: a 100 ms poll/idle
/// period and no readiness signal. The tick is product semantics — auditd
/// flushes a record group on an idle poll — so it is a latency budget that
/// tests *inject*, never a value this module removes. Tests use the one-shot
/// barrier instead of sleeping blindly and narrow the idle window when the
/// flush itself is under test.
pub struct TailOptions {
    /// How often new bytes are read from the file and, when the file is
    /// idle, how long an aggregated record group waits before flush.
    pub poll_interval: std::time::Duration,
    /// One-shot fired once the file is open (at end-of-file) and the first
    /// poll completed. `None` disables the barrier (production).
    pub ready: Option<oneshot::Sender<()>>,
}

impl Default for TailOptions {
    fn default() -> Self {
        Self {
            poll_interval: std::time::Duration::from_millis(TAIL_POLL_MS),
            ready: None,
        }
    }
}

impl TailOptions {
    /// Set the poll/idle period (default 100 ms). Shortening it only changes
    /// the latency budget; it does not change what the semantics produce.
    pub fn with_poll_interval(mut self, poll_interval: std::time::Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }

    /// Arm the READY barrier: await this one-shot before appending to the
    /// file under test. After it fires the tail is attached (open + seek to
    /// the EOF + first poll), so the append cannot be lost to the start-up race.
    pub fn with_ready(mut self, ready: oneshot::Sender<()>) -> Self {
        self.ready = Some(ready);
        self
    }
}

/// [`run`] on a blocking thread (`spawn_blocking`), for an async
/// [`EventProducer`](sigmacatch_core::types::EventProducer). `name` labels the
/// start-up log line and the panic error.
pub async fn spawn<H: LineHandler + Send + 'static>(
    name: &'static str,
    path: String,
    handler: H,
    tx: mpsc::Sender<Event>,
    stop: watch::Receiver<bool>,
    options: TailOptions,
) -> anyhow::Result<()> {
    tracing::info!("{name} collector starting (tail {path})");
    tokio::task::spawn_blocking(move || run(&path, handler, tx, stop, options))
        .await
        .map_err(|e| anyhow::anyhow!("{name} tail task panicked: {e}"))?
}

/// What one poll left the tail with.
#[derive(Debug, PartialEq, Eq)]
enum PollOutcome {
    /// End-of-file was reached: nothing more to read before the next tick.
    Drained,
    /// The tick budget was spent before end-of-file: more bytes already wait.
    Saturated,
}

/// Tail `path` in a blocking loop, driving `handler` with every new line.
///
/// Starts at end-of-file, detects log rotation by (dev, ino) identity change
/// and truncation in place, re-opens rotated files from offset 0, and exits
/// when `stop` is set or the channel receiver is dropped. When
/// [`TailOptions::ready`] is armed it is fired after the first poll (see the
/// module-level test contract).
pub fn run<H: LineHandler + Send>(
    path: &str,
    mut handler: H,
    tx: mpsc::Sender<Event>,
    stop: watch::Receiver<bool>,
    options: TailOptions,
) -> anyhow::Result<()> {
    let TailOptions {
        poll_interval,
        ready,
    } = options;

    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|e| anyhow::anyhow!("failed to open {path}: {e}"))?;
    let mut state = TailState::new(file, path.to_string());

    // READY barrier: one poll after open+seek, then signal the test writer
    // that the tail is attached. Any append after this point is guaranteed to
    // be read, never lost to the start-up race.
    let _ = state.poll(&mut handler, &tx);
    if let Some(ready) = ready {
        tracing::info!("tail attached to {path}");
        let _ = ready.send(());
    }

    loop {
        if *stop.borrow() || tx.is_closed() {
            break;
        }
        let saturated = match state.poll(&mut handler, &tx) {
            Ok(PollOutcome::Saturated) => true,
            Ok(PollOutcome::Drained) => false,
            Err(e) => {
                tracing::warn!("tail {path} error: {e}");
                false
            }
        };
        // A spent budget means a backlog: read on at once instead of idling
        // a tick between every budget.
        if !saturated {
            std::thread::sleep(poll_interval);
        }
    }
    Ok(())
}

/// Tracks the open log file, its identity (dev/ino) and read offset for
/// replacement detection, the files a rotation replaced and partial lines.
struct TailState {
    file: File,
    path: String,
    dev: u64,
    ino: u64,
    /// Bytes already read from `file`; the offset of the next read.
    offset: u64,
    /// Files replaced by a rotation whose unread tail is not drained yet,
    /// oldest first. They are read before `file` so the lines keep their order.
    retiring: VecDeque<File>,
    /// Start of the line whose newline has not been read yet.
    pending: Vec<u8>,
    /// The pending line outgrew `MAX_LINE_LEN` and is being dropped.
    overlong: bool,
}

impl TailState {
    fn new(file: File, path: String) -> Self {
        let (dev, ino) = identity(&file);
        let offset = (&file).seek(SeekFrom::End(0)).unwrap_or(0);
        Self {
            file,
            path,
            dev,
            ino,
            offset,
            retiring: VecDeque::new(),
            pending: Vec::new(),
            overlong: false,
        }
    }

    fn poll<H: LineHandler>(
        &mut self,
        handler: &mut H,
        tx: &mpsc::Sender<Event>,
    ) -> anyhow::Result<PollOutcome> {
        let mut budget = TICK_BYTE_BUDGET;
        self.replace_if_moved(handler, tx)?;

        let mut buf = [0u8; READ_CHUNK];
        let mut read_any = false;
        while !tx.is_closed() {
            let from_retiring = !self.retiring.is_empty();
            let file = match self.retiring.front_mut() {
                Some(file) => file,
                None => &mut self.file,
            };
            let capacity = READ_CHUNK.min(budget);
            let n = read_chunk(file, &mut buf[..capacity])?;
            if n == 0 {
                if from_retiring {
                    self.retiring.pop_front();
                    self.discard_partial();
                    // The end of a replaced file: nothing more will follow
                    // it, so a group still in progress is complete. Flush it
                    // before `on_rotate` drops the in-flight state.
                    self.send_all(handler.on_idle()?, tx);
                    if self.retiring.is_empty() {
                        handler.on_rotate();
                    }
                    continue;
                }
                break;
            }
            if !from_retiring {
                self.offset += n as u64;
            }
            budget -= n;
            read_any = true;
            self.ingest(&buf[..n], handler, tx)?;
            if budget == 0 {
                return Ok(PollOutcome::Saturated);
            }
        }
        if read_any || !self.pending.is_empty() {
            return Ok(PollOutcome::Drained);
        }
        // Idle poll: no new byte and no partial line waiting for more bytes.
        // Handlers (auditd) use this as the "record group complete" signal.
        self.send_all(handler.on_idle()?, tx);
        Ok(PollOutcome::Drained)
    }

    /// Acts on a replaced file before reading: a rotation (a new identity at
    /// the path) queues the old file for draining and opens the new one, a
    /// truncation in place (same identity, size below the read offset)
    /// rewinds the handle. A truncation discards the content read so far, so
    /// the in-progress group is flushed first, as at the end of a replaced
    /// file.
    fn replace_if_moved<H: LineHandler>(
        &mut self,
        handler: &mut H,
        tx: &mpsc::Sender<Event>,
    ) -> anyhow::Result<()> {
        // A transient metadata error is treated as "no rotation" so the tail
        // survives a temporary permission/gone moment on the path.
        let Ok(meta) = std::fs::metadata(&self.path) else {
            return Ok(());
        };
        if meta.dev() != self.dev || meta.ino() != self.ino {
            return self.rotate();
        }
        if meta.len() < self.offset {
            self.send_all(handler.on_idle()?, tx);
            self.file
                .seek(SeekFrom::Start(0))
                .map_err(|e| anyhow::anyhow!("failed to rewind {}: {e}", self.path))?;
            self.offset = 0;
            self.discard_partial();
            tracing::info!("{} truncated in place — re-read from the start", self.path);
            handler.on_rotate();
        }
        Ok(())
    }

    /// The file at `path` is a new one: queue the old handle for draining and
    /// open the new file, to be read from offset 0 once the queue is empty.
    fn rotate(&mut self) -> anyhow::Result<()> {
        let file = OpenOptions::new()
            .read(true)
            .open(&self.path)
            .map_err(|e| anyhow::anyhow!("failed to re-open {}: {e}", self.path))?;
        if self.retiring.len() >= MAX_RETIRING_FILES {
            tracing::warn!(
                "{}: {MAX_RETIRING_FILES} replaced files still draining — dropping the oldest and its unread lines",
                self.path
            );
            self.retiring.pop_front();
        }
        self.retiring
            .push_back(std::mem::replace(&mut self.file, file));
        (self.dev, self.ino) = identity(&self.file);
        self.offset = 0;
        tracing::info!("{} rotated — re-opened", self.path);
        Ok(())
    }

    /// Forgets the pending line: the content it started in is gone (a
    /// replaced or truncated file).
    fn discard_partial(&mut self) {
        self.pending.clear();
        self.overlong = false;
    }

    fn warn_overlong(&self) {
        tracing::warn!(
            "{}: line longer than {MAX_LINE_LEN} bytes dropped",
            self.path
        );
    }

    /// Splits freshly read `bytes` into lines: each complete one goes to the
    /// handler, an unterminated tail stays in `pending` unless it outgrows
    /// `MAX_LINE_LEN`, in which case it is dropped up to its newline.
    fn ingest<H: LineHandler>(
        &mut self,
        bytes: &[u8],
        handler: &mut H,
        tx: &mpsc::Sender<Event>,
    ) -> anyhow::Result<()> {
        let mut rest = bytes;
        while !rest.is_empty() {
            let Some(newline) = rest.iter().position(|&b| b == b'\n') else {
                if !self.overlong {
                    if self.pending.len() + rest.len() > MAX_LINE_LEN {
                        self.warn_overlong();
                        self.discard_partial();
                        self.overlong = true;
                    } else {
                        self.pending.extend_from_slice(rest);
                    }
                }
                return Ok(());
            };
            let (line, after) = rest.split_at(newline + 1);
            rest = after;
            let dropped = std::mem::take(&mut self.overlong);
            if dropped {
                continue;
            }
            self.pending.extend_from_slice(line);
            if self.pending.len() > MAX_LINE_LEN {
                self.warn_overlong();
                self.discard_partial();
                continue;
            }
            if !self.send_all(handler.on_line(&self.pending)?, tx) {
                return Ok(()); // receiver gone — the loop exits on the next check
            }
            self.pending.clear();
        }
        Ok(())
    }

    /// Send events through `tx`. Returns `false` when the receiver is gone.
    fn send_all(&self, events: Vec<Event>, tx: &mpsc::Sender<Event>) -> bool {
        for event in events {
            if tx.blocking_send(event).is_err() {
                return false;
            }
        }
        true
    }
}

/// `(dev, ino)` of an open file, `(0, 0)` when its metadata cannot be read.
fn identity(file: &File) -> (u64, u64) {
    match file.metadata() {
        Ok(meta) => (meta.dev(), meta.ino()),
        Err(_) => (0, 0),
    }
}

/// One `read` on `file`, resumed when a signal interrupts it.
fn read_chunk(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match file.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    /// Records what the tail hands out: every line, an idle poll as an empty
    /// entry, and a replacement as the sentinel `<rotate>`.
    #[derive(Default)]
    struct Recorder {
        lines: Vec<Vec<u8>>,
        rotations: usize,
        idles: usize,
    }

    impl LineHandler for Recorder {
        fn on_line(&mut self, line: &[u8]) -> anyhow::Result<Vec<Event>> {
            self.lines.push(line.to_vec());
            Ok(Vec::new())
        }

        fn on_idle(&mut self) -> anyhow::Result<Vec<Event>> {
            self.idles += 1;
            Ok(Vec::new())
        }

        fn on_rotate(&mut self) {
            self.rotations += 1;
            self.lines.push(ROTATED.to_vec());
        }
    }

    const ROTATED: &[u8] = b"<rotate>";

    /// Groups lines like the auditd handler: every line joins the group in
    /// progress, which only an idle poll emits and a replacement drops.
    #[derive(Default)]
    struct Grouper {
        emitted: Vec<Vec<u8>>,
        open: Vec<u8>,
        rotations: usize,
    }

    impl LineHandler for Grouper {
        fn on_line(&mut self, line: &[u8]) -> anyhow::Result<Vec<Event>> {
            self.open.extend_from_slice(line);
            Ok(Vec::new())
        }

        fn on_idle(&mut self) -> anyhow::Result<Vec<Event>> {
            if !self.open.is_empty() {
                self.emitted.push(std::mem::take(&mut self.open));
            }
            Ok(Vec::new())
        }

        fn on_rotate(&mut self) {
            self.open.clear();
            self.rotations += 1;
        }
    }

    /// A tail attached to a file in a temporary directory, polled by hand.
    /// The receiver is kept alive so the channel stays open.
    struct Harness<H: LineHandler + Default = Recorder> {
        _dir: tempfile::TempDir,
        _rx: mpsc::Receiver<Event>,
        tx: mpsc::Sender<Event>,
        path: PathBuf,
        state: TailState,
        handler: H,
    }

    impl Harness {
        /// A file holding `content`, tailed from its end.
        fn new(content: &[u8]) -> Self {
            Self::with_handler(content, Recorder::default())
        }
    }

    impl<H: LineHandler + Default> Harness<H> {
        /// A file holding `content`, tailed from its end and driven by
        /// `handler`.
        fn with_handler(content: &[u8], handler: H) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("tail.log");
            std::fs::write(&path, content).unwrap();
            let file = File::open(&path).unwrap();
            let state = TailState::new(file, path.display().to_string());
            let (tx, rx) = mpsc::channel(16);
            Self {
                _dir: dir,
                _rx: rx,
                tx,
                path,
                state,
                handler,
            }
        }

        fn poll(&mut self) -> PollOutcome {
            self.state.poll(&mut self.handler, &self.tx).unwrap()
        }

        /// Polls until end-of-file is reached.
        fn drain(&mut self) {
            let mut polls = 0;
            while self.poll() == PollOutcome::Saturated {
                polls += 1;
                assert!(polls < 64, "the tail never reached end-of-file");
            }
        }

        fn append(&self, bytes: &[u8]) {
            append(&self.path, bytes);
        }

        /// Rotates the tailed path: the current file moves to `tail.log.1`
        /// and a new file holding `content` takes the path.
        fn rotate(&self, content: &[u8]) {
            std::fs::rename(&self.path, self.path.with_extension("1")).unwrap();
            std::fs::write(&self.path, content).unwrap();
        }

        /// A `copytruncate` rotation: the same file, emptied in place.
        fn truncate_in_place(&self) {
            OpenOptions::new()
                .write(true)
                .open(&self.path)
                .unwrap()
                .set_len(0)
                .unwrap();
        }
    }

    impl Harness {
        fn lines(&self) -> Vec<&[u8]> {
            self.handler.lines.iter().map(Vec::as_slice).collect()
        }
    }

    fn append(path: &Path, bytes: &[u8]) {
        OpenOptions::new()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }

    /// Lines of `len` bytes, numbered from `first`.
    fn numbered_lines(first: usize, count: usize, len: usize) -> Vec<u8> {
        (first..first + count)
            .flat_map(|i| {
                let mut line = format!("{i}:").into_bytes();
                line.resize(len - 1, b'x');
                line.push(b'\n');
                line
            })
            .collect()
    }

    #[test]
    fn rotation_emits_the_group_in_progress_at_the_end_of_the_old_file() {
        let mut tail = Harness::with_handler(b"", Grouper::default());
        // Two records of one audit event: the group waits for an idle poll.
        tail.append(b"a\nb\n");
        tail.rotate(b"c\n");
        assert_eq!(tail.poll(), PollOutcome::Drained);
        assert_eq!(
            tail.handler.emitted,
            [b"a\nb\n".to_vec()],
            "the event complete in the old file must not be dropped"
        );
        assert_eq!(tail.handler.rotations, 1);

        assert_eq!(tail.poll(), PollOutcome::Drained);
        assert_eq!(tail.handler.emitted, [b"a\nb\n".to_vec(), b"c\n".to_vec()]);
    }

    #[test]
    fn truncation_emits_the_group_in_progress_before_the_rewind() {
        // A long file, so the rewritten one is shorter than the read offset.
        let mut tail = Harness::with_handler(&numbered_lines(0, 64, 100), Grouper::default());
        tail.append(b"a\n");
        tail.poll();
        assert!(tail.handler.emitted.is_empty());
        tail.truncate_in_place();
        tail.append(b"b\n");
        assert_eq!(tail.poll(), PollOutcome::Drained);
        assert_eq!(
            tail.handler.emitted,
            [b"a\n".to_vec()],
            "the group read before the truncation must not be dropped"
        );
        assert_eq!(tail.handler.rotations, 1);

        tail.poll();
        assert_eq!(tail.handler.emitted, [b"a\n".to_vec(), b"b\n".to_vec()]);
    }

    #[test]
    fn a_burst_is_read_by_budget_not_one_buffer_per_poll() {
        let mut tail = Harness::new(b"");
        let burst = numbered_lines(0, 3000, 1000);
        tail.append(&burst);

        // 3 000 000 bytes: 1 MiB, 1 MiB, then the rest up to end-of-file.
        assert_eq!(tail.poll(), PollOutcome::Saturated);
        assert_eq!(tail.poll(), PollOutcome::Saturated);
        assert_eq!(tail.poll(), PollOutcome::Drained);
        assert_eq!(tail.handler.idles, 0);
        let expected: Vec<Vec<u8>> = burst.chunks(1000).map(<[u8]>::to_vec).collect();
        assert_eq!(tail.handler.lines, expected);
    }

    #[test]
    fn a_spent_budget_does_not_delay_the_next_poll() {
        let tail = Harness::new(b"");
        let (ready_tx, ready_rx) = oneshot::channel();
        let (stop_tx, stop_rx) = watch::channel(false);
        let counted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&counted);
        struct Counter(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl LineHandler for Counter {
            fn on_line(&mut self, _line: &[u8]) -> anyhow::Result<Vec<Event>> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(Vec::new())
            }
        }

        let path = tail.path.display().to_string();
        let (tx, rx) = mpsc::channel(16);
        std::thread::spawn(move || {
            run(
                &path,
                Counter(counter),
                tx,
                stop_rx,
                TailOptions::default()
                    // One tick at most passes before the burst is read; with
                    // the old 8 KiB cap it would take 64 of them.
                    .with_poll_interval(std::time::Duration::from_millis(500))
                    .with_ready(ready_tx),
            )
            .unwrap();
        });
        ready_rx.blocking_recv().unwrap();
        tail.append(&numbered_lines(0, 512, 1024));

        // Two ticks: one may have been polled before the append landed.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while counted.load(std::sync::atomic::Ordering::SeqCst) < 512 {
            assert!(
                std::time::Instant::now() < deadline,
                "the burst waited for more than one tick"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        stop_tx.send(true).unwrap();
        drop(rx);
    }

    #[test]
    fn rotation_delivers_the_lines_appended_since_the_last_poll() {
        let mut tail = Harness::new(b"old\n");
        tail.append(b"a\nb\n");
        tail.rotate(b"c\n");

        assert_eq!(tail.poll(), PollOutcome::Drained);
        assert_eq!(
            tail.lines(),
            [&b"a\n"[..], &b"b\n"[..], ROTATED, &b"c\n"[..]]
        );
        assert_eq!(tail.handler.rotations, 1);
    }

    #[test]
    fn rotation_drains_a_backlog_before_the_new_file() {
        let mut tail = Harness::new(b"");
        tail.append(&numbered_lines(0, 2500, 1024));
        tail.rotate(b"new\n");

        assert_eq!(tail.poll(), PollOutcome::Saturated);
        assert_eq!(tail.poll(), PollOutcome::Saturated);
        assert_eq!(tail.poll(), PollOutcome::Drained);
        let mut lines = tail.handler.lines;
        let new_file = lines.split_off(2500);
        assert_eq!(
            lines,
            numbered_lines(0, 2500, 1024)
                .chunks(1024)
                .map(<[u8]>::to_vec)
                .collect::<Vec<_>>()
        );
        assert_eq!(new_file, [ROTATED.to_vec(), b"new\n".to_vec()]);
        // The drained file is released.
        assert!(tail.state.retiring.is_empty());
    }

    #[test]
    fn rotation_drops_the_unterminated_tail_of_the_old_file() {
        let mut tail = Harness::new(b"");
        tail.append(b"ab");
        tail.poll();
        tail.rotate(b"c\n");

        assert_eq!(tail.poll(), PollOutcome::Drained);
        assert_eq!(tail.lines(), [ROTATED, b"c\n"]);
    }

    #[test]
    fn truncation_in_place_restarts_from_the_first_byte() {
        // A long file, so the rewritten one is shorter than the read offset.
        let mut tail = Harness::new(&numbered_lines(0, 64, 100));
        tail.append(b"a\n");
        tail.poll();
        tail.truncate_in_place();
        tail.append(b"b\nc\n");

        assert_eq!(tail.poll(), PollOutcome::Drained);
        assert_eq!(
            tail.lines(),
            [&b"a\n"[..], ROTATED, &b"b\n"[..], &b"c\n"[..]]
        );
        assert_eq!(tail.handler.rotations, 1);
    }

    #[test]
    fn an_unterminated_line_waits_for_its_newline() {
        let mut tail = Harness::new(b"");
        tail.append(b"ab");
        assert_eq!(tail.poll(), PollOutcome::Drained);
        assert!(tail.lines().is_empty());
        tail.append(b"c\nd\n");

        assert_eq!(tail.poll(), PollOutcome::Drained);
        assert_eq!(tail.lines(), [&b"abc\n"[..], &b"d\n"[..]]);
    }

    #[test]
    fn an_overlong_line_is_dropped_up_to_its_newline() {
        let mut tail = Harness::new(b"");
        let mut huge = vec![b'x'; MAX_LINE_LEN + 1];
        huge.push(b'\n');
        huge.extend_from_slice(b"after\n");
        tail.append(&huge);
        tail.drain();

        assert_eq!(tail.lines(), [&b"after\n"[..]]);
        assert!(tail.state.pending.is_empty());
        assert!(!tail.state.overlong);
    }

    #[test]
    fn a_line_exactly_at_the_bound_is_delivered() {
        let mut tail = Harness::new(b"");
        let mut edge = vec![b'x'; MAX_LINE_LEN - 1];
        edge.push(b'\n');
        tail.append(&edge);
        tail.drain();

        assert_eq!(tail.lines(), [edge.as_slice()]);
    }

    #[test]
    fn an_unterminated_line_is_bounded_across_reads() {
        let mut tail = Harness::new(b"");
        // No newline until well past the bound, spread over many reads.
        tail.append(&vec![b'x'; TICK_BYTE_BUDGET + READ_CHUNK]);
        tail.drain();
        assert!(tail.state.overlong, "the pending line must be given up on");
        assert!(tail.handler.lines.is_empty());

        tail.append(b"end\nnext\n");
        tail.drain();
        assert_eq!(tail.lines(), [&b"next\n"[..]]);
        assert!(!tail.state.overlong);
    }

    #[test]
    fn idle_fires_only_on_a_poll_that_read_nothing() {
        let mut tail = Harness::new(b"");

        assert_eq!(tail.poll(), PollOutcome::Drained);
        assert_eq!(tail.handler.idles, 1);
        tail.append(b"a\n");
        assert_eq!(tail.poll(), PollOutcome::Drained);
        assert_eq!(tail.handler.idles, 1);
        tail.append(b"b");
        assert_eq!(tail.poll(), PollOutcome::Drained);
        assert_eq!(tail.handler.idles, 1);
        tail.append(b"\n");
        tail.poll();
        assert_eq!(tail.poll(), PollOutcome::Drained);
        assert_eq!(tail.handler.idles, 2);
        assert_eq!(tail.lines(), [b"a\n", b"b\n"]);
    }
}
