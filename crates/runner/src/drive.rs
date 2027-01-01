// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! The collection loop of [`run_with_cli`](crate::run_with_cli): spawn the
//! input, feed its events to the detection engine, generate and upload a
//! batch every 30 seconds, then drain and flush once on shutdown.

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Result;
use sigmacatch_core::repo::SigmaRepo;
use sigmacatch_core::types::{Event, EventProducer, ProducerError};
use tokio::signal;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::diagnostics::{CycleSample, Monitor};
use crate::{Pipeline, PushStatus, UploadReport, process_and_generate, upload_regression};

/// Generation interval, in both modes.
pub(crate) const CYCLE: Duration = Duration::from_secs(30);

/// 10 000 events of headroom is ~10x less buffered memory than the old
/// 100 000 cap while keeping the same backpressure semantics: the collector
/// blocks on `try_send`/`blocking_send` once the channel fills, and the 30 s
/// generation cycles drain it well before a live channel fills 10 000 events.
const EVENT_CHANNEL_CAPACITY: usize = 10_000;

/// How long the final flush waits for the collector to stop before aborting it.
const COLLECTOR_STOP: Duration = Duration::from_secs(10);

/// How long the final flush drains the events still in the channel.
const DRAIN_STOP: Duration = Duration::from_secs(5);

/// The shutdown signal: Ctrl+C and, in live mode, the stop file.
///
/// The caller must keep the returned sender alive for the whole run: dropping
/// it wakes every receiver as if shutdown had been requested.
pub(crate) fn spawn_shutdown_watchers(
    live: bool,
    stop_file: &str,
) -> (watch::Sender<bool>, watch::Receiver<bool>) {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let stx = shutdown_tx.clone();
    tokio::spawn(async move {
        if let Err(e) = signal::ctrl_c().await {
            warn!("Failed to register Ctrl+C handler: {}", e);
            return;
        }
        info!("Ctrl+C received, shutting down…");
        let _ = stx.send(true);
    });
    info!("Ctrl+C handler registered");

    // Stop-file control: while the configured file exists, the collector is
    // stopped gracefully on the next poll (drain + flush + commit). This is the
    // signal the skill's `stop-capture` uses to end a continuous (`-r 0`) run
    // without a hard kill that would lose the in-flight cycle's regression data.
    if live && !stop_file.is_empty() {
        let stop_tx = shutdown_tx.clone();
        let stop_rx = shutdown_rx.clone();
        let stop_file = stop_file.to_string();
        let poll = Duration::from_millis(500);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(poll).await;
                if *stop_rx.borrow() {
                    break; // shutting down for another reason
                }
                if Path::new(&stop_file).exists() {
                    info!("Stop file detected ({}), shutting down", stop_file);
                    let _ = stop_tx.send(true);
                    break;
                }
            }
        });
    }
    (shutdown_tx, shutdown_rx)
}

/// The running input: its task, the receiving end of its event channel and,
/// in live mode, the sender clone that keeps the channel open.
pub(crate) struct Collection {
    handle: JoinHandle<()>,
    pub(crate) rx: mpsc::Receiver<Event>,
    main_tx: Option<mpsc::Sender<Event>>,
    /// The collector's result, taken by `drive` in live mode so a failed
    /// collector ends the run instead of leaving it waiting on a channel no
    /// source will ever write to.
    pub(crate) done: Option<oneshot::Receiver<Result<(), ProducerError>>>,
}

/// Run `collector` on its own task.
///
/// In live mode a clone of the sender stays with the caller so the channel
/// stays open after the collector finishes (the final-flush drain closes it
/// later). In one-shot mode the sender moves into the collector: when its
/// `run()` returns the sender is dropped and `rx.recv()` yields `None` to
/// signal completion.
pub(crate) fn spawn_collector(
    collector: Box<dyn EventProducer>,
    live: bool,
    stop: watch::Receiver<bool>,
) -> Collection {
    let (tx, rx) = mpsc::channel::<Event>(EVENT_CHANNEL_CAPACITY);
    let main_tx = live.then(|| tx.clone());
    let (done_tx, done_rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let result = collector.run(tx, stop).await;
        if let Err(ref e) = result {
            warn!("Collector finished with error: {}", e);
        }
        let _ = done_tx.send(result);
    });
    Collection {
        handle,
        rx,
        main_tx,
        done: Some(done_rx),
    }
}

/// Where the generated batches are committed (and pushed).
pub(crate) struct Upload<'a> {
    pub(crate) repo: &'a SigmaRepo,
    pub(crate) branch: &'a str,
    /// Set once the working branch has been pushed.
    pub(crate) branch_pushed: bool,
    /// Batches whose commit (or push) failed. Their files are on disk; the
    /// batches are sent again with the next upload, and the final flush.
    pub(crate) unsent: Vec<(Uuid, Vec<String>)>,
}

impl Upload<'_> {
    fn send(
        &mut self,
        batches: Vec<(Uuid, Vec<String>)>,
        should_abort: &dyn Fn() -> bool,
    ) -> Result<PushStatus> {
        let Self {
            repo,
            branch,
            branch_pushed,
            unsent,
        } = self;
        let upload = |batches: &[(Uuid, Vec<String>)]| {
            upload_regression(repo, batches.to_vec(), branch_pushed, branch, should_abort)
        };
        send_with(unsent, batches, upload)
    }

    /// Record the correlation files a cycle wrote, so the next start-up
    /// keeps them on disk (issue #316). A failure is logged: the files are
    /// already written, and the next capture writes them again.
    fn keep_local(&mut self, files: &[String]) {
        if let Err(e) = self.repo.keep_local_files(files) {
            warn!(
                "Failed to record {} local regression file(s): {e}",
                files.len()
            );
        }
    }

    /// The rule ids of the batches that could not be sent.
    pub(crate) fn unsent_rules(&self) -> Vec<Uuid> {
        let mut rules: Vec<Uuid> = self.unsent.iter().map(|(id, _)| *id).collect();
        rules.sort();
        rules.dedup();
        rules
    }
}

/// Send `batches` and the batches a previous upload could not send (`unsent`),
/// through `upload`, which reports through [`UploadReport`]. A failed upload
/// leaves every batch in `unsent`; a stop requested during an upload leaves
/// the batches it did not commit there, so nothing is lost between two
/// attempts.
pub(crate) fn send_with(
    unsent: &mut Vec<(Uuid, Vec<String>)>,
    batches: Vec<(Uuid, Vec<String>)>,
    upload: impl FnOnce(&[(Uuid, Vec<String>)]) -> Result<UploadReport>,
) -> Result<PushStatus> {
    let mut pending = std::mem::take(unsent);
    pending.extend(batches);
    if pending.is_empty() {
        return Ok(PushStatus::CommittedOnly);
    }
    match upload(&pending) {
        Ok((status, uncommitted)) => {
            *unsent = uncommitted;
            Ok(status)
        }
        Err(e) => {
            *unsent = pending;
            Err(e)
        }
    }
}

/// What [`drive`] hands back when it returns.
///
/// A live collector that ends with an error stops the loop: nothing is left
/// to produce events. The error is returned for `run_with_cli` to propagate
/// after the final flush.
pub(crate) struct Driven {
    /// The pipeline for the final flush; `None` when a generation task
    /// panicked and took it down.
    pub(crate) pipeline: Option<Pipeline>,
    /// The collector's error when it ended mid-run.
    pub(crate) collector_error: Option<ProducerError>,
    /// Why a generation task failed, when one panicked: the pipeline is
    /// then gone, and the run ends with an error.
    pub(crate) failure: Option<String>,
}

/// Loop options: capture mode and optional cycle bound.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LoopOptions {
    /// Live (streaming) capture, as opposed to a one-shot input.
    pub(crate) live: bool,
    /// Stop after this many cycles (`--max-runs`).
    pub(crate) max_runs: Option<u32>,
}

/// Feed events to `pipeline` and generate a batch every [`CYCLE`] until
/// shutdown, the end of a one-shot input, `max_runs` cycles, a generation
/// panic or, in live mode, a collector failure. Every cycle is recorded in
/// `monitor` (counters, source losses) and one more record is written by
/// [`final_flush`], which reports a generation failure in it when there was one.
pub(crate) async fn drive(
    options: LoopOptions,
    pipeline: Pipeline,
    collection: &mut Collection,
    shutdown_tx: &watch::Sender<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
    upload: &mut Upload<'_>,
    monitor: &mut Monitor,
) -> Driven {
    let LoopOptions { live, max_runs } = options;
    let mut collector_done = if live { collection.done.take() } else { None };
    let mut interval = tokio::time::interval(CYCLE);
    if !live {
        // One-shot (e.g. EVTX file input): generate periodically to bound
        // memory usage, without bursts of catch-up cycles.
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    }
    interval.tick().await; // skip immediate first tick

    // Taken by the generation task each cycle and put back when it returns;
    // `None` while generating (events buffer in the channel meanwhile) or
    // after a fatal generation failure.
    let mut slot = Some(pipeline);
    let mut runs: u32 = 0;
    let mut dropped_while_generating = 0u64;
    let mut collector_error = None;
    let mut failure = None;
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                info!("Shutting down…");
                break;
            }
            // Live only: `collector_done` is handed in by `run_with_cli`.
            result = async {
                match collector_done.as_mut() {
                    Some(done) => done.await.ok(),
                    None => std::future::pending().await,
                }
            }, if collector_done.is_some() => {
                collector_done = None;
                match result {
                    Some(Err(e)) => {
                        error!("Collector failed: {}", e);
                        collector_error = Some(e);
                    }
                    // A live collector that returns has nothing more to produce:
                    // the loop would otherwise idle on the channel the caller
                    // keeps open, cycle after cycle.
                    Some(Ok(())) => {
                        warn!("Collector finished — no source is left to produce events");
                    }
                    None => continue,
                }
                break;
            }
            event = collection.rx.recv() => {
                // `None`: the one-shot collector finished (channel closed);
                // it should not happen in live mode.
                let Some(event) = event else { break };
                monitor.event_received();
                if let Some(pipeline) = slot.as_mut() {
                    if live && tracing::enabled!(tracing::Level::DEBUG) {
                        let product = event.event_json.get("product").map(|v| v.to_string());
                        tracing::debug!("event received (product={:?})", product);
                    }
                    pipeline.engine.put_event(event);
                } else {
                    // Not reached while generation is awaited inline below
                    // (events buffer in the channel meanwhile); kept for a
                    // generation that would run concurrently with the loop.
                    dropped_while_generating += 1;
                    monitor.event_dropped();
                    if dropped_while_generating == 1 {
                        warn!("Pipeline generation in progress — incoming events will be dropped until generation completes");
                    }
                }
            }
            _ = interval.tick() => {
                let Some(taken) = slot.take() else {
                    continue;
                };
                let started = Instant::now();
                match tokio::task::spawn_blocking(move || process_and_generate(taken)).await {
                    Ok((returned, generation)) => {
                        let generation_ms = started.elapsed().as_millis() as u64;
                        upload.keep_local(&generation.local_files);
                        slot = Some(returned);
                        runs += 1;
                        if live {
                            info!("Cycle {} completed", runs);
                        } else {
                            info!("One-shot cycle {} completed", runs);
                        }

                        if dropped_while_generating > 0 {
                            warn!("Dropped {} events while pipeline was generating", dropped_while_generating);
                            dropped_while_generating = 0;
                        }

                        if let Some(pipeline) = slot.as_ref() {
                            let stats = pipeline.engine.stats();
                            let sample = CycleSample {
                                generation_ms,
                                events_processed: stats.events_processed,
                                alerts_generated: stats.alerts_generated,
                                matched: generation.outcome.matched,
                                retired: generation.outcome.retired,
                                active: pipeline.engine.rule_count(),
                                files_written: generation.outcome.files_written,
                            };
                            if let Err(e) = monitor.record(false, &sample, None) {
                                warn!("Diagnostics record not written: {e:#}");
                            }
                        }

                        if !generation.batches.is_empty() {
                            let result = if live {
                                let shutdown = shutdown_rx.clone();
                                upload.send(generation.batches, &move || *shutdown.borrow())
                            } else {
                                upload.send(generation.batches, &|| false)
                            };
                            if let Err(e) = result {
                                // The files are on disk and the batch is kept for
                                // the next upload: nothing of this cycle is lost.
                                warn!(
                                    "The regression data of this cycle was not committed/pushed: {e}. \
                                     It is sent again with the next upload"
                                );
                            }
                        }
                    }
                    Err(e) => {
                        error!("Generation task failed (panicked): {}", e);
                        failure = Some(format!("generation task panicked: {e}"));
                        let _ = shutdown_tx.send(true);
                        break;
                    }
                }

                if let Some(limit) = max_runs
                    && runs >= limit {
                    info!("Reached max-runs limit ({}), shutting down", limit);
                    let _ = shutdown_tx.send(true);
                    break;
                }
            }
        }
    }
    Driven {
        pipeline: slot,
        collector_error,
        failure,
    }
}

/// Stop the collector, drain the events left in the channel and generate and
/// upload the last batch.
///
/// The promised last commit/push is never aborted. When `propagate` is false
/// (live mode) an upload error is logged and the run still ends cleanly: the
/// generated files persist on disk and are retried on the next run. One-shot
/// inputs propagate it to preserve the process exit code.
pub(crate) async fn final_flush(
    collection: Collection,
    pipeline: Option<Pipeline>,
    upload: &mut Upload<'_>,
    propagate: bool,
    monitor: &mut Monitor,
    // Why a generation task failed before the flush, when one panicked.
    failure: Option<&str>,
) -> Result<()> {
    info!("Final flush — draining remaining events");
    let Collection {
        handle,
        mut rx,
        main_tx,
        done: _,
    } = collection;
    let collector_abort = handle.abort_handle();
    match tokio::time::timeout(COLLECTOR_STOP, async {
        // Drop the sender reference held by the main task so the channel
        // closes as soon as the collector stops — this lets the drain
        // complete immediately instead of waiting for the 5s timeout.
        drop(main_tx);
        handle.await
    })
    .await
    {
        Ok(join_result) => {
            if let Err(e) = join_result {
                warn!("Collector task join error: {}", e);
            }
        }
        Err(_) => {
            warn!(
                "Collector did not stop within {:?} — aborting",
                COLLECTOR_STOP
            );
            collector_abort.abort();
        }
    }

    // A generation task took the pipeline down: nothing is left to flush.
    let Some(mut pipeline) = pipeline else {
        let failure = failure.unwrap_or("generation state lost");
        error!(
            "{failure} — skipping the final flush: the buffered events and the pending regression data are lost"
        );
        if let Err(e) = monitor.record(true, &CycleSample::default(), Some(failure)) {
            warn!("Diagnostics final record not written: {e:#}");
        }
        anyhow::bail!("{failure}: the run ends with an error");
    };

    if tokio::time::timeout(DRAIN_STOP, async {
        while let Some(event) = rx.recv().await {
            monitor.event_received();
            pipeline.engine.put_event(event);
        }
    })
    .await
    .is_err()
    {
        warn!(
            "Event drain timed out — dropping {} buffered events",
            rx.len()
        );
    }
    drop(rx);

    let started = Instant::now();
    let batches = match tokio::task::spawn_blocking(move || process_and_generate(pipeline)).await {
        Ok((pipeline, generation)) => {
            let generation_ms = started.elapsed().as_millis() as u64;
            upload.keep_local(&generation.local_files);
            let stats = pipeline.engine.stats();
            let sample = CycleSample {
                generation_ms,
                events_processed: stats.events_processed,
                alerts_generated: stats.alerts_generated,
                matched: generation.outcome.matched,
                retired: generation.outcome.retired,
                active: pipeline.engine.rule_count(),
                files_written: generation.outcome.files_written,
            };
            if let Err(e) = monitor.record(true, &sample, None) {
                warn!("Diagnostics final record not written: {e:#}");
            }
            generation.batches
        }
        Err(e) => {
            let failure = format!("final generation task panicked: {e}");
            error!("{failure}");
            if let Err(e) = monitor.record(true, &CycleSample::default(), Some(&failure)) {
                warn!("Diagnostics final record not written: {e:#}");
            }
            anyhow::bail!("{failure}: the run ends with an error");
        }
    };
    // Nothing new to send, and nothing left by a cycle: done.
    if batches.is_empty() && upload.unsent.is_empty() {
        return Ok(());
    }
    if propagate {
        upload.send(batches, &|| false)?;
    } else if let Err(e) = upload.send(batches, &|| false) {
        error!("Final flush failed to commit/push regression data: {}", e);
    }
    Ok(())
}
