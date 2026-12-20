// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Runner orchestration layer: wires collectors, the detection engine, and
//! output sinks into the continuous or one-shot collection loop.
//!
//! The [`CollectorKind`] trait is the contract between input crates and the
//! runner. Implementors only need the data models from [`sigmacatch_core`]
//! and the [`ChannelResolver`] interface; they never depend on the concrete
//! detection engine.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::Result;
use sigmacatch_core::config::{CliArgs, Config, parse_args};
use sigmacatch_core::exchange::ChannelResolver;
use sigmacatch_core::regression::{DataFormat, RegressionSink, RegressionSinkFactory};
use sigmacatch_core::repo::SigmaRepo;
use sigmacatch_core::rule::SigmahqRules;
use sigmacatch_core::types::{Event, EventProducer};
use sigmacatch_detection::{CorrelationOptions, DetectionEngine};
use tokio::signal;
use tokio::sync::mpsc;
use tracing::{error, info, warn};
use uuid::Uuid;

/// Collector-specific behaviour injected by each binary.
pub trait CollectorKind {
    /// Binary name used in log messages.
    fn name(&self) -> &'static str;

    /// Short description of the collection mode (startup log).
    fn mode(&self) -> String;

    /// Channels to collect, or `None` when the collector does not need channel
    /// resolution (e.g. Linux). `Some(empty)` means nothing to collect (early exit).
    fn channels(
        &self,
        resolver: &dyn ChannelResolver,
        custom_map: &HashMap<String, String>,
    ) -> Option<Vec<String>>;

    /// Build the collector for the resolved channels.
    ///
    /// Returns an error when the collector cannot be started (for example,
    /// the eBPF probe object fails to load); the runner then aborts before
    /// entering the collection loop.
    fn build(&self, channels: &[String]) -> Result<Box<dyn EventProducer>>;

    /// Regression data format written for this collector's events:
    /// [`DataFormat::Evtx`] (Windows Winevt) or [`DataFormat::Log`]
    /// (non-EVTX, e.g. auditd).
    fn regression_format(&self) -> DataFormat {
        DataFormat::Evtx
    }

    /// SigmaHQ `product` of the rules this collector can match. The runner
    /// uses it as the rule filter product so platform-specific collectors load
    /// the correct rule set by default.
    fn rule_product(&self) -> &'static str {
        "windows"
    }

    /// Whether this collector emits live (streaming) events.
    ///
    /// When `true` (the default), the drive loop uses a 30-second generation
    /// interval and a stop-file poller. When `false` (one-shot mode, e.g. EVTX
    /// file input), the loop runs until the channel closes: it keeps the same
    /// 30-second generation cycle (and `--max-runs` still bounds it) but has no
    /// stop-file poller.
    fn live_capture(&self) -> bool {
        true
    }

    /// Whether the runner should propagate the final-flush error to the caller
    /// (exit with error code) or log it and exit cleanly. Defaults to
    /// `!live_capture()`: one-shot collectors propagate, live collectors log.
    /// Implementors may override if their error-handling strategy differs from
    /// their collection mode.
    fn propagate_final_flush_error(&self) -> bool {
        !self.live_capture()
    }
}

#[cfg(windows)]
fn setup_console() {
    use windows::Win32::System::Console::*;
    // SAFETY: console codepage/mode APIs are safe to call; the handle from
    // GetStdHandle is either valid or the subsequent calls no-op on error.
    unsafe {
        let _ = SetConsoleOutputCP(65001);
        if let Ok(handle) = GetStdHandle(STD_OUTPUT_HANDLE) {
            let mut mode = CONSOLE_MODE::default();
            if GetConsoleMode(handle, &mut mode).is_ok() {
                mode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
                let _ = SetConsoleMode(handle, mode);
            }
        }
    }
}

/// Today's date as `YYYYMMDD` in the local timezone — the default working
/// branch suffix (`sigmacatch/<date>`). Falls back to UTC when the local
/// offset is indeterminate (host without a usable timezone database), which
/// matches what `chrono::Local::now()` did.
fn local_today_compact() -> String {
    let today =
        time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    format!(
        "{:04}{:02}{:02}",
        today.year(),
        today.month() as u8,
        today.day()
    )
}

/// Detection + generation state owned by the main loop. Moved as a whole into
/// `spawn_blocking` for each generation cycle so a slow data write
/// (`EvtExportLog` retries block for up to ~17s per failing rule) never
/// freezes the async runtime: collection keeps buffering into the channel.
pub struct Pipeline {
    /// Detection engine holding the buffered events.
    pub engine: DetectionEngine,
    /// Active rule set, pruned when a rule's data is committed.
    pub rules: SigmahqRules,
    /// Output sink driven by the generation cycle.
    pub regression: Box<dyn RegressionSink>,
}

/// Bootstrap the sigma git repository and the shared regression handler
/// (working branch from `git.working_branch`/`--branch`, falling back to
/// `sigmacatch/<date>`; remote checks, repo + regression state).
///
/// Single source of truth for the bootstrap sequence shared by the continuous
/// runner (`run`) and the one-shot `--evtx` input (AD-6). Returns the
/// configured repo, the derived branch name and the loaded regression handler;
/// the caller still applies its own regression configuration (author, format,
/// skip handling, …) and owns the resolved `sigma_repo_path`.
pub async fn bootstrap_repo_regression(
    config: &Config,
    sigma_repo_path: &Path,
    factory: &dyn RegressionSinkFactory,
) -> Result<(SigmaRepo, String, Box<dyn RegressionSink>)> {
    let fork_url = config
        .git
        .fork_repo_url
        .clone()
        .map(|url| url.trim().to_string())
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| format!("git@github.com:{}/sigma.git", config.git.author));
    let mut sigma_repo = SigmaRepo::new();
    sigma_repo.set_repo_path(sigma_repo_path.to_path_buf());
    sigma_repo.set_info_user(&config.git.author, &config.git.email);
    sigma_repo.set_info_ssh(config.git.ssh_key_path.as_deref());
    sigma_repo.set_fork_url(fork_url.clone());

    if config.git.needs_network()
        && let Err(e) =
            sigmacatch_core::repo::ensure_ssh_host_config(config.git.ssh_key_path.as_deref())
    {
        warn!("Failed to write SSH host-config: {e}");
    }

    if let Some(ref key_path) = config.git.ssh_key_path {
        sigma_repo.set_signing_key(Some(std::path::PathBuf::from(key_path)));
    }

    sigma_repo.set_git_operations(config.git.is_offline(), config.git.is_contrib());
    sigma_repo.set_clone_optimizations(
        config.git.shallow_clone,
        config.git.sparse_checkout,
        config.git.clone_timeout_secs,
        config.git.fetch_timeout_secs,
        config.git.max_retries,
    );

    if config.git.is_offline() {
        info!(
            "Offline mode: all git operations skipped — on-disk files used as-is (no commit/push)"
        );
    }
    if config.git.is_contrib() {
        info!("Contrib mode: push enabled — will push to {fork_url}");
    } else {
        info!("No-contrib mode: push disabled — commits will be local only");
    }

    let branch_name = match config.git.working_branch.as_deref() {
        Some(name) if !name.trim().is_empty() => name.trim().to_string(),
        _ => format!("sigmacatch/{}", local_today_compact()),
    };
    info!("Branch name: {branch_name}");

    sigma_repo
        .set_remote_url(config.git.sigma_repo_url.clone())
        .await?;
    sigma_repo.set_working_branch(branch_name.clone())?;
    sigma_repo.check_remote_working_branch()?;

    let regression = factory
        .build(&sigma_repo_path.join("regression_data"))
        .map_err(|e| anyhow::anyhow!("Failed to load regression data: {e}"))?;

    Ok((sigma_repo, branch_name, regression))
}

/// Run the sigmacatch pipeline with the given collector.
pub async fn run<C: CollectorKind>(kind: &C, factory: &dyn RegressionSinkFactory) -> Result<()> {
    let cli = parse_args();
    run_with_cli(kind, cli, PathBuf::from("config.yaml"), factory).await
}

/// Run the sigmacatch pipeline with an explicit parsed CLI and config path.
///
/// Split from [`run`] so tests and embedders can drive the shared pipeline
/// loop (AD-6) without touching the process argv — the winevt live input, the
/// one-shot `--evtx` input and the Linux collectors all reach this code.
pub async fn run_with_cli<C: CollectorKind>(
    kind: &C,
    cli: CliArgs,
    config_path: PathBuf,
    factory: &dyn RegressionSinkFactory,
) -> Result<()> {
    let mut config = if cli.dry_run {
        // Dry-run never creates config.yaml and skips git validation — only the
        // `./sigma` rules need to load, so no on-disk state is required.
        Config::load_for_dry_run(&config_path, &cli)?
    } else {
        Config::load_with_cli(&config_path, &cli)?
    };

    // Ensure the rule filter targets the product this collector can actually
    // match (e.g. linux collectors need linux rules). An explicit
    // `filter.product` in config.yaml wins: the collector product is only the
    // default when the user did not choose one.
    config.apply_collector_product_default(kind.rule_product());

    if cli.dry_run {
        // Before logger init: dry-run must leave zero on-disk state, not even logs/.
        return run_dry(&config);
    }

    if cli.all_rules {
        info!("All-rules mode enabled — skip set will be empty");
    }

    #[cfg(windows)]
    setup_console();

    let _guard = sigmacatch_core::logging::init(&config, cli.verbose)?;

    info!("Sigma Regression Generator v{}", env!("CARGO_PKG_VERSION"));

    info!(
        "{} started for {} <{}>",
        kind.name(),
        config.git.author,
        config.git.email
    );

    config.ensure_dirs()?;
    let sigma_repo_path = Path::new(&config.git.sigma_repo_path).to_path_buf();
    let (sigma_repo, branch_name, mut regression) =
        bootstrap_repo_regression(&config, &sigma_repo_path, factory).await?;
    let push_branch = branch_name.clone();

    regression.set_author(config.git.author.clone());
    regression.set_max_failed_cycles(config.regression.max_failed_cycles);
    regression.set_format(kind.regression_format());
    regression.set_add_json_output(config.regression.add_json_output);

    let existing_rules: HashSet<Uuid> = if cli.all_rules {
        HashSet::new()
    } else {
        let mut existing: HashSet<Uuid> = regression.active_rule_ids().into_iter().collect();
        if !existing.is_empty() {
            info!(
                "{} rules with existing regression data (skipped)",
                existing.len()
            );
        }
        if !config.git.is_offline() {
            match sigma_repo
                .pending_regression_rule_ids(sigmacatch_core::evtx_reader::evtx_blob_has_records)
            {
                Ok(pending) => {
                    if !pending.is_empty() {
                        let before = existing.len();
                        existing.extend(pending);
                        info!(
                            "{} rules with regression data on pending sigmacatch/* branches (skipped)",
                            existing.len() - before
                        );
                    }
                }
                Err(e) => {
                    warn!(
                        "Failed to scan pending sigmacatch/* branches for existing regression data: {}",
                        e
                    );
                }
            }
        }
        existing
    };

    let mut rules = SigmahqRules::new_from_path_with_correlations(
        &sigma_repo_path,
        correlation_load_config(&config),
    )?;

    rules.remove_ids(&existing_rules);

    config.filter.normalize();
    let rules = rules.filter(config.filter.clone());
    let stats = rules.stats();

    info!(
        "Loaded {} rules ({} skipped by existing regression, {} filtered by product, {} filtered by status, {} filtered by level, {} filtered by author, {} rule files failed to parse, {} rules ignore their timeframe, {} correlation rules dropped, {} correlations kept, {} correlation rules skipped, {} filter rules dropped, {} generic network rules out of scope)",
        stats.rules_loaded,
        existing_rules.len(),
        stats.rules_filtered_product,
        stats.rules_filtered_status,
        stats.rules_filtered_level,
        stats.rules_filtered_author,
        stats.rules_parse_failed,
        stats.rules_timeframe_ignored,
        stats.correlation_rules_dropped,
        stats.correlations_loaded,
        stats.correlation_rules_skipped_deadman
            + stats.correlation_rules_skipped_timespan
            + stats.correlation_rules_skipped_event_count
            + stats.correlation_rules_skipped_unsupported
            + stats.correlation_rules_filtered,
        stats.filter_rules_dropped,
        stats.network_rules_out_of_scope,
    );

    if stats.rules_loaded == 0 {
        anyhow::bail!(
            "0 rules loaded — the filter config (product={}, min_status={:?}, min_level={:?}, author={:?}) is too restrictive. \
             Adjust filter.* filters in config.yaml or load rules with matching metadata.",
            config.filter.product,
            config.filter.min_status,
            config.filter.min_level,
            config.filter.author,
        );
    }

    let custom_map = sigmacatch_core::config::load_custom_channel_mapping(
        PathBuf::from("custom_channels.yaml").as_path(),
    );
    let mut engine = DetectionEngine::new_with_correlation_options(
        &rules,
        config.hir_cache.as_ref().map(PathBuf::from),
        &config.engine,
        &config.placeholders,
        correlation_options(&config),
    )?;
    engine.set_live_correlation_clock(kind.live_capture());
    let cycle_channels = match kind.channels(&engine, &custom_map) {
        Some(channels) => {
            if channels.is_empty() {
                warn!("0 channels resolved — nothing to collect");
                return Ok(());
            }
            channels
        }
        None => Vec::new(),
    };

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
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
    if kind.live_capture() && !config.stop_file.is_empty() {
        let stop_tx = shutdown_tx.clone();
        let stop_rx = shutdown_rx.clone();
        let stop_file = config.stop_file.clone();
        let poll = std::time::Duration::from_millis(500);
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

    let output_base = sigma_repo_path.join("regression_data");

    sigmacatch_core::regression::clean_partial_artifacts(&output_base);

    // 10 000 events of headroom is ~10x less buffered memory than the old
    // 100 000 cap while keeping the same backpressure semantics: the
    // collector blocks on `try_send`/`blocking_send` once the channel fills,
    // and the 30 s generation cycles drain it well before a live channel
    // fills 10 000 events.
    let (tx, mut rx) = mpsc::channel::<Event>(10_000);
    let collector_stop = shutdown_rx.clone();
    let collector = kind.build(&cycle_channels)?;
    // In live mode keep a clone of the sender so the channel stays open after
    // the collector finishes (the final-flush drain closes it later).  In
    // one-shot mode the sender moves into the collector — when its run()
    // returns the sender is dropped and `rx.recv()` yields None to signal
    // completion.
    let main_tx = if kind.live_capture() {
        Some(tx.clone())
    } else {
        None
    };
    let collector_handle = tokio::spawn(async move {
        if let Err(e) = collector.run(tx, collector_stop).await {
            warn!("Collector finished with error: {}", e);
        }
    });
    info!(
        "{} started ({})",
        kind.name(),
        if kind.live_capture() {
            "live capture"
        } else {
            "one-shot EVTX"
        }
    );

    let mut branch_pushed = false;
    let max_runs = cli.max_runs;
    let mut runs_completed: u32 = 0;

    // Taken by the generation task each cycle and put back when it returns;
    // `None` while generating (events buffer in the channel meanwhile) or
    // after a fatal generation failure.
    let mut pipeline_slot: Option<Pipeline> = Some(Pipeline {
        engine,
        rules,
        regression,
    });

    if kind.live_capture() {
        // ── Live capture: generation at 30 s intervals ────────────────────
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        interval.tick().await; // skip immediate first tick
        let mut dropped_while_generating = 0u64;
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    info!("Shutting down…");
                    break;
                }
                event = rx.recv() => {
                    match event {
                        Some(event) => {
                            if let Some(pipeline) = pipeline_slot.as_mut() {
                                if tracing::enabled!(tracing::Level::DEBUG) {
                                    let product =
                                        event.event_json.get("product").map(|v| v.to_string());
                                    tracing::debug!("event received (product={:?})", product);
                                }
                                pipeline.engine.put_event(event);
                            } else {
                                // Pipeline is being generated; log and count dropped events.
                                dropped_while_generating += 1;
                                if dropped_while_generating == 1 {
                                    warn!("Pipeline generation in progress — incoming events will be dropped until generation completes");
                                }
                            }
                        }
                        None => break, // channel closed (should not happen in live mode)
                    }
                }
                _ = interval.tick() => {
                    let Some(taken) = pipeline_slot.take() else {
                        continue;
                    };
                    match tokio::task::spawn_blocking(move || process_and_generate(taken)).await {
                        Ok((returned, batches)) => {
                            pipeline_slot = Some(returned);
                            runs_completed += 1;
                            info!("Cycle {} completed", runs_completed);

                            if dropped_while_generating > 0 {
                                warn!("Dropped {} events while pipeline was generating", dropped_while_generating);
                                dropped_while_generating = 0;
                            }

                            if !batches.is_empty() {
                                let shutdown = shutdown_rx.clone();
                                let _ = upload_regression(
                                    &sigma_repo,
                                    batches,
                                    &mut branch_pushed,
                                    &push_branch,
                                    &move || *shutdown.borrow(),
                                );
                            }
                        }
                        Err(e) => {
                            error!("Generation task failed (panicked): {}", e);
                            let _ = shutdown_tx.send(true);
                            break;
                        }
                    }

                    if let Some(limit) = max_runs
                        && runs_completed >= limit {
                        info!("Reached max-runs limit ({}), shutting down", limit);
                        let _ = shutdown_tx.send(true);
                        break;
                    }
                }
            }
        }
    } else {
        // ── One-shot (e.g. EVTX file input): run until channel closes ─────
        // Generate periodically to bound memory usage.
        let mut one_shot_interval = tokio::time::interval(std::time::Duration::from_secs(30));
        one_shot_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        one_shot_interval.tick().await; // skip immediate first tick
        let mut one_shot_runs: u32 = 0;
        let mut dropped_while_generating = 0u64;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    info!("Shutting down…");
                    break;
                }
                event = rx.recv() => {
                    match event {
                        Some(event) => {
                            if let Some(pipeline) = pipeline_slot.as_mut() {
                                pipeline.engine.put_event(event);
                            } else {
                                dropped_while_generating += 1;
                                if dropped_while_generating == 1 {
                                    warn!("Pipeline generation in progress — incoming events will be dropped until generation completes");
                                }
                            }
                        }
                        None => break, // collector finished (channel closed)
                    }
                }
                _ = one_shot_interval.tick() => {
                    let Some(taken) = pipeline_slot.take() else {
                        continue;
                    };
                    match tokio::task::spawn_blocking(move || process_and_generate(taken)).await {
                        Ok((returned, batches)) => {
                            pipeline_slot = Some(returned);
                            one_shot_runs += 1;
                            info!("One-shot cycle {} completed", one_shot_runs);

                            if dropped_while_generating > 0 {
                                warn!("Dropped {} events while pipeline was generating", dropped_while_generating);
                                dropped_while_generating = 0;
                            }

                            if !batches.is_empty() {
                                let _ = upload_regression(
                                    &sigma_repo,
                                    batches,
                                    &mut branch_pushed,
                                    &push_branch,
                                    &|| false,
                                );
                            }
                        }
                        Err(e) => {
                            error!("Generation task failed (panicked): {}", e);
                            let _ = shutdown_tx.send(true);
                            break;
                        }
                    }

                    if let Some(limit) = max_runs
                        && one_shot_runs >= limit {
                        info!("Reached max-runs limit ({}), shutting down", limit);
                        let _ = shutdown_tx.send(true);
                        break;
                    }
                }
            }
        }
    }

    info!("Final flush — draining remaining events");
    let collector_stop = std::time::Duration::from_secs(10);
    let collector_abort = collector_handle.abort_handle();
    match tokio::time::timeout(collector_stop, async {
        // Drop the sender reference held by the main task so the channel
        // closes as soon as the collector stops — this lets the drain
        // complete immediately instead of waiting for the 5s timeout.
        drop(main_tx);
        collector_handle.await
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
                collector_stop
            );
            collector_abort.abort();
        }
    }

    let Some(mut pipeline) = pipeline_slot.take() else {
        warn!("Generation state lost — skipping final flush");
        info!("{} finished", kind.name());
        return Ok(());
    };

    let drain_stop = std::time::Duration::from_secs(5);
    match tokio::time::timeout(drain_stop, async {
        while let Some(event) = rx.recv().await {
            pipeline.engine.put_event(event);
        }
    })
    .await
    {
        Ok(()) => {}
        Err(_) => {
            warn!(
                "Event drain timed out — dropping {} buffered events",
                rx.len()
            );
        }
    }
    drop(rx);

    let batches = match tokio::task::spawn_blocking(move || process_and_generate(pipeline)).await {
        Ok((_, batches)) => batches,
        Err(e) => {
            error!("Final generation task failed (panicked): {}", e);
            Vec::new()
        }
    };
    if !batches.is_empty() {
        // Final flush: never abort the promised last commit/push.
        // Live mode: log errors and exit cleanly (generated files persist on disk;
        // will be retried on next run if push failed).
        // One-shot mode: propagate to preserve the process exit code.
        if kind.propagate_final_flush_error() {
            upload_regression(
                &sigma_repo,
                batches,
                &mut branch_pushed,
                &push_branch,
                &|| false,
            )?;
        } else {
            if let Err(e) = upload_regression(
                &sigma_repo,
                batches,
                &mut branch_pushed,
                &push_branch,
                &|| false,
            ) {
                error!("Final flush failed to commit/push regression data: {}", e);
            }
        }
    }

    info!("{} finished", kind.name());
    Ok(())
}

/// Correlation-loading limits derived from the `regression` config section.
fn correlation_load_config(config: &Config) -> SigmahqRulesCorrelationConfig {
    SigmahqRulesCorrelationConfig {
        enabled: config.regression.correlation,
        max_timespan_secs: config.regression.correlation_max_timespan_secs(),
        event_count_max: config.regression.event_count_max,
    }
}

/// Correlation runtime limits derived from the `regression` config section.
fn correlation_options(config: &Config) -> CorrelationOptions {
    CorrelationOptions {
        max_timespan_secs: config.regression.correlation_max_timespan_secs(),
        event_count_max: config.regression.event_count_max,
        ..CorrelationOptions::default()
    }
}

type SigmahqRulesCorrelationConfig = sigmacatch_core::rule::CorrelationLoadConfig;

/// -n/--dry-run: validate that the rules under the configured
/// `sigma_repo_path` (see config validation) load and that the detection
/// engine builds, without writing any regression data or performing any
/// git/network operation. Runs before the file logger is initialised, so it
/// uses stderr and creates no `logs/` directory.
fn run_dry(config: &Config) -> Result<()> {
    eprintln!(
        "Dry-run mode enabled — validating rules from {}",
        config.git.sigma_repo_path
    );

    let rules = SigmahqRules::new_from_path_with_correlations(
        Path::new(&config.git.sigma_repo_path),
        correlation_load_config(config),
    )?;
    let rules = rules.filter(config.filter.clone());
    let stats = rules.stats();

    if stats.rules_loaded == 0 {
        anyhow::bail!(
            "0 rules loaded — the filter config (product={}, min_status={:?}, min_level={:?}, author={:?}) is too restrictive. \
             Adjust filter.* filters in config.yaml or load rules with matching metadata.",
            config.filter.product,
            config.filter.min_status,
            config.filter.min_level,
            config.filter.author,
        );
    }

    // Honour the HIR cache like the real run path does, so a dry-run exercises
    // the cache instead of always recompiling. A cache that loads cleanly is
    // itself a validation; a rejected one is reported and recompiled.
    let hir_cache_path: Option<PathBuf> = config.hir_cache.as_ref().map(PathBuf::from);
    let engine = DetectionEngine::new_with_correlation_options(
        &rules,
        hir_cache_path.clone(),
        &config.engine,
        &config.placeholders,
        correlation_options(config),
    )?;
    eprintln!(
        "Dry-run OK — {} rules loaded ({} candidates), {} filtered by product, {} by status, {} by level, {} by author",
        stats.rules_loaded,
        stats.rules_total_candidate,
        stats.rules_filtered_product,
        stats.rules_filtered_status,
        stats.rules_filtered_level,
        stats.rules_filtered_author,
    );
    if let Some(path) = hir_cache_path {
        eprintln!("HIR cache: {}", path.display());
    }
    if !engine.skipped_rules().is_empty() {
        // Not a failure: the specification requires rejecting a rule whose
        // placeholders cannot be resolved, and the rest of the set still
        // loads. But such a rule is NOT being detected, so say so.
        for rule in engine.skipped_rules() {
            let source = rule.path.as_ref().map_or_else(
                || "<unknown path>".to_string(),
                |path| path.display().to_string(),
            );
            eprintln!("Skipped rule — {} ({source}): {}", rule.title, rule.reason);
        }
        eprintln!(
            "WARNING — {} rule(s) skipped: unresolved |expand placeholder; configure it under \
             'placeholders:' in config.yaml — those rules are NOT being detected",
            engine.skipped_rules().len()
        );
    }
    if stats.rules_parse_failed > 0 {
        // Not a failure: the remaining rules still load. But rules in the
        // skipped files are silently undetected, so say so loudly.
        eprintln!(
            "WARNING — {} rule file(s) failed to parse and were skipped; \
             their rules are NOT being detected (see the warnings above)",
            stats.rules_parse_failed
        );
    }
    if stats.rules_timeframe_ignored > 0 {
        eprintln!(
            "WARNING — {} rule(s) declare `detection.timeframe`, which sigmacatch \
             ignores: they match single events instead of aggregating over the window",
            stats.rules_timeframe_ignored
        );
    }
    if stats.correlation_rules_dropped > 0 {
        eprintln!(
            "WARNING — {} correlation rule(s) were dropped: correlation capture is \
             disabled (regression.correlation: false)",
            stats.correlation_rules_dropped
        );
    }
    if stats.correlations_loaded > 0 {
        eprintln!(
            "NOTE — {} correlation rule(s) were loaded and evaluated by the correlation engine; \
             their regression entries are written locally and excluded from automatic PRs \
             (issue #196)",
            stats.correlations_loaded
        );
    }
    let skipped_correlations = stats.correlation_rules_skipped_deadman
        + stats.correlation_rules_skipped_timespan
        + stats.correlation_rules_skipped_event_count
        + stats.correlation_rules_skipped_unsupported
        + stats.correlation_rules_filtered;
    if skipped_correlations > 0 {
        eprintln!(
            "WARNING — {} correlation rule(s) are not capturable: {} deadman, {} over \
             correlation_max_timespan, {} over event_count_max, {} unsupported absence shape, \
             {} filtered out with their base rule",
            skipped_correlations,
            stats.correlation_rules_skipped_deadman,
            stats.correlation_rules_skipped_timespan,
            stats.correlation_rules_skipped_event_count,
            stats.correlation_rules_skipped_unsupported,
            stats.correlation_rules_filtered,
        );
    }
    if stats.filter_rules_dropped > 0 {
        eprintln!(
            "WARNING — {} filter rule(s) were dropped: sigmacatch does not apply \
             global filter documents yet (see the warnings above)",
            stats.filter_rules_dropped
        );
    }
    if stats.network_rules_out_of_scope > 0 {
        eprintln!(
            "WARNING — {} rule(s) use the generic `category: network` logsource without \
             the `connection` or `dns` service; sigmacatch only routes those two services \
             to collected network telemetry — those rules will never match",
            stats.network_rules_out_of_scope
        );
    }
    Ok(())
}

/// Commit + push regression data rule by rule. On push failure the local branch
/// is rolled back to its pre-batch tip so an orphaned local commit cannot
/// diverge from the remote (which would cause `RejectNonFastForward` on the
/// next run). The generated files remain on disk and are regenerated at next
/// startup; without contrib the commits stay local.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PushStatus {
    /// Branch was pushed to remote.
    Pushed,
    /// Only local commits were made (no push).
    CommittedOnly,
}

fn upload_regression(
    sigma_repo: &SigmaRepo,
    batches: Vec<(Uuid, Vec<String>)>,
    branch_pushed: &mut bool,
    push_branch: &str,
    should_abort: &dyn Fn() -> bool,
) -> Result<PushStatus> {
    if batches.is_empty() {
        return Ok(PushStatus::CommittedOnly);
    }

    sigma_repo.upload_rule_batches(batches, should_abort)?;
    if sigma_repo.contrib_enabled() && !*branch_pushed {
        *branch_pushed = true;
        info!(
            "Branch '{}' pushed to origin. Next step: create PR at https://github.com/SigmaHQ/sigma/pulls",
            push_branch
        );
        Ok(PushStatus::Pushed)
    } else {
        Ok(PushStatus::CommittedOnly)
    }
}

/// Process buffered events and write every match through the sink. Returns the
/// pipeline (with retired rules removed) and the generated batches.
pub fn process_and_generate(mut pipeline: Pipeline) -> (Pipeline, Vec<(Uuid, Vec<String>)>) {
    pipeline.engine.process_events();
    let alerts = pipeline.engine.get_alerts();

    if alerts.is_empty() {
        return (pipeline, Vec::new());
    }

    pipeline.regression.begin_cycle();

    let unique_match_count = {
        let ids: std::collections::HashSet<&Uuid> = alerts.iter().map(|a| &a.rule_id).collect();
        ids.len()
    };

    info!(
        events_processed = pipeline.engine.stats().events_processed,
        matches_found = unique_match_count,
        alerts_count = alerts.len(),
        "evaluation complete"
    );

    let mut batches: Vec<(Uuid, Vec<String>)> = Vec::new();
    let mut retired_ids: Vec<Uuid> = Vec::new();
    // Base rules unlocked by a captured/blocked correlation that can now be
    // retired: their own regression entry is already written, or they are
    // internal base rules that never had one.
    let retire_unlocked = |engine: &DetectionEngine,
                           regression: &dyn RegressionSink,
                           unlocked: &[Uuid],
                           retired_ids: &mut Vec<Uuid>| {
        for id in unlocked {
            if !engine.is_locked_rule(id)
                && (regression.is_retired(id) || engine.is_internal_rule(id))
            {
                retired_ids.push(*id);
            }
        }
    };
    for alert in alerts {
        if alert.is_correlation() {
            if let Some(files) = pipeline.regression.add(&alert) {
                if files.is_empty() {
                    info!(
                        "Correlation {} already has complete regression data — marked captured",
                        alert.rule_id
                    );
                } else {
                    info!(
                        "Generated correlation regression data for {} ({} files, excluded from the PR)",
                        alert.rule_id,
                        files.len()
                    );
                }
                let locked_before = pipeline.engine.locked_rule_ids();
                pipeline.rules.remove_correlation(&alert.rule_id);
                pipeline.engine.mark_correlation_captured(&alert.rule_id);
                let locked_after = pipeline.engine.locked_rule_ids();
                let unlocked: Vec<Uuid> =
                    locked_before.difference(&locked_after).copied().collect();
                retire_unlocked(
                    &pipeline.engine,
                    pipeline.regression.as_ref(),
                    &unlocked,
                    &mut retired_ids,
                );
            }
            continue;
        }
        if let Some(files) = pipeline.regression.add(&alert) {
            batches.push((alert.rule_id, files));
            if pipeline.engine.is_locked_rule(&alert.rule_id) {
                info!(
                    "Rule {} is a base rule of an uncaptured correlation — kept in the engine",
                    alert.rule_id
                );
            } else {
                retired_ids.push(alert.rule_id);
            }
        }
    }

    let blocked = pipeline.regression.take_blocked();
    for id in &blocked {
        let locked_before = pipeline.engine.locked_rule_ids();
        pipeline.rules.remove_correlation(id);
        pipeline.engine.mark_correlation_captured(id);
        let locked_after = pipeline.engine.locked_rule_ids();
        let unlocked: Vec<Uuid> = locked_before.difference(&locked_after).copied().collect();
        retire_unlocked(
            &pipeline.engine,
            pipeline.regression.as_ref(),
            &unlocked,
            &mut retired_ids,
        );
    }
    retired_ids.extend(blocked);
    retired_ids.retain(|id| !pipeline.engine.is_locked_rule(id));

    if !retired_ids.is_empty() {
        for id in &retired_ids {
            pipeline.rules.remove_id(id);
        }
        let retired: HashSet<Uuid> = retired_ids.iter().copied().collect();
        if let Err(e) = pipeline.engine.retire_rules(&retired, &pipeline.rules) {
            warn!(
                "Failed to reload engine after retiring {} rules: {}",
                retired_ids.len(),
                e
            );
        }
    }

    let created_files: usize = batches.iter().map(|(_, files)| files.len()).sum();
    info!(
        regression_data_generated = created_files,
        rules_retired = retired_ids.len(),
        "batch complete"
    );
    (pipeline, batches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use sigmacatch_core::types::{Alert, EventProducer, ProducerError};
    use tempfile::tempdir;

    #[derive(Default)]
    struct TestSink;

    impl RegressionSink for TestSink {
        fn set_author(&mut self, _author: String) {}
        fn set_max_failed_cycles(&mut self, _cycles: u32) {}
        fn set_format(&mut self, _format: DataFormat) {}
        fn set_add_json_output(&mut self, _enabled: bool) {}
        fn active_rule_ids(&self) -> Vec<Uuid> {
            Vec::new()
        }
        fn is_empty(&self) -> bool {
            true
        }
        fn begin_cycle(&mut self) {}
        fn add(&mut self, _alert: &Alert) -> Option<Vec<String>> {
            None
        }
        fn take_blocked(&mut self) -> Vec<Uuid> {
            Vec::new()
        }
    }

    struct TestFactory;

    impl RegressionSinkFactory for TestFactory {
        fn build(&self, _path: &Path) -> Result<Box<dyn RegressionSink>> {
            Ok(Box::new(TestSink))
        }
    }

    /// sigma/rules/linux/builtin/sshd/lnx_sshd_susp_ssh.yml (keyword list kept
    /// verbatim; unused keywords trimmed to keep the fixture readable).
    const SSHD_RULE: &str = r#"title: Suspicious OpenSSH Daemon Error
id: e76b413a-83d0-4b94-8e4c-85db4a5b8bdc
status: test
description: Detects suspicious SSH / SSHD error messages that indicate a fatal or suspicious error that could be caused by exploiting attempts
references:
    - https://github.com/openssh/openssh-portable/blob/c483a5c0fb8e8b8915fad85c5f6113386a4341ca/ssherr.c
author: Florian Roth (Nextron Systems)
date: 2017-06-30
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    product: linux
    service: sshd
detection:
    keywords:
        - 'Corrupted MAC on input'
        - 'bad client public DH value'
    condition: keywords
falsepositives:
    - Unknown
level: medium
"#;

    fn make_rule_dir() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules_dir = sigma.join("rules");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(rules_dir.join("rule.yml"), SSHD_RULE).unwrap();
        (tmp, sigma)
    }

    struct DummyKind;

    struct DummyProducer;

    #[async_trait]
    impl EventProducer for DummyProducer {
        async fn run(
            self: Box<Self>,
            _tx: mpsc::Sender<Event>,
            _stop: tokio::sync::watch::Receiver<bool>,
        ) -> Result<(), ProducerError> {
            Ok(())
        }
    }

    impl CollectorKind for DummyKind {
        fn name(&self) -> &'static str {
            "dummy"
        }
        fn mode(&self) -> String {
            "test".to_string()
        }
        fn channels(
            &self,
            _resolver: &dyn ChannelResolver,
            _custom_map: &HashMap<String, String>,
        ) -> Option<Vec<String>> {
            Some(Vec::new())
        }
        fn build(&self, _channels: &[String]) -> Result<Box<dyn EventProducer>> {
            Ok(Box::new(DummyProducer))
        }
    }

    /// Defaults are the contract for the Windows (Evtx/live) and one-shot
    /// (Evtx/one-shot) collectors: wrong values here silently corrupt the
    /// contribution format or the final-flush exit code.
    #[test]
    fn collector_kind_defaults() {
        let (_tmp, sigma) = make_rule_dir();
        let rules = SigmahqRules::new_from_path(&sigma).unwrap();
        let engine = DetectionEngine::new(&rules).unwrap();
        let custom = HashMap::new();

        let kind = DummyKind;
        assert_eq!(kind.name(), "dummy");
        assert_eq!(kind.mode(), "test");
        assert_eq!(
            kind.channels(&engine, &custom),
            Some(Vec::<String>::new()),
            "dummy channels resolve to nothing to collect"
        );
        assert_eq!(kind.regression_format(), DataFormat::Evtx);
        assert!(kind.live_capture());
        assert!(!kind.propagate_final_flush_error());
    }

    #[test]
    fn upload_regression_empty_batches_is_noop() {
        let mut pushed = false;
        let status =
            upload_regression(&SigmaRepo::new(), Vec::new(), &mut pushed, "br", &|| false).unwrap();
        assert_eq!(status, PushStatus::CommittedOnly);
        assert!(!pushed);
    }

    #[tokio::test]
    async fn run_dry_validates_rules_without_writing() {
        let (_tmp, sigma) = make_rule_dir();
        let mut config = Config::default();
        config.git.sigma_repo_path = sigma.display().to_string();
        config.filter.product = "linux".to_string();

        run_dry(&config).expect("linux sshd rule must pass dry-run");

        let mut too_restrictive = Config::default();
        too_restrictive.git.sigma_repo_path = sigma.display().to_string();
        too_restrictive.filter.product = "windows".to_string();
        assert!(
            run_dry(&too_restrictive).is_err(),
            "0 rules loaded after filtering must bail"
        );
    }

    /// A rule the placeholder policy rejects is skipped, not fatal — the
    /// dry-run must still pass and report it (#129).
    #[tokio::test]
    async fn run_dry_tolerates_unresolved_placeholder_rule() {
        let (_tmp, sigma) = make_rule_dir();
        std::fs::write(
            sigma.join("rules").join("placeholder.yml"),
            r#"title: ADCS CDC Chase Certificate Request
id: cccccccc-cccc-4ccc-9ccc-cccccccccccc
status: test
author: Test
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4886
    Attributes|contains: 'cdc:'
  filter_main_known_cdcs:
    Attributes|contains|expand: '%known_cdcs%'
  condition: selection and not 1 of filter_main_*
"#,
        )
        .unwrap();

        let mut config = Config::default();
        config.git.sigma_repo_path = sigma.display().to_string();

        run_dry(&config).expect("a placeholder rejection must not fail the dry-run");
    }

    /// Correlation regression files are written but must never enter the PR
    /// batches; a captured correlation is retired and unlocks its base rules.
    #[test]
    fn process_and_generate_excludes_correlation_from_batches() {
        #[derive(Default)]
        struct CorrSink;
        impl RegressionSink for CorrSink {
            fn set_author(&mut self, _author: String) {}
            fn set_max_failed_cycles(&mut self, _cycles: u32) {}
            fn set_format(&mut self, _format: DataFormat) {}
            fn set_add_json_output(&mut self, _enabled: bool) {}
            fn active_rule_ids(&self) -> Vec<Uuid> {
                Vec::new()
            }
            fn is_empty(&self) -> bool {
                false
            }
            fn begin_cycle(&mut self) {}
            fn add(&mut self, alert: &Alert) -> Option<Vec<String>> {
                if alert.is_correlation() {
                    Some(vec!["info.yml".to_string()])
                } else {
                    None
                }
            }
            fn take_blocked(&mut self) -> Vec<Uuid> {
                Vec::new()
            }
        }

        let tmp = tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules_dir = sigma.join("rules");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(
            rules_dir.join("base.yml"),
            r#"title: Base
id: 11111111-1111-1111-1111-111111111111
status: stable
level: low
logsource:
  product: windows
detection:
  selection:
    EventID: 1
  condition: selection
"#,
        )
        .unwrap();
        std::fs::write(
            rules_dir.join("corr.yml"),
            r#"title: Corr
id: 55555555-5555-5555-5555-555555555555
status: experimental
correlation:
  type: event_count
  rules:
    - 11111111-1111-1111-1111-111111111111
  timespan: 5m
  condition:
    gte: 2
"#,
        )
        .unwrap();
        let rules = SigmahqRules::new_from_path_with_correlations(
            &sigma,
            sigmacatch_core::rule::CorrelationLoadConfig {
                enabled: true,
                max_timespan_secs: 900,
                event_count_max: 100,
            },
        )
        .unwrap();
        let engine = DetectionEngine::new_with_correlation_options(
            &rules,
            None,
            &sigmacatch_core::config::EngineConfig::default(),
            &std::collections::BTreeMap::new(),
            CorrelationOptions::default(),
        )
        .unwrap();
        let base_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
        assert!(engine.is_locked_rule(&base_id));

        let mut pipeline = Pipeline {
            engine,
            rules,
            regression: Box::new(CorrSink),
        };
        for sec in 1..=2 {
            let xml = format!(
                r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}}"/>
    <EventID>1</EventID>
    <TimeCreated SystemTime="2026-01-01T00:00:0{sec}Z"/>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <Computer>localhost</Computer>
  </System>
  <EventData><Data Name="Image">C:\Windows\System32\cmd.exe</Data></EventData>
</Event>"#
            );
            pipeline
                .engine
                .put_event(Event::from_xml(&xml).expect("synthetic XML parses"));
        }

        let (pipeline, batches) = process_and_generate(pipeline);
        assert!(
            batches.is_empty(),
            "correlation files must be excluded from the PR batches"
        );
        assert!(pipeline.rules.correlations().is_empty());
        assert!(!pipeline.engine.is_locked_rule(&base_id));
        assert!(!pipeline.engine.is_locked_rule(&corr_id));
    }

    /// Sink writing every detection alert (and reporting it retired), and
    /// either capturing or blocking every correlation.
    struct RetiringSink {
        block_correlations: bool,
        retired: HashSet<Uuid>,
        blocked: Vec<Uuid>,
    }

    impl RegressionSink for RetiringSink {
        fn set_author(&mut self, _author: String) {}
        fn set_max_failed_cycles(&mut self, _cycles: u32) {}
        fn set_format(&mut self, _format: DataFormat) {}
        fn set_add_json_output(&mut self, _enabled: bool) {}
        fn active_rule_ids(&self) -> Vec<Uuid> {
            Vec::new()
        }
        fn is_empty(&self) -> bool {
            false
        }
        fn begin_cycle(&mut self) {}
        fn add(&mut self, alert: &Alert) -> Option<Vec<String>> {
            if self.retired.contains(&alert.rule_id) {
                return None;
            }
            if alert.is_correlation() && self.block_correlations {
                self.blocked.push(alert.rule_id);
                self.retired.insert(alert.rule_id);
                return None;
            }
            self.retired.insert(alert.rule_id);
            Some(vec![format!("{}/info.yml", alert.rule_id)])
        }
        fn take_blocked(&mut self) -> Vec<Uuid> {
            std::mem::take(&mut self.blocked)
        }
        fn is_retired(&self, id: &Uuid) -> bool {
            self.retired.contains(id)
        }
    }

    /// Base rule `1111…` and an event_count ≥ 3 correlation `5555…` over it.
    fn correlation_pipeline(block_correlations: bool) -> (tempfile::TempDir, Pipeline) {
        let tmp = tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(
            rules_dir.join("base.yml"),
            "title: Base\nid: 11111111-1111-1111-1111-111111111111\nstatus: stable\nlevel: low\n\
             logsource:\n  product: windows\ndetection:\n  selection:\n    EventID: 1\n  \
             condition: selection\n",
        )
        .unwrap();
        std::fs::write(
            rules_dir.join("corr.yml"),
            "title: Corr\nid: 55555555-5555-5555-5555-555555555555\nstatus: experimental\n\
             correlation:\n  type: event_count\n  rules:\n    - \
             11111111-1111-1111-1111-111111111111\n  timespan: 5m\n  condition:\n    gte: 3\n",
        )
        .unwrap();
        let rules = SigmahqRules::new_from_path_with_correlations(
            &tmp.path().join("sigma"),
            sigmacatch_core::rule::CorrelationLoadConfig {
                enabled: true,
                max_timespan_secs: 900,
                event_count_max: 100,
            },
        )
        .unwrap();
        let engine = DetectionEngine::new_with_correlation_options(
            &rules,
            None,
            &sigmacatch_core::config::EngineConfig::default(),
            &std::collections::BTreeMap::new(),
            CorrelationOptions::default(),
        )
        .unwrap();
        let pipeline = Pipeline {
            engine,
            rules,
            regression: Box::new(RetiringSink {
                block_correlations,
                retired: HashSet::new(),
                blocked: Vec::new(),
            }),
        };
        (tmp, pipeline)
    }

    fn put_sysmon_events(pipeline: &mut Pipeline, seconds: std::ops::RangeInclusive<u32>) {
        for sec in seconds {
            let xml = format!(
                r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}}"/>
    <EventID>1</EventID>
    <TimeCreated SystemTime="2026-01-01T00:00:{sec:02}Z"/>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <Computer>localhost</Computer>
  </System>
  <EventData><Data Name="Image">C:\Windows\System32\cmd.exe</Data></EventData>
</Event>"#
            );
            pipeline
                .engine
                .put_event(Event::from_xml(&xml).expect("synthetic XML parses"));
        }
    }

    /// A base rule whose own entry is written stays in the engine while its
    /// correlation is uncaptured, and is retired once the capture unlocks it.
    #[test]
    fn process_and_generate_retires_a_written_base_rule_after_the_capture() {
        let base_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let (_tmp, mut pipeline) = correlation_pipeline(false);

        put_sysmon_events(&mut pipeline, 1..=2);
        let (mut pipeline, batches) = process_and_generate(pipeline);
        assert_eq!(batches.len(), 1, "the base rule's own entry is batched");
        assert_eq!(batches[0].0, base_id);
        assert!(pipeline.rules.get(&base_id).is_some(), "kept: still locked");
        assert!(pipeline.engine.is_locked_rule(&base_id));

        put_sysmon_events(&mut pipeline, 3..=3);
        let (pipeline, batches) = process_and_generate(pipeline);
        assert!(batches.is_empty(), "the correlation is never batched");
        assert!(pipeline.rules.correlations().is_empty());
        assert!(
            pipeline.rules.get(&base_id).is_none(),
            "unlocked and already written: retired"
        );
    }

    /// A blocked correlation releases its base rules like a captured one.
    #[test]
    fn process_and_generate_blocked_correlation_releases_its_base_rule() {
        let base_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let (_tmp, mut pipeline) = correlation_pipeline(true);

        put_sysmon_events(&mut pipeline, 1..=3);
        let (pipeline, _) = process_and_generate(pipeline);
        assert!(pipeline.rules.correlations().is_empty());
        assert!(!pipeline.engine.is_locked_rule(&base_id));
        assert!(pipeline.rules.get(&base_id).is_none());
    }

    #[tokio::test]
    async fn bootstrap_repo_regression_offline_resolves_branch() {
        let (_tmp, sigma) = make_rule_dir();
        std::fs::create_dir_all(sigma.join("regression_data")).unwrap();

        let mut config = Config::default();
        config.git.sigma_repo_path = sigma.display().to_string();
        config.git.author = "runner-test".to_string();
        config.git.email = "runner-test@example.com".to_string();
        config.git.offline = Some(true);
        config.git.working_branch = Some("sigmacatch/runner-test".to_string());

        let (repo, branch, regression) = bootstrap_repo_regression(&config, &sigma, &TestFactory)
            .await
            .expect("offline bootstrap");
        assert_eq!(branch, "sigmacatch/runner-test");
        assert!(regression.is_empty());
        let _ = repo;
    }
}
