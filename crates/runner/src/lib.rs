// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Runner orchestration layer: wires collectors, the detection engine, and
//! output sinks into the continuous or one-shot collection loop.
//!
//! Each input implements [`CollectorKind`] (defined in `sigmacatch-core`, so
//! the input crates never depend on this crate or the detection engine).

mod diagnostics;
mod drive;
mod fan_in;

pub use diagnostics::CycleOutcome;
pub use fan_in::FanIn;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::Result;
use sigmacatch_core::config::{CliArgs, Config};
use sigmacatch_core::regression::{RegressionSink, RegressionSinkFactory};
use sigmacatch_core::repo::{SigmaRepo, UploadOutcome};
use sigmacatch_core::rule::{LoadStats, SigmahqRules};
use sigmacatch_core::types::CollectorKind;
use sigmacatch_detection::{CorrelationOptions, DetectionEngine};
use tracing::{info, warn};
use uuid::Uuid;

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

/// The working branch of the run: `git.working_branch` (or `--branch`) when
/// set; else `sigmacatch/<date>` with contrib, one branch per pull request;
/// else [`LOCAL_BRANCH`].
fn working_branch_name(config: &Config) -> String {
    if let Some(name) = config
        .git
        .working_branch
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        return name.to_string();
    }
    if config.git.is_contrib() {
        format!("sigmacatch/{}", local_today_compact())
    } else {
        LOCAL_BRANCH.to_string()
    }
}

/// The working branch of the runs whose commits stay local (contrib
/// disabled), when no branch is configured. The dated `sigmacatch/<date>`
/// name would make every day a new branch created from the default branch,
/// leaving the commits of the previous days behind (issue #322); one branch
/// keeps them, and the start-up merges the default branch into it so the
/// rules stay current.
const LOCAL_BRANCH: &str = "sigmacatch/local";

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
/// runner and the one-shot `--evtx` input, both through `run_with_cli` (AD-6).
/// Returns the configured repo, the derived branch name and the regression
/// handler;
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
    sigma_repo.set_fork_url(fork_url.clone());

    if config.git.needs_network()
        && let Err(e) = sigmacatch_core::repo::ensure_ssh_host_config(
            config.git.ssh_key_path.as_deref(),
            &[config.git.sigma_repo_url.clone(), fork_url.clone()],
        )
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

    let branch_name = working_branch_name(config);
    if config.git.is_offline() {
        info!(
            "Offline mode: all git operations skipped — on-disk files used as-is (no commit/push)"
        );
    }
    if config.git.is_contrib() {
        info!("Contrib mode: push enabled — will push to {fork_url}");
    } else {
        info!(
            "No-contrib mode: push disabled — the commits stay local, on '{branch_name}' \
             unless git.working_branch or --branch names another branch"
        );
    }
    info!("Branch name: {branch_name}");

    sigma_repo
        .set_remote_url(config.git.sigma_repo_url.clone())
        .await?;
    sigma_repo.set_working_branch(branch_name.clone())?;
    sigma_repo.check_remote_working_branch()?;
    // Before the capture starts: a push needs the full history, and fetching
    // it at the first push would stall the drive loop. A failure here is not
    // fatal: the first push tries again.
    if let Err(e) = sigma_repo.unshallow_for_push() {
        warn!("Could not fetch the full history before the capture: {e}");
    }

    let regression = factory
        .build(&sigma_repo_path.join("regression_data"))
        .map_err(|e| anyhow::anyhow!("Failed to load regression data: {e}"))?;

    Ok((sigma_repo, branch_name, regression))
}

/// Run the sigmacatch pipeline with the given collector, the parsed CLI and
/// the config path.
///
/// The argv is parsed once, by the binary's `main`, and handed down: the
/// winevt live input, the one-shot `--evtx` input, macOS and the Linux
/// collectors all reach this loop (AD-6), and tests drive it without touching
/// the process argv.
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
        // Before logger init: dry-run must leave zero on-disk state, not even
        // logs/ — except the `--hir-cache` file when one is passed.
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

    regression.set_author(config.git.author.clone());
    regression.set_max_failed_cycles(config.regression.max_failed_cycles);
    regression.set_format(kind.regression_format());
    regression.set_add_json_output(config.regression.add_json_output);

    let existing_rules = existing_rule_ids(&cli, &config, regression.as_ref(), &sigma_repo);
    let (rules, load_stats) = load_rules(&mut config, &sigma_repo_path, &existing_rules)?;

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
    let live = kind.live_capture();
    engine.set_live_correlation_clock(live);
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

    let (shutdown_tx, mut shutdown_rx) = drive::spawn_shutdown_watchers(live, &config.stop_file);

    sigmacatch_core::regression::clean_partial_artifacts(&sigma_repo_path.join("regression_data"));

    // The collector is built before the monitor so its sources (names and
    // counter handles) are known for the session header.
    let producer = kind.build(&cycle_channels)?;
    let sources = {
        let own = producer.sources();
        if own.is_empty() {
            vec![diagnostics::Source::new(kind.name(), producer.counters())]
        } else {
            own.into_iter()
                .map(|(name, counters)| diagnostics::Source::new(name, counters))
                .collect()
        }
    };
    let mut monitor = diagnostics::Monitor::start(cli.diagnostics, sources)?;
    monitor.write_session(
        kind.name(),
        &diagnostics::RulesSummary {
            loaded: load_stats.rules_loaded,
            candidates: load_stats.rules_total_candidate + existing_rules.len() as u64,
            existing_skipped: existing_rules.len() as u64,
            filtered: load_stats.rules_filtered_product
                + load_stats.rules_filtered_status
                + load_stats.rules_filtered_level
                + load_stats.rules_filtered_author,
            parse_failed: load_stats.rules_parse_failed,
            engine_skipped: engine.skipped_rules().len() as u64,
            correlations_loaded: load_stats.correlations_loaded,
        },
    )?;

    let mut collection = drive::spawn_collector(producer, live, shutdown_rx.clone());
    info!(
        "{} started ({})",
        kind.name(),
        if live {
            "live capture"
        } else {
            "one-shot EVTX"
        }
    );

    let mut upload = drive::Upload {
        repo: &sigma_repo,
        branch: &branch_name,
        branch_pushed: false,
        unsent: Vec::new(),
    };
    let driven = drive::drive(
        drive::LoopOptions {
            live,
            max_runs: cli.max_runs,
        },
        Pipeline {
            engine,
            rules,
            regression,
        },
        &mut collection,
        &shutdown_tx,
        &mut shutdown_rx,
        &mut upload,
        &mut monitor,
    )
    .await;
    let flushed = drive::final_flush(
        collection,
        driven.pipeline,
        &mut upload,
        kind.propagate_final_flush_error(),
        &mut monitor,
        driven.failure.as_deref(),
    )
    .await;
    // Data that no upload could send ends the run with an error, naming its
    // rules: the files are on disk, the next run sends them again.
    let unsent = upload.unsent_rules();
    if !unsent.is_empty() {
        anyhow::bail!(
            "{} rule(s) have regression data that was not committed or pushed: {}. \
             The files are on disk; the next run sends them again",
            unsent.len(),
            unsent
                .iter()
                .map(Uuid::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if let Some(error) = driven.collector_error {
        return Err(error.into());
    }
    flushed?;

    info!("{} finished", kind.name());
    Ok(())
}

/// Rules to leave out of the capture: those with regression data on disk
/// and, unless offline, on a pending `sigmacatch/*` branch. Empty with
/// `--all-rules`.
fn existing_rule_ids(
    cli: &CliArgs,
    config: &Config,
    regression: &dyn RegressionSink,
    sigma_repo: &SigmaRepo,
) -> HashSet<Uuid> {
    if cli.all_rules {
        return HashSet::new();
    }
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
}

/// Load the rules under `sigma_repo_path` minus `existing`, apply the
/// configured filters and log the load statistics. Fails when no rule is left.
/// Returns the rule set and the load counters, for the diagnostics header.
fn load_rules(
    config: &mut Config,
    sigma_repo_path: &Path,
    existing: &HashSet<Uuid>,
) -> Result<(SigmahqRules, LoadStats)> {
    let mut rules = SigmahqRules::new_from_path_with_correlations(
        sigma_repo_path,
        correlation_load_config(config),
    )?;

    rules.remove_ids(existing);

    config.filter.normalize();
    let rules = rules.filter(config.filter.clone());
    let stats = rules.stats();

    info!(
        "Loaded {} rules ({} skipped by existing regression, {} filtered by product, {} filtered by status, {} filtered by level, {} filtered by author, {} rule files failed to parse, {} rules ignore their timeframe, {} correlation rules dropped, {} correlations kept, {} correlation rules skipped, {} filter rules dropped, {} global filters loaded, {} generic network rules out of scope)",
        stats.rules_loaded,
        existing.len(),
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
        stats.filter_rules_loaded,
        stats.network_rules_out_of_scope,
    );

    ensure_rules_loaded(config, stats, existing.len())?;
    let stats = stats.clone();
    Ok((rules, stats))
}

/// Fail when no rule is left to capture, naming the real cause: the rules
/// that already have regression data (`skipped_existing`), the filters, or
/// both.
fn ensure_rules_loaded(config: &Config, stats: &LoadStats, skipped_existing: usize) -> Result<()> {
    if stats.rules_loaded > 0 {
        return Ok(());
    }
    let filters = format!(
        "filter config (product={}, min_status={:?}, min_level={:?}, author={:?})",
        config.filter.product,
        config.filter.min_status,
        config.filter.min_level,
        config.filter.author,
    );
    let candidates = stats.rules_total_candidate;
    if candidates == 0 {
        if skipped_existing == 0 {
            anyhow::bail!(
                "0 rules loaded — no rule was found under git.sigma_repo_path {}. \
                 Check the path, or run without --offline to clone the SigmaHQ repository.",
                config.git.sigma_repo_path,
            );
        }
        anyhow::bail!(
            "0 rules loaded — all {skipped_existing} rule(s) were skipped because they already have \
             regression data. Run with --all-rules to capture them again."
        );
    }
    if skipped_existing == 0 {
        anyhow::bail!(
            "0 rules loaded — the {filters} is too restrictive: all {candidates} rule(s) were \
             filtered out. Adjust filter.* in config.yaml or load rules with matching metadata."
        );
    }
    anyhow::bail!(
        "0 rules loaded — {skipped_existing} rule(s) were skipped because they already have regression \
         data, and the {filters} rejected the {candidates} other(s). Run with --all-rules for the \
         former, adjust filter.* in config.yaml for the latter."
    );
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
    ensure_rules_loaded(config, stats, 0)?;

    // Honour the HIR cache like the real run path does, so a dry-run exercises
    // the cache instead of always recompiling. A cache that loads cleanly is
    // itself a validation; a rejected one is recompiled (its warning is only
    // logged once the logger is initialised, which the dry path runs before).
    let hir_cache_path: Option<PathBuf> = config.hir_cache.as_ref().map(PathBuf::from);
    let engine = DetectionEngine::new_with_correlation_options(
        &rules,
        hir_cache_path.clone(),
        &config.engine,
        &config.placeholders,
        correlation_options(config),
    )?;
    eprintln!(
        "Dry-run OK — {} rules loaded ({} candidates), {} filtered by product, {} by status, {} by level, {} by author, {} filter rules dropped, {} global filters loaded",
        stats.rules_loaded,
        stats.rules_total_candidate,
        stats.rules_filtered_product,
        stats.rules_filtered_status,
        stats.rules_filtered_level,
        stats.rules_filtered_author,
        stats.filter_rules_dropped,
        stats.filter_rules_loaded,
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
            "WARNING — {} filter rule(s) were dropped: none of the rules they target is \
             loaded after the rule filter (see the warnings above)",
            stats.filter_rules_dropped
        );
    }
    if stats.network_rules_out_of_scope > 0 {
        eprintln!(
            "WARNING — {} rule(s) use the generic `category: network` logsource with a \
             service outside the taxonomy; sigmacatch routes only `connection` and `dns` \
             (a rule with no service covers both) to collected network telemetry — those \
             rules will never match",
            stats.network_rules_out_of_scope
        );
    }
    Ok(())
}

/// Outcome of [`upload_regression`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PushStatus {
    /// A push was attempted (contrib enabled and the branch not yet pushed).
    Pushed,
    /// No push happened: empty batch, contrib disabled, or already pushed.
    CommittedOnly,
}

/// What an upload attempt reports: the status to log and the batches it did
/// not commit (a stop was requested after the first commit).
pub(crate) type UploadReport = (PushStatus, Vec<(Uuid, Vec<String>)>);

/// Commit + push regression data rule by rule. On push failure the local branch
/// is rolled back to its pre-batch tip so an orphaned local commit cannot
/// diverge from the remote (which would cause `RejectNonFastForward` on the
/// next run). The generated files remain on disk and are regenerated at next
/// startup; without contrib the commits stay local.
///
/// The "pushed" line, and the `Pushed` status, follow a push that succeeded,
/// never an upload that merely returned.
fn upload_regression(
    sigma_repo: &SigmaRepo,
    batches: Vec<(Uuid, Vec<String>)>,
    branch_pushed: &mut bool,
    push_branch: &str,
    should_abort: &dyn Fn() -> bool,
) -> Result<UploadReport> {
    if batches.is_empty() {
        return Ok((PushStatus::CommittedOnly, Vec::new()));
    }

    let UploadOutcome {
        pushed,
        uncommitted,
    } = sigma_repo.upload_rule_batches(batches, should_abort)?;
    if !uncommitted.is_empty() {
        warn!(
            "{} rule(s) of this upload were not committed: they are sent again with the next \
             upload",
            uncommitted.len()
        );
    }
    if pushed && !*branch_pushed {
        *branch_pushed = true;
        info!(
            "Branch '{}' pushed to origin. Next step: create PR at https://github.com/SigmaHQ/sigma/pulls",
            push_branch
        );
        Ok((PushStatus::Pushed, uncommitted))
    } else {
        Ok((PushStatus::CommittedOnly, uncommitted))
    }
}

/// What one generation cycle produced: the batches to commit and the numbers
/// the diagnostics record reports for it.
#[derive(Debug, Default)]
pub struct Generation {
    /// Per-rule batches to commit (rule id, generated files), empty when no
    /// alert produced new data.
    pub batches: Vec<(Uuid, Vec<String>)>,
    /// Files of the correlation entries written in this cycle. They are never
    /// committed (issue #196); `Upload::keep_local` records them so the next
    /// start-up leaves them on disk (issue #316).
    pub local_files: Vec<String>,
    /// Matching rules, retired rules and written files of this cycle.
    pub outcome: CycleOutcome,
}

/// Process buffered events and write every match through the sink. Returns the
/// pipeline (with retired rules removed) and what the cycle generated.
pub fn process_and_generate(mut pipeline: Pipeline) -> (Pipeline, Generation) {
    pipeline.engine.process_events();
    let alerts = pipeline.engine.get_alerts();

    if alerts.is_empty() {
        return (pipeline, Generation::default());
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
    // Files of the correlation entries written in this cycle. They are not
    // part of a batch, since they stay out of the automatic PRs.
    let mut local_files: Vec<String> = Vec::new();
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
                    local_files.extend(files.iter().cloned());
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

    let created_files: usize =
        local_files.len() + batches.iter().map(|(_, files)| files.len()).sum::<usize>();
    info!(
        regression_data_generated = created_files,
        rules_retired = retired_ids.len(),
        "batch complete"
    );
    (
        pipeline,
        Generation {
            batches,
            local_files,
            outcome: CycleOutcome {
                matched: unique_match_count,
                retired: retired_ids.len(),
                files_written: created_files,
            },
        },
    )
}

#[cfg(test)]
mod tests;
