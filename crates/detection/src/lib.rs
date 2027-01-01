// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Detection engine — thin wrapper around rsigma-eval for loading pipelines and
//! rules, then evaluating events. Consumes any [`RuleProvider`] in read-only
//! mode; the concrete `SigmahqRules` corpus is one implementation, not a
//! dependency of the engine. No filtering, no skip sets — just the bare
//! essentials for testing and validation. A rule that cannot be evaluated at
//! all (an `|expand` placeholder that no configured variable resolves) is
//! rejected at load time and skipped with a warning, as the Sigma specification
//! requires.
//!
//! # Example
//!
//! ```rust,no_run
//! use sigmacatch_core::rule::SigmahqRules;
//! use sigmacatch_detection::DetectionEngine;
//! use std::path::Path;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let rules = SigmahqRules::new_from_path(Path::new("sigma"))?;
//! let engine = DetectionEngine::new(&rules)?;
//! # Ok(())
//! # }
//! ```
//!
//! For validation tools that must tolerate a few broken rules, use `new_lenient`:
//!
//! ```rust,no_run
//! use sigmacatch_core::rule::SigmahqRules;
//! use sigmacatch_detection::DetectionEngine;
//! use std::path::Path;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let rules = SigmahqRules::new_from_path(Path::new("sigma"))?;
//! let (engine, failed) = DetectionEngine::new_lenient(&rules)?;
//! if !failed.is_empty() {
//!     eprintln!("{} rules failed to compile", failed.len());
//! }
//! # Ok(())
//! # }
//! ```

use rayon::prelude::*;
use rsigma_eval::event::JsonEvent;
use rsigma_eval::{Engine, EvalError, EvaluationResult, LogSourceExtractor};
use rsigma_parser::SigmaRule;
use sigmacatch_core::config::EngineConfig;
use sigmacatch_core::rule::RuleProvider;
use sigmacatch_core::types::{Alert, ChannelResolver, Event};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use uuid::Uuid;

mod correlation;
pub use correlation::CorrelationOptions;

/// Lag behind the wall clock when advancing the live correlation clock, so an
/// event still in transit through a collector can cancel an absence deadline.
const LIVE_CORRELATION_CLOCK_LAG_SECS: i64 = 60;
/// Largest accepted lead of an event time over the wall clock.
const LIVE_CORRELATION_CLOCK_SKEW_SECS: i64 = 60;

/// Live correlation time of `event`: its own time, or `now` when it has none.
/// A skewed clock or a misread year must not move the correlation clock far
/// into the future (at most the accepted skew ahead of `now`): that would
/// evict every buffered alert and fire absence deadlines early.
fn correlation_time(event: &Event, now: i64) -> i64 {
    event
        .event_time_or_fallback(now)
        .min(now.saturating_add(LIVE_CORRELATION_CLOCK_SKEW_SECS))
}
use correlation::{CorrelationState, CorrelationTemplate};

mod indexed_event;
use indexed_event::IndexedEvent;

mod raw_json;
pub use raw_json::{NamedYaml, RawJsonError, count_raw_json_matches};

mod channel_resolver;

mod hir_cache;
use hir_cache::{hir_cache_key, read_hir_cache, write_hir_cache};

mod pipelines;
pub use pipelines::{
    GENERIC_NETWORK_PIPELINE, LNX_FIELD_PIPELINE, LNX_LOGSOURCE_PIPELINE, PLACEHOLDER_PIPELINE,
    WIN_FIELD_PIPELINE, WIN_LOGSOURCE_PIPELINE,
};
use pipelines::{
    Pipelines, add_collection_with_filters, add_rules, add_rules_parallel, routed_variants,
};

/// A rule dropped at build time because it cannot be evaluated: it matches on
/// an `|expand` placeholder that no pipeline variable resolves.
#[derive(Debug)]
pub struct SkippedRule {
    /// Rule title, as written in the rule.
    pub title: String,
    /// Source file, when the provider knows the rule id.
    pub path: Option<PathBuf>,
    /// Why rsigma-eval rejected it — names the placeholder and the rule.
    pub reason: String,
}

/// Sigma evaluation engine wrapper: compiled rule set + the embedded pipelines
/// + a small FIFO of pending events and alerts.
pub struct DetectionEngine {
    engine: Engine,
    /// Cached parsed pipelines — cloned (not re-parsed) on `reload_rules` to
    /// avoid YAML parsing overhead each cycle.
    pipelines: Pipelines,
    /// Rules left out of `engine` by the placeholder policy.
    skipped_rules: Vec<SkippedRule>,
    events: Vec<Event>,
    alerts: Vec<Alert>,
    stats: EngineStats,
    /// UUID → file path; rebuilt from the provider on reload.
    rule_paths: Arc<HashMap<Uuid, PathBuf>>,
    /// Path to the HIR cache file (None = no caching).
    hir_cache_path: Option<PathBuf>,
    /// Engine toggles, re-applied each time the engine is rebuilt.
    engine_config: EngineConfig,
    /// Compiled live correlation state: built by the strict constructors only
    /// when the rule set carries correlations. The lenient constructors keep
    /// only `correlation_template` for `evaluate_with_correlations`.
    correlation: Option<CorrelationState>,
    /// Rebuild blueprint for stateless correlation replay (regressiondata-check).
    correlation_template: Option<CorrelationTemplate>,
    /// Advance the correlation clock to the wall clock (minus the
    /// collector-latency lag) after each batch.
    live_correlation_clock: bool,
    /// Internal base rules of multi-document correlation files: they feed
    /// their correlation but never emit a regression alert of their own.
    internal_rule_ids: HashSet<Uuid>,
}

/// Errors produced by the detection engine while building or persisting it.
#[derive(Debug, Error)]
pub enum DetectionError {
    /// A bundled platform pipeline failed to parse.
    #[error("pipeline {name}: {source}")]
    Pipeline {
        /// Pipeline identifier.
        name: &'static str,
        /// The underlying parse error.
        source: rsigma_eval::EvalError,
    },
    /// Some rules failed to compile into the engine.
    #[error("Engine add_rules: {count} rule(s) failed to compile out of {total}")]
    AddRules {
        /// Number of rules that failed to compile.
        count: usize,
        /// Total number of rules attempted.
        total: usize,
    },
    /// HIR (compiled engine) serialization failed.
    #[error("save_hir failed: {0}")]
    SaveHir(#[source] rsigma_eval::EvalError),
    /// HIR blob deserialization failed.
    #[error("load_hir failed: {0}")]
    LoadHir(#[source] rsigma_eval::EvalError),
    /// The rule set carries global filters, so it loads as one collection;
    /// that load stops at the first rule or filter that fails to compile.
    #[error("Engine add_collection: {0}")]
    AddCollection(#[source] rsigma_eval::EvalError),
}

/// Split the load errors into genuine failures and rules the placeholder
/// policy rejects, building a [`SkippedRule`] for each rejection.
///
/// A rule whose `|expand` placeholder no configured variable resolves is
/// rejected at load time, as the Sigma specification requires (#129). That is a
/// skip, not a compile error: one such upstream rule must not stop the engine.
fn split_placeholder_rejections(
    errors: Vec<(usize, EvalError)>,
    rules: &dyn RuleProvider,
    pipelines: &Pipelines,
) -> (Vec<(usize, EvalError)>, Vec<SkippedRule>) {
    let mut failures = Vec::new();
    let mut skipped = Vec::new();
    for (idx, error) in errors {
        let rule = &rules.rules()[idx];
        match pipelines.rejection(rule) {
            Some(_) => skipped.push(skipped_rule(rules, rule, error.to_string())),
            None => failures.push((idx, error)),
        }
    }
    (failures, skipped)
}

/// Replay the placeholder policy over every rule.
///
/// A warm start loads a HIR blob that already excludes the rejected rules, so
/// no load error reveals them; without this scan the skip would be silent on
/// every run after the first.
fn scan_placeholder_rejections(
    rules: &dyn RuleProvider,
    pipelines: &Pipelines,
) -> Vec<SkippedRule> {
    rules
        .rules()
        .iter()
        .filter_map(|rule| {
            let error = pipelines.rejection(rule)?;
            Some(skipped_rule(rules, rule, error.to_string()))
        })
        .collect()
}

/// One pass of the placeholder policy over every rule: the rules it
/// rejects, to report them, and the ones it accepts with their routed
/// variants, to compile them.
fn partition_placeholders(
    rules: &dyn RuleProvider,
    pipelines: &Pipelines,
) -> (Vec<SkippedRule>, Vec<SigmaRule>) {
    let mut skipped = Vec::new();
    let mut accepted = Vec::new();
    for rule in rules.rules() {
        match pipelines.rejection(rule) {
            Some(error) => skipped.push(skipped_rule(rules, rule, error.to_string())),
            None => accepted.extend(
                routed_variants(rule)
                    .into_iter()
                    .map(|variant| variant.into_owned()),
            ),
        }
    }
    (skipped, accepted)
}

/// Describe one rule left out at load time.
fn skipped_rule(rules: &dyn RuleProvider, rule: &SigmaRule, reason: String) -> SkippedRule {
    SkippedRule {
        title: rule.title.clone(),
        path: rule_source(rules, rule).cloned(),
        reason,
    }
}

/// Report one rule left out at load time.
fn warn_skipped_rule(rule: &SkippedRule) {
    let source = rule
        .path
        .as_ref()
        .map_or_else(|| "<unknown path>".to_string(), |p| p.display().to_string());
    tracing::warn!(
        "Skipping rule '{}' ({source}): unresolved |expand placeholder; configure it under \
         'placeholders:' in config.yaml ({})",
        rule.title,
        rule.reason,
    );
}

/// Source file of `rule`, when the provider knows its id.
fn rule_source<'a>(rules: &'a dyn RuleProvider, rule: &SigmaRule) -> Option<&'a PathBuf> {
    rules
        .rule_paths()
        .get(&Uuid::parse_str(rule.id.as_deref()?).ok()?)
}

/// Rule id of one evaluation result. Parsed, not looked up by its text: the
/// rule file may spell the id in uppercase (#219).
fn result_rule_id(result: &EvaluationResult) -> Uuid {
    result
        .header
        .rule_id
        .as_deref()
        .and_then(|id| Uuid::parse_str(id).ok())
        .unwrap_or(Uuid::nil())
}

impl DetectionEngine {
    /// Compile `rules` and load the embedded platform pipelines.
    pub fn new(rules: &dyn RuleProvider) -> Result<Self, DetectionError> {
        Self::new_with_hir_cache(rules, None)
    }

    /// Compile `rules` and load the embedded platform pipelines,
    /// with optional HIR cache path for persisting the compiled engine.
    ///
    /// When the cache file exists and its key matches the current rule set
    /// (same pipelines + same rules fingerprint), the stored HIR blob is
    /// loaded straight into the engine instead of re-lowering and
    /// re-compiling each rule — the dominant startup cost on large rule sets.
    /// A missing, outdated, or corrupt cache falls back to a full compile and
    /// overwrites the file.
    pub fn new_with_hir_cache(
        rules: &dyn RuleProvider,
        hir_cache_path: Option<PathBuf>,
    ) -> Result<Self, DetectionError> {
        Self::new_with_options(
            rules,
            hir_cache_path,
            &EngineConfig::default(),
            &BTreeMap::new(),
        )
    }

    /// Like [`Self::new_with_hir_cache`], with explicit engine toggles
    /// (`engine:` block of `config.yaml`) and the placeholder variables
    /// (`placeholders:` block) substituted for `|expand` placeholders.
    pub fn new_with_options(
        rules: &dyn RuleProvider,
        hir_cache_path: Option<PathBuf>,
        engine_config: &EngineConfig,
        placeholders: &BTreeMap<String, Vec<String>>,
    ) -> Result<Self, DetectionError> {
        Self::new_with_correlation_options(
            rules,
            hir_cache_path,
            engine_config,
            placeholders,
            CorrelationOptions::default(),
        )
    }

    /// Like [`Self::new_with_options`], with explicit correlation limits
    /// (`regression.event_count_max` and `regression.correlation_max_timespan`).
    pub fn new_with_correlation_options(
        rules: &dyn RuleProvider,
        hir_cache_path: Option<PathBuf>,
        engine_config: &EngineConfig,
        placeholders: &BTreeMap<String, Vec<String>>,
        correlation_options: CorrelationOptions,
    ) -> Result<Self, DetectionError> {
        let pipelines = Pipelines::parse(placeholders)?;
        let mut engine = Self::create_engine(&pipelines, engine_config);

        // Warm start: the loaded blob must be applied to a throwaway engine so
        // a mid-blob failure cannot leave the main engine half-populated (which
        // would then duplicate rules in the cold path below).
        let mut loaded = false;
        // Rules the placeholder policy rejects, reported after the load path
        // has run: the cold path reads them off the load errors, the warm path
        // has to replay the policy.
        let mut skipped_rules = Vec::new();
        // The key is derived once and reused for the read and the cold write.
        let cache_key = hir_cache_path
            .as_ref()
            .map(|_| hir_cache_key(rules, &pipelines.placeholders.vars));
        // A cached HIR blob carries no filter: global filters are attached
        // when the rules compile, so a set that carries one compiles every
        // time instead of loading a blob that would evaluate without them.
        let has_filters = !rules.filters().is_empty();
        if has_filters && hir_cache_path.is_some() {
            tracing::info!(
                "HIR cache bypassed: the rule set carries global filters, which a cached blob \
                 does not retain"
            );
        }
        if let Some(ref cache_path) = hir_cache_path
            && !has_filters
            && let Some(ref key) = cache_key
            && let Some(blob) = read_hir_cache(cache_path, key)
        {
            let mut cached = Self::create_engine(&pipelines, engine_config);
            match cached.load_hir(&blob) {
                Ok(()) => {
                    engine = cached;
                    loaded = true;
                    tracing::info!("Loaded HIR cache from {}", cache_path.display());
                }
                Err(e) => {
                    tracing::warn!(
                        "HIR cache {} rejected by engine ({e}) — recompiling",
                        cache_path.display()
                    );
                }
            }
        }

        if !loaded {
            // rsigma-eval keeps each rule's HIR only when asked (0.25 did, and
            // `save_hir` still refuses to write without it). Enable it only
            // when a cache is configured: retaining HIR costs memory on every
            // run.
            // A filtered load never writes the cache: retaining HIR would
            // only cost memory there.
            if hir_cache_path.is_some() && !has_filters {
                engine.set_retain_hir(true);
            }

            if has_filters {
                // One collection load, so the pipelines rewrite each filter in
                // the context of the rules it targets; a placeholder rejection
                // is a skip here too, and must not reach the collection. The
                // accepted rules go in with their routed variants.
                let (skipped, accepted) = partition_placeholders(rules, &pipelines);
                skipped_rules = skipped;
                add_collection_with_filters(&mut engine, &accepted, rules.filters())
                    .map_err(DetectionError::AddCollection)?;
            } else {
                // add_rules (&[SigmaRule]) instead of add_collection avoids cloning
                // the whole Vec; indexes are rebuilt once at the end. A service-less
                // generic network rule compiles as its two routed variants.
                let errors = add_rules(
                    &mut engine,
                    &pipelines,
                    rules.rules(),
                    hir_cache_path.is_some(),
                );
                let (errors, skipped) = split_placeholder_rejections(errors, rules, &pipelines);
                skipped_rules = skipped;
                if !errors.is_empty() {
                    for (idx, err) in &errors {
                        tracing::error!("Rule at index {idx} failed to compile: {err}");
                    }
                    return Err(DetectionError::AddRules {
                        count: errors.len(),
                        total: rules.len(),
                    });
                }

                // Persist HIR cache after first compilation.
                if let (Some(cache_path), Some(key)) = (&hir_cache_path, &cache_key) {
                    match engine.save_hir() {
                        Ok(hir) => write_hir_cache(cache_path, key, &hir),
                        Err(e) => {
                            tracing::warn!("HIR cache {} not written: {e}", cache_path.display())
                        }
                    }
                }
            }
        }

        if loaded {
            skipped_rules = scan_placeholder_rejections(rules, &pipelines);
        }
        for rule in &skipped_rules {
            warn_skipped_rule(rule);
        }

        let rule_paths = Arc::new(rules.rule_paths().clone());
        let internal_rule_ids = rules
            .rules()
            .iter()
            .filter_map(|r| Uuid::parse_str(r.id.as_deref()?).ok())
            .filter(|id| rules.is_internal_rule(id))
            .collect();
        let correlation_template = CorrelationTemplate::from_rules(rules);
        let correlation = correlation_template
            .as_ref()
            .and_then(|t| CorrelationState::build(t, &pipelines, correlation_options));

        Ok(Self {
            engine,
            pipelines,
            skipped_rules,
            events: Vec::new(),
            alerts: Vec::new(),
            stats: EngineStats::default(),
            rule_paths,
            hir_cache_path,
            engine_config: engine_config.clone(),
            correlation,
            correlation_template,
            live_correlation_clock: false,
            internal_rule_ids,
        })
    }

    /// Compile `rules` like [`Self::new`] but skip rules that fail to compile
    /// instead of returning an error.  Suitable for validation tools where a
    /// handful of bad rules should not prevent checking the rest.
    ///
    /// Unlike [`Self::new`], a lenient engine builds no live correlation state
    /// (`correlation` stays `None`); it keeps only `correlation_template`, which
    /// [`Self::evaluate_with_correlations`] replays from.
    ///
    /// Returns the engine plus a vector of (rule_index, error) for rules that
    /// failed to compile, allowing callers to surface the failures. Rules the
    /// placeholder policy rejects are reported through [`Self::skipped_rules`]
    /// instead (a skip, not a compile failure).
    pub fn new_lenient(
        rules: &dyn RuleProvider,
    ) -> Result<(Self, Vec<(usize, DetectionError)>), DetectionError> {
        Self::new_lenient_with_placeholders(rules, &BTreeMap::new())
    }

    /// [`Self::new_lenient`] with the placeholder variables (`placeholders:`
    /// block of `config.yaml`) substituted for `|expand` placeholders, as the
    /// collector does.
    pub fn new_lenient_with_placeholders(
        rules: &dyn RuleProvider,
        placeholders: &BTreeMap<String, Vec<String>>,
    ) -> Result<(Self, Vec<(usize, DetectionError)>), DetectionError> {
        Self::new_lenient_with_options(rules, None, placeholders)
    }

    /// [`Self::new_lenient_with_placeholders`], with an optional HIR cache.
    ///
    /// A cache written by an earlier run whose key matches warm-starts the
    /// engine instead of compiling every rule; a cold compile writes it. The
    /// cache is written only when no rule failed to compile (placeholder
    /// rejections aside), so a warm start can never hide a compile failure the
    /// blob already excludes: the rejected rules are not in the blob and no
    /// error reveals them, so the placeholder policy is replayed over the rule
    /// set on the warm path, as the strict constructor does.
    ///
    /// A cold compile with a cache configured goes through `Engine::add_rules`
    /// (rsigma-eval retains HIR only on that path), which compiles serially;
    /// the parallel path cannot write a cache.
    ///
    /// Rules that fail to compile are returned in the second element, indexed
    /// in the rule set; rules the placeholder policy rejects are reported
    /// through [`Self::skipped_rules`] instead (a skip, not a compile failure).
    pub fn new_lenient_with_options(
        rules: &dyn RuleProvider,
        hir_cache_path: Option<PathBuf>,
        placeholders: &BTreeMap<String, Vec<String>>,
    ) -> Result<(Self, Vec<(usize, DetectionError)>), DetectionError> {
        let engine_config = EngineConfig::default();
        let pipelines = Pipelines::parse(placeholders)?;
        let mut engine = Self::create_engine(&pipelines, &engine_config);

        let cache_key = hir_cache_path
            .as_ref()
            .map(|_| hir_cache_key(rules, &pipelines.placeholders.vars));
        let mut loaded = false;
        // Same rule as the strict constructor: a cached blob carries no filter.
        let has_filters = !rules.filters().is_empty();
        if let Some(ref cache_path) = hir_cache_path
            && !has_filters
            && let Some(ref key) = cache_key
            && let Some(blob) = read_hir_cache(cache_path, key)
        {
            let mut cached = Self::create_engine(&pipelines, &engine_config);
            match cached.load_hir(&blob) {
                Ok(()) => {
                    engine = cached;
                    loaded = true;
                    tracing::info!("Loaded HIR cache from {}", cache_path.display());
                }
                Err(e) => {
                    tracing::warn!(
                        "HIR cache {} rejected by engine ({e}) — recompiling",
                        cache_path.display()
                    );
                }
            }
        }

        let mut failed: Vec<(usize, DetectionError)> = Vec::new();
        let skipped_rules = if loaded {
            scan_placeholder_rejections(rules, &pipelines)
        } else {
            if hir_cache_path.is_some() && !has_filters {
                engine.set_retain_hir(true);
            }
            if has_filters {
                // A collection load stops at the first failure: locate the
                // failing rules with the per-rule compiler (filters aside),
                // report them, and load the rest with their filters.
                let (skipped, accepted) = partition_placeholders(rules, &pipelines);
                if let Err(error) =
                    add_collection_with_filters(&mut engine, &accepted, rules.filters())
                {
                    let mut probe = Self::create_engine(&pipelines, &engine_config);
                    let errors = add_rules_parallel(&mut probe, &pipelines, &accepted);
                    drop(probe);
                    if errors.is_empty() {
                        // No rule fails on its own: the filter itself does.
                        return Err(DetectionError::AddCollection(error));
                    }
                    // The failure is reported at the rule of the input it comes from:
                    // a routed variant is that rule with its service set.
                    let input_of = |variant: &SigmaRule| {
                        rules
                            .rules()
                            .iter()
                            .position(|rule| rule.id == variant.id)
                            .unwrap_or_default()
                    };
                    let failing: std::collections::HashSet<usize> =
                        errors.iter().map(|(idx, _)| *idx).collect();
                    failed = errors
                        .into_iter()
                        .map(|(idx, err)| {
                            tracing::warn!(
                                "Rule {:?} failed to compile (lenient): {err}",
                                accepted[idx].title
                            );
                            (
                                input_of(&accepted[idx]),
                                DetectionError::AddRules {
                                    count: 1,
                                    total: rules.len(),
                                },
                            )
                        })
                        .collect();
                    let remaining: Vec<SigmaRule> = accepted
                        .iter()
                        .enumerate()
                        .filter(|(idx, _)| !failing.contains(idx))
                        .map(|(_, rule)| rule.clone())
                        .collect();
                    let mut fresh = Self::create_engine(&pipelines, &engine_config);
                    add_collection_with_filters(&mut fresh, &remaining, rules.filters())
                        .map_err(DetectionError::AddCollection)?;
                    // The failed collection load leaves the rules it stored
                    // before the failing one in place.
                    engine = fresh;
                }
                skipped
            } else {
                // With a cache path, `add_rules` keeps each rule's HIR so
                // `save_hir` can persist it; the parallel path hands already-compiled
                // rules to the engine and does not retain HIR.
                let errors = add_rules(
                    &mut engine,
                    &pipelines,
                    rules.rules(),
                    hir_cache_path.is_some(),
                );
                let (errors, skipped) = split_placeholder_rejections(errors, rules, &pipelines);
                failed = errors
                    .into_iter()
                    .map(|(idx, err)| {
                        tracing::warn!("Rule at index {idx} failed to compile (lenient): {err}");
                        (
                            idx,
                            DetectionError::AddRules {
                                count: 1,
                                total: rules.len(),
                            },
                        )
                    })
                    .collect();
                if failed.is_empty()
                    && let (Some(cache_path), Some(key)) = (&hir_cache_path, &cache_key)
                {
                    match engine.save_hir() {
                        Ok(hir) => write_hir_cache(cache_path, key, &hir),
                        Err(e) => {
                            tracing::warn!("HIR cache {} not written: {e}", cache_path.display())
                        }
                    }
                }
                skipped
            }
        };
        for rule in &skipped_rules {
            warn_skipped_rule(rule);
        }

        let rule_paths = Arc::new(rules.rule_paths().clone());
        let internal_rule_ids = rules
            .rules()
            .iter()
            .filter_map(|r| Uuid::parse_str(r.id.as_deref()?).ok())
            .filter(|id| rules.is_internal_rule(id))
            .collect();

        let correlation_template = CorrelationTemplate::from_rules(rules);
        Ok((
            Self {
                engine,
                pipelines,
                skipped_rules,
                events: Vec::new(),
                alerts: Vec::new(),
                stats: EngineStats::default(),
                rule_paths,
                hir_cache_path,
                engine_config,
                correlation: None,
                correlation_template,
                live_correlation_clock: false,
                internal_rule_ids,
            },
            failed,
        ))
    }

    /// Swap in a freshly compiled rule set without re-parsing pipelines.
    pub fn reload_rules(&mut self, rules: &dyn RuleProvider) -> Result<(), DetectionError> {
        // Reuse cached pipelines (clone, not re-parse YAML) for the new engine.
        let mut engine = Self::create_engine(&self.pipelines, &self.engine_config);

        let has_filters = !rules.filters().is_empty();
        // Retain HIR only when a cache path is set and the cache will be
        // written, so `save_hir` below can persist the freshly compiled rule
        // set (rsigma-eval keeps rule HIR only on request).
        if self.hir_cache_path.is_some() && !has_filters {
            engine.set_retain_hir(true);
        }

        let (errors, skipped_rules) = if has_filters {
            // One collection load so the pipelines reach the filters (see
            // `new_with_correlation_options`); a failure keeps the current engine.
            let (skipped, accepted) = partition_placeholders(rules, &self.pipelines);
            match add_collection_with_filters(&mut engine, &accepted, rules.filters()) {
                Ok(()) => (Vec::new(), skipped),
                Err(e) => return Err(DetectionError::AddCollection(e)),
            }
        } else {
            let errors = add_rules(
                &mut engine,
                &self.pipelines,
                rules.rules(),
                self.hir_cache_path.is_some(),
            );
            split_placeholder_rejections(errors, rules, &self.pipelines)
        };
        for rule in &skipped_rules {
            warn_skipped_rule(rule);
        }
        if !errors.is_empty() {
            for (idx, err) in &errors {
                tracing::warn!("Rule at index {idx} failed to compile: {err}");
            }
        }

        self.engine = engine;
        self.skipped_rules = skipped_rules;
        let rule_paths = rules.rule_paths().clone();
        self.rule_paths = Arc::new(rule_paths);
        self.internal_rule_ids = rules
            .rules()
            .iter()
            .filter_map(|r| Uuid::parse_str(r.id.as_deref()?).ok())
            .filter(|id| rules.is_internal_rule(id))
            .collect();
        self.correlation_template = CorrelationTemplate::from_rules(rules);

        // Persist HIR cache after re-compilation, keyed by the fresh rule set.
        // A set with a compile failure is never cached: the blob would exclude
        // the failing rules and a later warm start could not report them. A
        // set with global filters is neither: the blob would not retain them.
        if let Some(ref cache_path) = self.hir_cache_path {
            if errors.is_empty() && !has_filters {
                if let Ok(hir) = self.engine.save_hir() {
                    write_hir_cache(
                        cache_path,
                        &hir_cache_key(rules, &self.pipelines.placeholders.vars),
                        &hir,
                    );
                }
            } else {
                let _ = std::fs::remove_file(cache_path);
            }
        }
        Ok(())
    }

    /// Drop the `retired` rules from the live engine without recompiling the
    /// survivors, then refresh `rule_paths` from `rules` (which must already
    /// have had the retired ids removed). The other bookkeeping
    /// (`internal_rule_ids`, `correlation_template`, `skipped_rules`) is not
    /// resynchronised on this path; a HIR cache configured falls back to
    /// [`Self::reload_rules`], which rebuilds everything from `rules`.
    ///
    /// [`Self::reload_rules`] re-lowers and recompiles every remaining rule
    /// (about 3 s on the SigmaHQ Windows set) to get the same result: the
    /// survivors keep their already-compiled form and only the engine indexes
    /// are rebuilt. With a HIR cache configured the cache must be rewritten
    /// from freshly compiled rules, so that case falls back to a full reload —
    /// the locked-rule filter below does not apply there: the caller must keep
    /// a locked rule in `rules`.
    pub fn retire_rules(
        &mut self,
        retired: &HashSet<Uuid>,
        rules: &dyn RuleProvider,
    ) -> Result<(), DetectionError> {
        // A base rule of an uncaptured correlation stays in the engine even if
        // its own regression entry was written; its caller may still remove it
        // from the rule provider, so filtering here keeps the compiled rule.
        let retired: HashSet<Uuid> = retired
            .iter()
            .copied()
            .filter(|id| !self.is_locked_rule(id))
            .collect();
        if retired.is_empty() {
            return Ok(());
        }
        if self.hir_cache_path.is_some() {
            return self.reload_rules(rules);
        }
        let retired_ids: HashSet<String> = retired.iter().map(Uuid::to_string).collect();

        let mut engine = Self::create_engine(&self.pipelines, &self.engine_config);
        engine.extend_compiled_rules(
            self.engine
                .rules()
                .iter()
                .filter(|rule| {
                    !rule
                        .id
                        .as_deref()
                        .is_some_and(|id| retired_ids.contains(id))
                })
                .cloned(),
        );

        self.engine = engine;
        let rule_paths = rules.rule_paths().clone();
        self.rule_paths = Arc::new(rule_paths);
        Ok(())
    }

    /// Try to load a previously saved HIR blob from `path`. Returns
    /// the loaded engine if successful, or `Engine::new()` if no cache
    /// exists or loading failed. Caller must add pipelines and rules.
    pub fn load_hir_cache(path: impl AsRef<Path>) -> Engine {
        let path = path.as_ref();
        if !path.exists() {
            return Engine::new();
        }
        let hir = match std::fs::read(path) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!("Failed to read HIR cache {}: {}", path.display(), e);
                return Engine::new();
            }
        };
        let mut engine = Engine::new();
        if let Err(e) = engine.load_hir(&hir) {
            tracing::warn!("Failed to load HIR cache {}: {}", path.display(), e);
            return Engine::new();
        }
        tracing::info!("Loaded HIR cache from {}", path.display());
        engine
    }

    /// Create a fresh rsigma-eval Engine with pipelines + optimizations.
    fn create_engine(pipelines: &Pipelines, engine_config: &EngineConfig) -> Engine {
        let mut engine = Engine::new();

        // Toggles that are NOT serialized by save_hir: applying them on the
        // warm path matters, because load_hir → rebuild_index reads them.
        Self::configure_optimizations(&mut engine, engine_config);

        for pipeline in pipelines.ordered() {
            engine.add_pipeline(pipeline.clone());
        }

        engine
    }

    /// Apply the performance-critical engine toggles. Must run before
    /// `load_hir` on the warm path, since `rebuild_index` builds the bloom
    /// index with `bloom_max_bytes` and gates the cross-rule AC index on
    /// `cross_rule_ac_enabled`.
    fn configure_optimizations(engine: &mut Engine, engine_config: &EngineConfig) {
        // Cross-rule Aho-Corasick prefilter (daachorse-index feature). Off by
        // default: on the SigmaHQ Windows ruleset it costs more engine build
        // and evaluation time than the rule evaluations it skips.
        engine.set_cross_rule_ac(engine_config.cross_rule_ac);

        // Bloom pre-filter: short-circuits positive substring matchers
        // (Contains, StartsWith, EndsWith) when the field value cannot possibly
        // match based on trigram extraction. Off by default for the same reason.
        engine.set_bloom_prefilter(engine_config.bloom_prefilter);

        // Raise the bloom index budget: the rsigma-eval default (1 MB, shared
        // across per-field filters) starts evicting useful filters on large
        // rule sets. 16 MB keeps the full SigmaHQ catalogue protected.
        engine.set_bloom_max_bytes(16 * 1024 * 1024);

        // Enable logsource pruning: extracts product/service/category from the
        // event JSON and skips rules whose logsource conflicts. Fails open —
        // an event without logsource fields evaluates all rules.
        engine.set_logsource_extractor(Some(LogSourceExtractor::new()));
    }

    /// Number of compiled rules currently loaded.
    pub fn rule_count(&self) -> usize {
        self.engine.rule_count()
    }

    /// Rules left out at build time because they cannot be evaluated: they
    /// match on an `|expand` placeholder that no pipeline resolves.
    pub fn skipped_rules(&self) -> &[SkippedRule] {
        &self.skipped_rules
    }

    /// Resolve the Windows event channels to collect, reading the
    /// post-pipeline logsource of the compiled rules (#437). The `windows`
    /// pipeline rewrites sysmon categories to `service: sysmon`, so this
    /// needs no duplicated category → service mapping.
    pub fn resolve_channels(&self, custom_map: &HashMap<String, String>) -> Vec<String> {
        channel_resolver::resolve_channels(self.engine.rules(), custom_map)
    }

    /// Read-only access to the underlying rsigma engine.
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Mutable access to the underlying rsigma engine.
    pub fn engine_mut(&mut self) -> &mut Engine {
        &mut self.engine
    }

    /// Serialize the compiled engine (HIR cache).
    pub fn save_hir(&self) -> Result<Vec<u8>, DetectionError> {
        self.engine.save_hir().map_err(DetectionError::SaveHir)
    }

    /// Restore a previously saved HIR blob.
    pub fn load_hir(&mut self, blob: &[u8]) -> Result<(), DetectionError> {
        self.engine.load_hir(blob).map_err(DetectionError::LoadHir)
    }

    /// Copy of the processing counters.
    pub fn stats(&self) -> EngineStats {
        self.stats.clone()
    }

    /// Per-field match explanation for diagnostics (`regressiondata-check` deep mode).
    pub fn explain_rule(&self, rule_id: &Uuid, event: &Event) -> Option<serde_json::Value> {
        let json_event = JsonEvent::borrow(&event.event_json);
        let mut first = None;
        // A service-less generic network rule compiles as two variants: prefer
        // the one that matches the event, else report the first.
        for compiled in
            self.engine.rules().iter().filter(|r| {
                r.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()) == Some(*rule_id)
            })
        {
            let explanation = rsigma_eval::explain_rule(compiled, &json_event);
            if explanation.matched {
                return serde_json::to_value(explanation).ok();
            }
            if first.is_none() {
                first = serde_json::to_value(explanation).ok();
            }
        }
        first
    }

    // ─── FIFO API ─────────────────────────────────────────────────────────

    /// Append collected events to the pending FIFO.
    pub fn put_events(&mut self, events: Vec<Event>) {
        self.events.extend(events);
    }

    /// Append a single event to the pending FIFO without a vector allocation.
    pub fn put_event(&mut self, event: Event) {
        self.events.push(event);
    }

    /// Drain the pending events FIFO.
    pub fn get_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// Evaluate all events in the pile against loaded rules using batch evaluation.
    ///
    /// Events must have logsource fields (product, service, category) already
    /// injected by the collector via `Event::inject_logsource_fields()`.
    /// Logsource pruning is always active; the bloom pre-filter and the
    /// cross-rule Aho-Corasick prefilter apply when enabled in the `engine:`
    /// config (`bloom_prefilter`, `cross_rule_ac`).
    ///
    /// Uses `evaluate_batch` for batch processing, which is significantly
    /// faster than per-event evaluation for large batches. Cross-rule Aho-Corasick
    /// prefilter (`daachorse-index` feature) short-circuits rules whose substring
    /// patterns cannot match.
    pub fn process_events(&mut self) {
        let mut events = std::mem::take(&mut self.events);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if !events.is_empty() {
            tracing::info!(events = events.len(), "processing events");
            self.stats.events_processed += events.len() as u64;
            // The collectors of one batch (Windows channels, auditd and syslog
            // tails) each deliver their own events in order, one after the
            // other. Correlation windows follow event time, so the batch is
            // merged by event time first, as the replay does: otherwise an
            // initial drain feeds one channel's recent events before another
            // channel's older ones and evicts the window early.
            if self.correlation.is_some() {
                events.sort_by_cached_key(|event| correlation_time(event, now));
            }
            self.process_batch(&events, now);
        }
        // Live capture only: a pending absence deadline fires when the clock
        // passes it, even if no later event arrives. A one-shot EVTX replay
        // reads past events and must not jump to the wall clock.
        if self.live_correlation_clock
            && let Some(state) = self.correlation.as_mut()
        {
            let emitted = state.advance_clock(now.saturating_sub(LIVE_CORRELATION_CLOCK_LAG_SECS));
            self.alerts.extend(emitted);
        }
    }

    fn process_batch(&mut self, events: &[Event], now: i64) {
        if self.correlation.is_none() {
            let alerts = self.evaluate(events);
            self.alerts.extend(
                alerts
                    .into_iter()
                    .filter(|alert| !self.internal_rule_ids.contains(&alert.rule_id)),
            );
            return;
        }

        let all_matches = self.evaluate_matches(events);
        let mut emitted: Vec<Alert> = Vec::new();
        for (event, detections) in events.iter().zip(all_matches) {
            let alerts = self.alerts_for_event(event, &detections);
            let timestamp_secs = correlation_time(event, now);
            let corr_alerts = match self.correlation.as_mut() {
                Some(state) => state.process_event(event, detections, timestamp_secs, &alerts),
                None => Vec::new(),
            };
            for alert in alerts {
                if !self.internal_rule_ids.contains(&alert.rule_id) {
                    emitted.push(alert);
                }
            }
            emitted.extend(corr_alerts);
        }
        self.alerts.extend(emitted);
    }

    /// Let [`Self::process_events`] advance the correlation clock to the wall
    /// clock (minus a collector-latency lag) after each batch, so pending
    /// absence deadlines fire during quiet periods. Enable it for live
    /// capture only.
    pub fn set_live_correlation_clock(&mut self, enabled: bool) {
        self.live_correlation_clock = enabled;
    }

    /// Evaluate `events` against the loaded rules and return one [`Alert`] per
    /// match, without touching the FIFO or the counters.
    ///
    /// Takes `&self`, so callers that own several independent batches (such as
    /// `regressiondata-check`) can evaluate them concurrently.
    pub fn evaluate(&self, events: &[Event]) -> Vec<Alert> {
        let all_matches = self.evaluate_matches(events);
        let mut alerts = Vec::new();
        for (event, matches) in events.iter().zip(all_matches.iter()) {
            alerts.extend(self.alerts_for_event(event, matches));
        }
        alerts
    }

    /// Evaluate `events` like [`Self::evaluate`] and return how many alerts each
    /// rule id produced, without building [`Alert`]s: no event payload is
    /// cloned, and only one chunk of raw results is alive at a time. For replay
    /// tools that only count hits.
    pub fn count_matches(&self, events: &[Event]) -> HashMap<Uuid, usize> {
        let mut counts: HashMap<Uuid, usize> = HashMap::new();
        for chunk in events.chunks(Self::EVAL_CHUNK) {
            for matches in self.evaluate_chunk(chunk) {
                for result in matches {
                    *counts.entry(result_rule_id(&result)).or_default() += 1;
                }
            }
        }
        counts
    }

    /// Events evaluated per batch: each event gets a dotted-path index
    /// (borrowing its JSON), so rsigma's field probes are one hash lookup
    /// instead of a path parse, and the indexes are dropped after each chunk
    /// to keep the transient memory small.
    const EVAL_CHUNK: usize = 2048;

    /// Batch-evaluate `events` and return the raw rsigma results per event,
    /// index-aligned with `events`.
    fn evaluate_matches(&self, events: &[Event]) -> Vec<Vec<EvaluationResult>> {
        if events.is_empty() {
            return Vec::new();
        }
        let mut all_matches = Vec::with_capacity(events.len());
        for chunk in events.chunks(Self::EVAL_CHUNK) {
            all_matches.extend(self.evaluate_chunk(chunk));
        }
        all_matches
    }

    /// Evaluate one bounded chunk of events.
    fn evaluate_chunk(&self, chunk: &[Event]) -> Vec<Vec<EvaluationResult>> {
        let indexed: Vec<IndexedEvent<'_>> = chunk
            .par_iter()
            .map(|event| IndexedEvent::new(&event.event_json))
            .collect();
        let refs: Vec<&IndexedEvent<'_>> = indexed.iter().collect();

        // Batch evaluation: single call to rsigma-eval's optimized engine,
        // which uses the CandidateIndex, bloom pre-filter, cross-rule
        // Aho-Corasick prefilter, and logsource extractor to skip
        // non-matching rules efficiently.
        self.engine.evaluate_batch(&refs)
    }

    /// Build the detection alerts of one event from its raw results.
    fn alerts_for_event(&self, event: &Event, matches: &[EvaluationResult]) -> Vec<Alert> {
        if matches.is_empty() {
            return Vec::new();
        }
        tracing::debug!(
            product = ?event.event_json.get("product"),
            matches = matches.len(),
            "event matched"
        );
        let mut alerts = Vec::with_capacity(matches.len());
        for result in matches {
            let rule_id = result_rule_id(result);
            let rule_path = self.rule_paths.get(&rule_id).cloned();
            alerts.push(Alert {
                rule_id,
                rule_title: result.header.rule_title.clone(),
                description: None,
                rule_path,
                severity: result
                    .header
                    .level
                    .as_ref()
                    .map(|l| format!("{:?}", l))
                    .unwrap_or_else(|| "unknown".to_string()),
                event_json_raw: event.event_json_raw.clone(),
                event_json: event.event_json.clone(),
                event_raw: event.event_raw.clone(),
                event_json_raw_all: event.event_json_raw_all.clone(),
                contributing: None,
            });
        }
        alerts
    }

    /// Drain matched alerts (updates [`EngineStats::alerts_generated`]).
    pub fn get_alerts(&mut self) -> Vec<Alert> {
        let alerts = std::mem::take(&mut self.alerts);
        self.stats.alerts_generated += alerts.len() as u64;
        alerts
    }

    /// True when the rule set carries a loaded correlation.
    pub fn has_correlations(&self) -> bool {
        self.correlation.is_some()
    }

    /// True when `id` is an internal base rule of a multi-document correlation
    /// file (no regression entry of its own).
    pub fn is_internal_rule(&self, id: &Uuid) -> bool {
        self.internal_rule_ids.contains(id)
    }

    /// True when `id` is a base rule of an uncaptured correlation: it must not
    /// be retired from the engine until the correlation is captured.
    pub fn is_locked_rule(&self, id: &Uuid) -> bool {
        self.correlation
            .as_ref()
            .is_some_and(|state| state.is_locked_rule(id))
    }

    /// Base rules currently locked by uncaptured correlations.
    pub fn locked_rule_ids(&self) -> HashSet<Uuid> {
        self.correlation
            .as_ref()
            .map(|state| state.locked_rule_ids())
            .unwrap_or_default()
    }

    /// Mark a correlation as captured as regression data: its later firings
    /// are ignored and its base rules are unlocked.
    pub fn mark_correlation_captured(&mut self, id: &Uuid) {
        if let Some(state) = self.correlation.as_mut() {
            state.mark_captured(id);
        }
    }

    /// Advance the correlation event-time clock to `to_secs`, firing pending
    /// absence deadlines. Returns the correlation alerts emitted; they are not
    /// appended to the FIFO drained by [`Self::get_alerts`].
    pub fn advance_correlation_clock(&mut self, to_secs: i64) -> Vec<Alert> {
        self.correlation
            .as_mut()
            .map(|state| state.advance_clock(to_secs))
            .unwrap_or_default()
    }

    /// Stateless replay of `events` for `regressiondata-check`: detection
    /// alerts plus correlation alerts from a fresh correlation state, with
    /// the event time taken from the events (dateless lines read in UTC from
    /// the reference `reference_secs`, the `info.yml` date; see
    /// `Event::replay_event_time`) and the clock advanced past pending absence
    /// deadlines at the end. Does not touch the live FIFO or counters.
    ///
    /// Only the correlations in `correlation_ids` (the entry's `rules`) are
    /// compiled; the rest of the tree's correlations play no part.
    pub fn evaluate_with_correlations(
        &self,
        events: &[Event],
        reference_secs: i64,
        correlation_ids: &HashSet<Uuid>,
    ) -> Vec<Alert> {
        let Some(template) = self
            .correlation_template
            .as_ref()
            .and_then(|t| t.subset(correlation_ids))
        else {
            return self.evaluate(events);
        };
        let replay_options = CorrelationOptions {
            max_timespan_secs: i64::MAX as u64,
            event_count_max: usize::MAX,
            bound_by_wall_clock: false,
        };
        let Some(mut state) = CorrelationState::build(&template, &self.pipelines, replay_options)
        else {
            return self.evaluate(events);
        };

        let all_matches = self.evaluate_matches(events);
        let mut alerts = Vec::new();
        let mut last_ts = reference_secs;
        for (event, detections) in events.iter().zip(all_matches) {
            let detection_alerts = self.alerts_for_event(event, &detections);
            let timestamp_secs = event.replay_event_time(reference_secs);
            last_ts = last_ts.max(timestamp_secs);
            alerts.extend(detection_alerts.iter().cloned());
            alerts.extend(state.process_event(
                event,
                detections,
                timestamp_secs,
                &detection_alerts,
            ));
        }
        let advance_to = last_ts
            .saturating_add(i64::try_from(template.horizon_secs()).unwrap_or(i64::MAX))
            .saturating_add(1);
        alerts.extend(state.advance_clock(advance_to));
        alerts
    }
}

impl ChannelResolver for DetectionEngine {
    fn resolve_channels(&self, custom_map: &HashMap<String, String>) -> Vec<String> {
        self.resolve_channels(custom_map)
    }
}

// ─── Engine Stats ─────────────────────────────────────────────────────────

/// Cumulative processing counters.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct EngineStats {
    /// Total events evaluated so far.
    pub events_processed: u64,
    /// Total alerts produced so far.
    pub alerts_generated: u64,
}

#[cfg(test)]
mod tests;
