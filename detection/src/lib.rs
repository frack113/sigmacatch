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
use rsigma_eval::pipeline::{Pipeline, PipelineState, parse_pipeline};
use rsigma_eval::{
    CompiledRule, Engine, EvalError, EvaluationResult, LogSourceExtractor, apply_pipelines,
    compile_rule,
};
use rsigma_parser::SigmaRule;
use sha1::{Digest, Sha1};
use sigmacatch_core::config::EngineConfig;
use sigmacatch_core::exchange::{Alert, ChannelResolver, Event};
use sigmacatch_core::rule::RuleProvider;
use sigmacatch_core::util::to_hex;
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
/// A skewed clock or a misread year must not move the correlation clock into
/// the future: that would evict every buffered alert and fire absence
/// deadlines early.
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

/// Rejection policy for rules carrying an `|expand` placeholder that no
/// configured variable resolves (see the pipeline's own comment).
pub const PLACEHOLDER_PIPELINE: &str = include_str!("./pipelines/0_placeholders.yml");

/// Windows logsource add_condition + change_logsource transformations.
pub const WIN_LOGSOURCE_PIPELINE: &str = include_str!("./pipelines/1_win_logsource.yml");

/// Windows field_name_mapping transformations.
pub const WIN_FIELD_PIPELINE: &str = include_str!("./pipelines/2_win_field_name.yml");

/// Linux logsource add_condition + change_logsource transformations.
pub const LNX_LOGSOURCE_PIPELINE: &str = include_str!("./pipelines/3_lnx_logsource.yml");

/// Linux field_name_mapping transformations.
pub const LNX_FIELD_PIPELINE: &str = include_str!("./pipelines/4_lnx_field_name.yml");

/// Generic `category: network` routing transformations (Sigma v2.1.0).
pub const GENERIC_NETWORK_PIPELINE: &str = include_str!("./pipelines/5_generic_network.yml");

mod channel_resolver;

/// Version tag of the HIR cache file format. Bump whenever the cache key
/// derivation or the on-disk layout changes.
const HIR_CACHE_VERSION: &str = "sigmacatch-hir-cache-v4";

/// Derive the cache key for a rule set.
///
/// Versioned tag + the six embedded pipelines (their content feeds the
/// lowered HIR stored in the blob) + the placeholder variables (they are
/// substituted into the rules before lowering) + the rule-set fingerprint.
/// rsigma-eval additionally rejects blobs whose schema version differs from
/// the current build (`decode_rules`), so a toolchain upgrade invalidates the
/// cache even if this key would still match.
fn hir_cache_key(rules: &dyn RuleProvider, placeholders: &HashMap<String, Vec<String>>) -> String {
    let mut hasher = Sha1::new();
    hasher.update(HIR_CACHE_VERSION.as_bytes());
    hasher.update(b"\n");
    // The lowering code lives in this crate: a new release invalidates the cache.
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b"\n");
    hasher.update(PLACEHOLDER_PIPELINE.as_bytes());
    hasher.update(WIN_LOGSOURCE_PIPELINE.as_bytes());
    hasher.update(WIN_FIELD_PIPELINE.as_bytes());
    hasher.update(LNX_LOGSOURCE_PIPELINE.as_bytes());
    hasher.update(LNX_FIELD_PIPELINE.as_bytes());
    hasher.update(GENERIC_NETWORK_PIPELINE.as_bytes());
    hasher.update(b"\n");
    hasher.update(rules.fingerprint().as_bytes());
    // Sorted keys and length-prefixed strings so the encoding is unambiguous
    // and independent of HashMap iteration order.
    let mut entries: Vec<(&String, &Vec<String>)> = placeholders.iter().collect();
    entries.sort_by_key(|(name, _)| *name);
    hasher.update((entries.len() as u64).to_le_bytes());
    for (name, values) in entries {
        hasher.update((name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update((values.len() as u64).to_le_bytes());
        for value in values {
            hasher.update((value.len() as u64).to_le_bytes());
            hasher.update(value.as_bytes());
        }
    }
    to_hex(&hasher.finalize())
}

/// Read a versioned HIR cache file: `key\n` + blob. Returns the blob when the
/// file exists and its first line matches `key`, `None` otherwise.
fn read_hir_cache(path: &Path, key: &str) -> Option<Vec<u8>> {
    let bytes = std::fs::read(path).ok()?;
    let newline = bytes.iter().position(|&b| b == b'\n')?;
    if &bytes[..newline] != key.as_bytes() {
        tracing::info!(
            "HIR cache {} key mismatch (cached {}, expected {}) — recompiling",
            path.display(),
            std::str::from_utf8(&bytes[..newline]).unwrap_or("<non-utf8>"),
            key
        );
        return None;
    }
    Some(bytes[newline + 1..].to_vec())
}

/// Write a versioned HIR cache file (`key\n` + blob), warning on failure.
fn write_hir_cache(path: &Path, key: &str, blob: &[u8]) {
    let mut data = Vec::with_capacity(key.len() + 1 + blob.len());
    data.extend_from_slice(key.as_bytes());
    data.push(b'\n');
    data.extend_from_slice(blob);
    if let Err(e) = std::fs::write(path, &data) {
        tracing::warn!("Failed to write HIR cache to {}: {}", path.display(), e);
    }
}

/// The embedded pipelines, parsed once and cloned per engine rebuild.
struct Pipelines {
    /// Rules whose `|expand` placeholders are unresolved are rejected here.
    placeholders: Pipeline,
    win_logsource: Pipeline,
    win_field: Pipeline,
    /// Linux-specific pipelines for Sysmon-for-Linux events (product: linux).
    lnx_logsource: Pipeline,
    lnx_field: Pipeline,
    /// Generic `category: network` routing (Sigma v2.1.0, product-less).
    generic_network: Pipeline,
}

impl Pipelines {
    /// Parse the six embedded pipelines, in `priority` order, feeding the
    /// configured placeholder variables to the priority-0 placeholder policy.
    fn parse(placeholders: &BTreeMap<String, Vec<String>>) -> Result<Self, DetectionError> {
        let mut placeholder_pipeline =
            parse_embedded_pipeline("placeholders", PLACEHOLDER_PIPELINE)?;
        placeholder_pipeline.vars = placeholders
            .iter()
            .map(|(name, values)| (name.clone(), values.clone()))
            .collect();
        Ok(Self {
            placeholders: placeholder_pipeline,
            win_logsource: parse_embedded_pipeline("win_logsource", WIN_LOGSOURCE_PIPELINE)?,
            win_field: parse_embedded_pipeline("win_field", WIN_FIELD_PIPELINE)?,
            lnx_logsource: parse_embedded_pipeline("lnx_logsource", LNX_LOGSOURCE_PIPELINE)?,
            lnx_field: parse_embedded_pipeline("lnx_field", LNX_FIELD_PIPELINE)?,
            generic_network: parse_embedded_pipeline("generic_network", GENERIC_NETWORK_PIPELINE)?,
        })
    }

    /// The pipelines in the order [`apply_pipelines`] must see them.
    fn ordered(&self) -> [&Pipeline; 6] {
        [
            &self.placeholders,
            &self.win_logsource,
            &self.win_field,
            &self.lnx_logsource,
            &self.lnx_field,
            &self.generic_network,
        ]
    }

    /// Why the placeholder policy rejects `rule` — it carries an `|expand`
    /// placeholder that no pipeline variable resolves — or `None` when the
    /// policy accepts it.
    ///
    /// Replays the policy pipeline on a clone instead of matching the text of
    /// the error rsigma-eval returns, so the two cannot disagree.
    fn rejection(&self, rule: &SigmaRule) -> Option<EvalError> {
        // Seed the state with the pipeline's variables, as `apply_pipelines`
        // does when the engine compiles: a configured placeholder resolves and
        // must not be reported as a rejection.
        let mut state = PipelineState::new(self.placeholders.vars.clone());
        self.placeholders.apply(&mut rule.clone(), &mut state).err()
    }
}

/// Parse one embedded pipeline, naming it in the error.
fn parse_embedded_pipeline(name: &'static str, yaml: &str) -> Result<Pipeline, DetectionError> {
    parse_pipeline(yaml).map_err(|source| DetectionError::Pipeline { name, source })
}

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
    /// UUID → file path, shared via Arc to avoid cloning on reload.
    rule_paths: Arc<HashMap<Uuid, PathBuf>>,
    /// Path to the HIR cache file (None = no caching).
    hir_cache_path: Option<PathBuf>,
    /// Engine toggles, re-applied each time the engine is rebuilt.
    engine_config: EngineConfig,
    /// Correlation state, present when the rule set carries correlations.
    correlation: Option<CorrelationState>,
    /// Rebuild blueprint for stateless correlation replay (regressiondata-check).
    correlation_template: Option<CorrelationTemplate>,
    /// Advance the correlation clock to the wall clock after each batch.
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
}

/// Add `rules` to `engine` like `Engine::add_rules`, but lower and compile the
/// rules in parallel.
///
/// Each rule is cloned, run through `pipelines` (in the order the engine uses:
/// stable by priority), lowered and compiled on a rayon worker; the compiled
/// rules are then handed to the engine in input order with a single index
/// rebuild. Errors are returned as `(index in input, error)`, like
/// `Engine::add_rules`.
///
/// The compiled rules are added through `extend_compiled_rules`, which does not
/// retain their HIR, so a caller that needs `save_hir` must use
/// `Engine::add_rules` instead.
fn add_rules_parallel(
    engine: &mut Engine,
    pipelines: &Pipelines,
    rules: &[SigmaRule],
) -> Vec<(usize, EvalError)> {
    let mut ordered: Vec<Pipeline> = pipelines.ordered().into_iter().cloned().collect();
    ordered.sort_by_key(|p| p.priority);

    let results: Vec<Result<CompiledRule, EvalError>> = rules
        .par_iter()
        .map(|rule| {
            let mut transformed = rule.clone();
            apply_pipelines(&ordered, &mut transformed)?;
            compile_rule(&transformed)
        })
        .collect();

    let mut compiled = Vec::with_capacity(results.len());
    let mut errors = Vec::new();
    for (idx, result) in results.into_iter().enumerate() {
        match result {
            Ok(rule) => compiled.push(rule),
            Err(e) => errors.push((idx, e)),
        }
    }
    engine.extend_compiled_rules(compiled);
    errors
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
        if let Some(ref cache_path) = hir_cache_path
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
            // 0.25 keeps each rule's HIR only when asked, and `save_hir`
            // refuses to write without it. Enable it only when a cache is
            // configured: retaining HIR costs memory on every run.
            if hir_cache_path.is_some() {
                engine.set_retain_hir(true);
            }

            // add_rules (&[SigmaRule]) instead of add_collection avoids cloning
            // the whole Vec; indexes are rebuilt once at the end.
            let errors = if hir_cache_path.is_some() {
                engine.add_rules(rules.rules())
            } else {
                add_rules_parallel(&mut engine, &pipelines, rules.rules())
            };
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
                    Err(e) => tracing::warn!("HIR cache {} not written: {e}", cache_path.display()),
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
    /// Returns the engine plus a vector of (rule_index, error) for rules that
    /// failed to compile, allowing callers to surface the failures. Rules the
    /// placeholder policy rejects are reported here too: the caller wants to
    /// know they will not be evaluated.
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
        let engine_config = EngineConfig::default();
        let pipelines = Pipelines::parse(placeholders)?;
        let mut engine = Self::create_engine(&pipelines, &engine_config);

        let errors = add_rules_parallel(&mut engine, &pipelines, rules.rules());
        let failed: Vec<(usize, DetectionError)> = errors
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
                skipped_rules: Vec::new(),
                events: Vec::new(),
                alerts: Vec::new(),
                stats: EngineStats::default(),
                rule_paths,
                hir_cache_path: None,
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

        // Retain HIR only when a cache path is set, so `save_hir` below can
        // persist the freshly compiled rule set (0.25 keeps rule HIR only on
        // request).
        if self.hir_cache_path.is_some() {
            engine.set_retain_hir(true);
        }

        let errors = if self.hir_cache_path.is_some() {
            engine.add_rules(rules.rules())
        } else {
            add_rules_parallel(&mut engine, &self.pipelines, rules.rules())
        };
        let (errors, skipped_rules) = split_placeholder_rejections(errors, rules, &self.pipelines);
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
        if let Some(ref cache_path) = self.hir_cache_path
            && let Ok(hir) = self.engine.save_hir()
        {
            write_hir_cache(
                cache_path,
                &hir_cache_key(rules, &self.pipelines.placeholders.vars),
                &hir,
            );
        }
        Ok(())
    }

    /// Drop the `retired` rules from the live engine without recompiling the
    /// survivors, then sync the rule bookkeeping to `rules` (which must already
    /// have had the retired ids removed).
    ///
    /// [`Self::reload_rules`] re-lowers and recompiles every remaining rule
    /// (about 3 s on the SigmaHQ Windows set) to get the same result: the
    /// survivors keep their already-compiled form and only the engine indexes
    /// are rebuilt. With a HIR cache configured the cache must be rewritten
    /// from freshly compiled rules, so that case falls back to a full reload.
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

    /// Set the path for HIR cache file. When set, the compiled engine
    /// state is persisted after each rule change and loaded on next
    /// construction if available, avoiding re-compilation of all rules.
    pub fn set_hir_cache(&mut self, path: impl Into<PathBuf>) {
        self.hir_cache_path = Some(path.into());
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
        let compiled =
            self.engine.rules().iter().find(|r| {
                r.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()) == Some(*rule_id)
            })?;
        let json_event = JsonEvent::borrow(&event.event_json);
        let explanation = rsigma_eval::explain_rule(compiled, &json_event);
        serde_json::to_value(explanation).ok()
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
    /// The bloom pre-filter and logsource pruning are both active.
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

    /// Batch-evaluate `events` and return the raw rsigma results per event,
    /// index-aligned with `events`.
    fn evaluate_matches(&self, events: &[Event]) -> Vec<Vec<EvaluationResult>> {
        if events.is_empty() {
            return Vec::new();
        }
        // Evaluate in bounded chunks. Each event gets a dotted-path index
        // (borrowing its JSON), so rsigma's field probes are one hash lookup
        // instead of a path parse; the indexes are dropped after each chunk
        // to keep the transient memory small.
        const CHUNK: usize = 2048;
        let mut all_matches = Vec::with_capacity(events.len());
        for chunk in events.chunks(CHUNK) {
            let indexed: Vec<IndexedEvent<'_>> = chunk
                .par_iter()
                .map(|event| IndexedEvent::new(&event.event_json))
                .collect();
            let refs: Vec<&IndexedEvent<'_>> = indexed.iter().collect();

            // Batch evaluation: single call to rsigma-eval's optimized engine,
            // which uses the CandidateIndex, bloom pre-filter, cross-rule
            // Aho-Corasick prefilter, and logsource extractor to skip
            // non-matching rules efficiently.
            all_matches.extend(self.engine.evaluate_batch(&refs));
        }
        all_matches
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
            // Parsed, not looked up by its text: the rule file may spell the
            // id in uppercase (#219).
            let rule_id = result
                .header
                .rule_id
                .as_deref()
                .and_then(|id| Uuid::parse_str(id).ok())
                .unwrap_or(Uuid::nil());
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
mod tests {
    use super::*;
    use sigmacatch_core::rule::SigmahqRules;
    use std::fs;

    const MINIMAL_RULE_YAML: &str = r#"title: Test Rule
id: 11111111-1111-1111-1111-111111111111
status: stable
description: A minimal test rule
author: Test Author
logsource:
  product: windows
detection:
  selection:
    event_id: 1
  condition: selection
"#;

    const SECOND_RULE_YAML: &str = r#"title: Second Rule
id: 22222222-2222-2222-2222-222222222222
status: stable
description: A second test rule
author: Test Author
logsource:
  product: windows
detection:
  selection:
    event_id: 2
  condition: selection
"#;

    #[test]
    fn test_linux_field_pipeline_maps_new_ebpf_fields() {
        for field in [
            "SessionId",
            "TtyNr",
            "Cgroup",
            "NamespacePid",
            "NamespaceMnt",
            "NamespaceNet",
            "NamespaceUser",
            "NamespaceUts",
            "NamespaceIpc",
            "NamespaceCgroup",
            "Syscall",
            "Result",
            "Mode",
            "Owner",
            "Group",
            "Length",
            "ModuleName",
            "BytesWritten",
            "TargetUid0",
            "TargetUid1",
            "TargetUid2",
            "GroupCount",
            "Option",
            "Arg2",
            "Arg3",
            "Arg4",
        ] {
            assert!(
                LNX_FIELD_PIPELINE.contains(&format!("      {field}: Event.EventData.{field}")),
                "missing Linux field mapping for {field}"
            );
        }
    }

    #[test]
    fn test_linux_extension_rule_matches_mapped_field() {
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(
            rules_dir.join("file_chmod.yml"),
            r#"title: File mode changed
id: 33333333-3333-3333-3333-333333333333
status: test
author: Test Author
logsource:
  product: linux
  category: file_chmod
detection:
  selection:
    Mode: "0o755"
  condition: selection
"#,
        )
        .unwrap();

        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
        let mut engine = DetectionEngine::new(&rules).unwrap();
        let json = serde_json::json!({
            "Event": {
                "System": {
                    "Provider": { "#attributes": { "Name": "Linux-Sysmon" } },
                    "EventID": 504,
                    "Channel": "Linux-Sysmon/Operational"
                },
                "EventData": {
                    "Image": "/usr/bin/chmod",
                    "TargetFilename": "/tmp/file",
                    "Mode": "0o755"
                }
            }
        });
        let mut event = Event::new(json.clone(), json, Vec::new());
        event.inject_logsource_fields_for("linux", None);
        engine.put_events(vec![event]);
        engine.process_events();
        assert_eq!(engine.get_alerts().len(), 1);
    }

    /// A generic `category: network` / `service: connection` rule is mapped
    /// onto the Sysmon EID 3 network_connection telemetry (Windows ETW/driver
    /// and Linux eBPF) with the generic field vocabulary.
    #[test]
    fn test_generic_network_connection_rule_matches_eid3() {
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(
            rules_dir.join("generic_connection.yml"),
            r#"title: Generic Network Connection
id: 44444444-4444-4444-4444-444444444444
status: test
author: Test Author
logsource:
  category: network
  service: connection
detection:
  selection:
    source.ip: 128.232.110.120
    destination.ip|cidr: 66.35.250.0/24
    destination.port: 80
    network.transport: tcp
    network.type: ipv4
    network.community_id: "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
  condition: selection
"#,
        )
        .unwrap();

        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
        let mut engine = DetectionEngine::new(&rules).unwrap();
        assert_eq!(engine.rule_count(), 1);

        let event = |event_id: u32, source_ip: &str| {
            let json = serde_json::json!({
                "Event": {
                    "System": {
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "EventID": event_id
                    },
                    "EventData": {
                        "SourceIp": source_ip,
                        "SourcePort": "34855",
                        "DestinationIp": "66.35.250.204",
                        "DestinationPort": "80",
                        "Protocol": "tcp",
                        "NetworkType": "ipv4",
                        "CommunityId": "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
                    }
                }
            });
            let mut event = Event::new(json.clone(), json, Vec::new());
            event.inject_logsource_fields_for("windows", None);
            event
        };

        engine.put_events(vec![event(3, "128.232.110.120")]);
        engine.process_events();
        assert_eq!(engine.get_alerts().len(), 1);

        // Wrong source IP and a DNS event must not match.
        engine.put_events(vec![event(3, "10.0.0.9"), event(22, "128.232.110.120")]);
        engine.process_events();
        assert_eq!(engine.get_alerts().len(), 0);
    }

    /// A generic `category: network` / `service: dns` rule is mapped onto the
    /// Sysmon EID 22 dns_query telemetry on Windows and Linux.
    #[test]
    fn test_generic_network_dns_rule_matches_eid22() {
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(
            rules_dir.join("generic_dns.yml"),
            r#"title: Generic DNS Query
id: 55555555-5555-5555-5555-555555555555
status: test
author: Test Author
logsource:
  category: network
  service: dns
detection:
  selection:
    dns.question.name|endswith: '.evil.example'
    dns.question.type: A
  condition: selection
"#,
        )
        .unwrap();

        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
        let mut engine = DetectionEngine::new(&rules).unwrap();

        let event = |channel: &str, product: &str, query: &str| {
            let json = serde_json::json!({
                "Event": {
                    "System": {
                        "Channel": channel,
                        "EventID": 22
                    },
                    "EventData": {
                        "QueryName": query,
                        "QueryStatus": "0",
                        "QueryType": "A"
                    }
                }
            });
            let mut event = Event::new(json.clone(), json, Vec::new());
            event.inject_logsource_fields_for(product, None);
            event
        };

        // Windows Sysmon channel and Linux-Sysmon (eBPF) channel both resolve
        // to service sysmon + category dns_query.
        engine.put_events(vec![
            event(
                "Microsoft-Windows-Sysmon/Operational",
                "windows",
                "host.evil.example",
            ),
            event("Linux-Sysmon/Operational", "linux", "host.evil.example"),
        ]);
        engine.process_events();
        assert_eq!(engine.get_alerts().len(), 2);

        engine.put_events(vec![event(
            "Microsoft-Windows-Sysmon/Operational",
            "windows",
            "host.good.example",
        )]);
        engine.process_events();
        assert_eq!(engine.get_alerts().len(), 0);
    }

    #[test]
    fn test_resolve_channels_generic_network_rule() {
        // After the generic-network pipeline the rule carries service: sysmon,
        // so the Windows collector resolves the Sysmon channel from it.
        let channels = channels_for("  category: network\n  service: dns\n");
        assert_eq!(channels, vec!["Microsoft-Windows-Sysmon/Operational"]);
    }

    #[test]
    fn test_engine_with_rule_index() {
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(rules_dir.join("win_rule.yml"), MINIMAL_RULE_YAML).unwrap();

        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();

        let engine = DetectionEngine::new(&rules).unwrap();
        assert_eq!(engine.rule_count(), 1);
    }

    /// The prefilters change speed, never the matches: the same event matches
    /// the same rule with both toggles off (default) and on.
    #[test]
    fn test_engine_config_toggles_do_not_change_matches() {
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(rules_dir.join("test_rule.yml"), MINIMAL_RULE_YAML).unwrap();
        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();

        let event_json = serde_json::json!({"event_id": 1});
        let mut alerts_per_config = Vec::new();
        for (ac, bloom) in [(false, false), (true, true)] {
            let config = EngineConfig {
                cross_rule_ac: ac,
                bloom_prefilter: bloom,
            };
            let mut engine =
                DetectionEngine::new_with_options(&rules, None, &config, &BTreeMap::new()).unwrap();
            assert_eq!(engine.engine().cross_rule_ac_enabled(), ac);
            assert_eq!(engine.engine().bloom_prefilter_enabled(), bloom);
            engine.put_event(Event::new(
                event_json.clone(),
                event_json.clone(),
                Vec::new(),
            ));
            engine.process_events();
            alerts_per_config.push(engine.get_alerts().len());
            // A rebuild keeps the configured toggles.
            engine.reload_rules(&rules).unwrap();
            assert_eq!(engine.engine().cross_rule_ac_enabled(), ac);
            assert_eq!(engine.engine().bloom_prefilter_enabled(), bloom);
        }
        assert_eq!(alerts_per_config[0], alerts_per_config[1]);
        assert_eq!(alerts_per_config[0], 1);
    }

    /// Parallel compilation yields the same compiled rules, in the same order,
    /// as the serial `Engine::add_rules` path (used when a HIR cache is set).
    #[test]
    fn test_parallel_compile_matches_serial_add_rules() {
        let entries: Vec<(String, String)> = (0..40)
            .map(|i| {
                let yaml = if i % 2 == 0 {
                    MINIMAL_RULE_YAML.to_string()
                } else {
                    SECOND_RULE_YAML.to_string()
                }
                .replace(
                    "11111111-1111-1111-1111-111111111111",
                    &format!("00000000-0000-4000-8000-{i:012}"),
                )
                .replace(
                    "22222222-2222-2222-2222-222222222222",
                    &format!("00000000-0000-4000-9000-{i:012}"),
                );
                (format!("r{i}.yml"), yaml)
            })
            .collect();
        let refs: Vec<(&str, &str)> = entries
            .iter()
            .map(|(n, y)| (n.as_str(), y.as_str()))
            .collect();
        let rules = rules_from(&refs);
        assert_eq!(rules.len(), 40);

        let parallel = DetectionEngine::new(&rules).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let serial =
            DetectionEngine::new_with_hir_cache(&rules, Some(dir.path().join("c.hir"))).unwrap();

        assert_eq!(parallel.rule_count(), 40);
        assert_eq!(
            format!("{:?}", parallel.engine().rules()),
            format!("{:?}", serial.engine().rules()),
            "compiled rules must be identical and in input order"
        );

        // Same lenient behaviour on a rule set with an uncompilable rule.
        let mut with_bad = refs.clone();
        with_bad.push(("bad.yml", BAD_RULE_YAML));
        let rules_bad = rules_from(&with_bad);
        let (lenient, failed) = DetectionEngine::new_lenient(&rules_bad).unwrap();
        assert_eq!(lenient.rule_count(), 40);
        assert_eq!(failed.len(), 1);
        let bad_pos = rules_bad
            .rules()
            .iter()
            .position(|r| r.id.as_deref() == Some("bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb"))
            .unwrap();
        assert_eq!(
            failed[0].0, bad_pos,
            "error index is the position in the input"
        );
    }

    #[test]
    fn test_put_events_and_process() {
        let rules = SigmahqRules::default();
        let mut engine = DetectionEngine::new(&rules).unwrap();
        engine.put_events(vec![
            Event::new(serde_json::json!({}), serde_json::json!({}), Vec::new()),
            Event::new(serde_json::json!({}), serde_json::json!({}), Vec::new()),
        ]);

        engine.process_events();

        let stats = engine.stats();
        assert_eq!(stats.events_processed, 2);
    }

    #[test]
    fn test_process_events_and_get_alerts() {
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(rules_dir.join("test_rule.yml"), MINIMAL_RULE_YAML).unwrap();

        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();

        let mut engine = DetectionEngine::new(&rules).unwrap();
        let event_json = serde_json::json!({"event_id": 1});
        let event = Event::new(event_json.clone(), event_json, Vec::new());
        engine.put_events(vec![event]);
        engine.process_events();

        let alerts = engine.get_alerts();
        let stats = engine.stats();
        assert_eq!(stats.alerts_generated, alerts.len() as u64);
    }

    #[test]
    fn test_reload_rules_after_exclude() {
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(rules_dir.join("win_rule.yml"), MINIMAL_RULE_YAML).unwrap();

        let mut rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();

        let mut engine = DetectionEngine::new(&rules).unwrap();
        assert_eq!(engine.rule_count(), 1);

        let rule_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        rules.remove_id(&rule_id);
        engine.reload_rules(&rules).unwrap();
        assert_eq!(engine.rule_count(), 0);
    }

    /// Retiring a rule drops exactly that rule: the survivors still match, the
    /// retired one no longer does, and the engine keeps its toggles.
    #[test]
    fn test_retire_rules_keeps_survivors_without_recompiling() {
        let mut rules = rules_from(&[("a.yml", MINIMAL_RULE_YAML), ("b.yml", SECOND_RULE_YAML)]);
        let mut engine = DetectionEngine::new(&rules).unwrap();
        assert_eq!(engine.rule_count(), 2);

        let b_id = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
        rules.remove_id(&b_id);
        engine.retire_rules(&HashSet::from([b_id]), &rules).unwrap();
        assert_eq!(engine.rule_count(), 1);

        // The survivor keeps matching and keeps its rule path bookkeeping.
        let reference = {
            let only_a = rules_from(&[("a.yml", MINIMAL_RULE_YAML)]);
            let mut fresh = DetectionEngine::new(&only_a).unwrap();
            let json = serde_json::json!({"event_id": 1});
            fresh.put_event(Event::new(json.clone(), json, Vec::new()));
            fresh.process_events();
            fresh
                .get_alerts()
                .iter()
                .map(|a| a.rule_id)
                .collect::<Vec<_>>()
        };
        let json = serde_json::json!({"event_id": 1});
        engine.put_event(Event::new(json.clone(), json, Vec::new()));
        engine.process_events();
        let got: Vec<Uuid> = engine.get_alerts().iter().map(|a| a.rule_id).collect();
        assert_eq!(got, reference);
        assert_eq!(got.len(), 1);
    }

    fn rule_with_category(id: &str, category: &str) -> String {
        format!(
            r#"title: {category} rule
id: {id}
status: stable
level: critical
author: Test Author
logsource:
  product: windows
  category: {category}
detection:
  selection:
    foo: bar
  condition: selection
"#
        )
    }

    /// An alert carries the UUID and the file of its rule even when the rule
    /// file spells the id in uppercase (#219): it used to fall back to the nil
    /// UUID, with no rule path.
    #[test]
    fn an_uppercase_rule_id_is_attributed_to_its_rule() {
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        let id = "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa";
        fs::write(
            rules_dir.join("upper.yml"),
            rule_with_category(&id.to_uppercase(), "wmi_event"),
        )
        .unwrap();

        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
        let mut engine = DetectionEngine::new(&rules).unwrap();
        let event_json =
            serde_json::json!({ "Event": { "System": { "EventID": 19 } }, "foo": "bar" });
        engine.put_events(vec![Event::new(event_json.clone(), event_json, Vec::new())]);
        engine.process_events();
        let alerts = engine.get_alerts();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id, Uuid::parse_str(id).unwrap());
        assert_eq!(
            alerts[0].rule_path.as_deref(),
            Some(rules_dir.join("upper.yml").as_path())
        );
    }

    fn evaluate_eventid(category: &str, event_id: u32) -> usize {
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(
            rules_dir.join("cat_rule.yml"),
            rule_with_category("11111111-1111-1111-1111-111111111111", category),
        )
        .unwrap();

        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
        let mut engine = DetectionEngine::new(&rules).unwrap();
        let event_json = serde_json::json!({
            "Event": { "System": { "EventID": event_id } },
            "foo": "bar"
        });
        let event = Event::new(event_json.clone(), event_json, Vec::new());
        engine.put_events(vec![event]);
        engine.process_events();
        engine.get_alerts().len()
    }

    #[test]
    fn test_list_valued_add_condition_wmi_event() {
        assert_eq!(evaluate_eventid("wmi_event", 19), 1);
        assert_eq!(evaluate_eventid("wmi_event", 20), 1);
        assert_eq!(evaluate_eventid("wmi_event", 21), 1);
        assert_eq!(evaluate_eventid("wmi_event", 1), 0);
    }

    #[test]
    fn test_list_valued_add_condition_sysmon_status() {
        assert_eq!(evaluate_eventid("sysmon_status", 4), 1);
        assert_eq!(evaluate_eventid("sysmon_status", 16), 1);
        assert_eq!(evaluate_eventid("sysmon_status", 1), 0);
    }

    #[test]
    fn test_list_valued_add_condition_pipe_created() {
        assert_eq!(evaluate_eventid("pipe_created", 17), 1);
        assert_eq!(evaluate_eventid("pipe_created", 18), 1);
        assert_eq!(evaluate_eventid("pipe_created", 1), 0);
    }

    #[test]
    fn test_list_valued_add_condition_registry_event() {
        assert_eq!(evaluate_eventid("registry_event", 12), 1);
        assert_eq!(evaluate_eventid("registry_event", 13), 1);
        assert_eq!(evaluate_eventid("registry_event", 14), 1);
        assert_eq!(evaluate_eventid("registry_event", 1), 0);
    }

    #[test]
    fn test_ps_module_pruned_for_unmapped_powershell_eventid() {
        // The reference SigmaHQ harness maps ps_module to EventID 4103 only.
        // ps_module rules carry no EventID condition in windows.yml (only
        // sysmon categories get one), so without the injected category
        // sentinel an unrelated PowerShell console error (EID 4100) would be
        // evaluated against them — a real FP committed on sigmacatch/20260807.
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(
            rules_dir.join("ps_module_rule.yml"),
            rule_with_category("11111111-1111-1111-1111-111111111111", "ps_module"),
        )
        .unwrap();

        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
        let mut engine = DetectionEngine::new(&rules).unwrap();

        let ps_event = |event_id: u32| {
            let json = serde_json::json!({
                "Event": {
                    "System": {
                        "Provider": { "#attributes": { "Name": "Microsoft-Windows-PowerShell" } },
                        "EventID": event_id,
                        "Channel": "Microsoft-Windows-PowerShell/Operational"
                    },
                    "EventData": { "ContextInfo": "Application hôte = powershell.exe" }
                },
                "foo": "bar"
            });
            let mut event = Event::new(json.clone(), json, Vec::new());
            event.inject_logsource_fields();
            event
        };

        // EID 4100 console error: injected category sentinel prunes the rule.
        engine.put_events(vec![ps_event(4100)]);
        engine.process_events();
        assert_eq!(engine.get_alerts().len(), 0);

        // EID 4103 module logging: category matches, rule evaluated, alert.
        engine.put_events(vec![ps_event(4103)]);
        engine.process_events();
        assert_eq!(engine.get_alerts().len(), 1);
    }

    /// Classic PowerShell rules match `Data|contains` (mapped to
    /// `Event.EventData.Data`) against the unnamed <Data> elements of the
    /// "Windows PowerShell" channel, for each of the three classic categories.
    #[test]
    fn test_ps_classic_data_contains_matches_unnamed_data() {
        for (event_id, category) in [
            (400, "ps_classic_start"),
            (600, "ps_classic_provider_start"),
            (800, "ps_classic_script"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let sigma_dir = dir.path().join("sigma");
            let rules_dir = sigma_dir.join("rules");
            fs::create_dir_all(&rules_dir).unwrap();
            fs::write(
                rules_dir.join("ps_classic.yml"),
                format!(
                    "title: Classic\nid: 11111111-1111-1111-1111-111111111111\nstatus: test\n\
                     logsource:\n  product: windows\n  category: {category}\ndetection:\n  \
                     selection:\n    Data|contains: 'HostApplication=powershell -NoProfile'\n  \
                     condition: selection\nlevel: low\n"
                ),
            )
            .unwrap();
            let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
            let mut engine = DetectionEngine::new(&rules).unwrap();

            let xml = format!(
                r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="PowerShell"/>
    <EventID Qualifiers="0">{event_id}</EventID>
    <TimeCreated SystemTime="2026-12-20T09:31:27.9550256Z"/>
    <Channel>Windows PowerShell</Channel>
    <Computer>host</Computer>
  </System>
  <EventData>
    <Data>Available</Data>
    <Data>None</Data>
    <Data>	NewEngineState=Available
	HostApplication=powershell -NoProfile -Command Write-Output probe
	EngineVersion=5.1</Data>
  </EventData>
</Event>"#
            );
            engine.put_event(Event::from_xml_injected(&xml, "windows", None).unwrap());
            engine.process_events();
            assert_eq!(engine.get_alerts().len(), 1, "{category}");
        }
    }

    /// Regression: WMI rule `win_wmi_persistence` with `filter_scmevent` must
    /// exclude SCM Event Provider events. Before the fix, the pipeline mapped
    /// `Provider` → `Event.System.Provider.#attributes.Name` (the WMI-Activity
    /// provider) instead of `Event.UserData.Operation_EssStarted.Provider` (the
    /// SCM filter field), so `filter_scmevent` never fired — false positive.
    #[test]
    fn test_wmi_filter_scmevent_excludes_scm_event() {
        let sigma_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("sigma");
        let wmi_rule_path = sigma_dir.join("rules/windows/builtin/wmi/win_wmi_persistence.yml");
        if !wmi_rule_path.exists() {
            return; // sigma submodule not cloned — skip
        }
        let dir = tempfile::tempdir().unwrap();
        let test_sigma = dir.path().join("sigma");
        let test_rules = test_sigma.join("rules/windows/builtin/wmi");
        fs::create_dir_all(&test_rules).unwrap();
        fs::copy(&wmi_rule_path, test_rules.join("win_wmi_persistence.yml")).unwrap();

        let rules = SigmahqRules::new_from_path(&test_sigma).unwrap();
        let mut engine = DetectionEngine::new(&rules).unwrap();

        // SCM Event Provider event that should be excluded by filter_scmevent.
        let event_json = serde_json::json!({
            "Event": {
                "System": {
                    "Provider": { "#attributes": { "Name": "Microsoft-Windows-WMI-Activity" } },
                    "EventID": 5859,
                    "Channel": "Microsoft-Windows-WMI-Activity/Operational"
                },
                "UserData": {
                    "Operation_EssStarted": {
                        "Provider": "SCM Event Provider",
                        "Query": "select * from MSFT_SCMEventLogEvent",
                        "User": "S-1-5-32-544",
                        "PossibleCause": "Permanent"
                    }
                }
            },
            "product": "windows",
            "service": "wmi"
        });
        let mut event = Event::new(event_json.clone(), event_json, Vec::new());
        event.inject_logsource_fields();
        engine.put_events(vec![event]);
        engine.process_events();
        let alerts = engine.get_alerts();
        assert_eq!(
            alerts.len(),
            0,
            "SCM Event Provider event must be excluded by filter_scmevent"
        );
    }

    /// Regression: shellcode injection rule must match Sysmon EventID 10 with
    /// GrantedAccess=0x1f3fff and CallTrace containing 'UNKNOWN'.
    #[test]
    fn test_shellcode_injection_matches_calltrace_unknown() {
        let sigma_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("sigma");
        let rule_path = sigma_dir.join(
            "rules-threat-hunting/windows/process_access/proc_access_win_susp_potential_shellcode_injection.yml",
        );
        if !rule_path.exists() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let test_sigma = dir.path().join("sigma");
        let test_rules = test_sigma.join("rules-threat-hunting/windows/process_access");
        fs::create_dir_all(&test_rules).unwrap();
        fs::copy(
            &rule_path,
            test_rules.join("proc_access_win_susp_potential_shellcode_injection.yml"),
        )
        .unwrap();

        let rules = SigmahqRules::new_from_path(&test_sigma).unwrap();
        let mut engine = DetectionEngine::new(&rules).unwrap();

        let event_json = serde_json::json!({
            "Event": {
                "System": {
                    "Provider": { "#attributes": { "Name": "Microsoft-Windows-Sysmon" } },
                    "EventID": 10,
                    "Channel": "Microsoft-Windows-Sysmon/Operational"
                },
                "EventData": {
                    "SourceImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "TargetImage": "C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "GrantedAccess": "0x1f3fff",
                    "CallTrace": "C:\\WINDOWS\\SYSTEM32\\ntdll.dll+160844|UNKNOWN(00007FF8E480D033)"
                }
            },
            "product": "windows",
            "category": "process_access"
        });
        let mut event = Event::new(event_json.clone(), event_json, Vec::new());
        event.inject_logsource_fields();
        engine.put_events(vec![event]);
        engine.process_events();
        let alerts = engine.get_alerts();
        assert_eq!(
            alerts.len(),
            1,
            "shellcode injection rule must match CallTrace with UNKNOWN"
        );
    }

    /// Regression: elevated system shell rule must match Sysmon EventID 1 with
    /// User containing 'AUTORI' and LogonId 0x3e7.
    #[test]
    fn test_elevated_system_shell_matches_user_autori() {
        let sigma_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("sigma");
        let rule_path = sigma_dir.join(
            "rules/windows/process_creation/proc_creation_win_susp_elevated_system_shell_uncommon_parent.yml",
        );
        if !rule_path.exists() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let test_sigma = dir.path().join("sigma");
        let test_rules = test_sigma.join("rules/windows/process_creation");
        fs::create_dir_all(&test_rules).unwrap();
        fs::copy(
            &rule_path,
            test_rules.join("proc_creation_win_susp_elevated_system_shell_uncommon_parent.yml"),
        )
        .unwrap();

        let rules = SigmahqRules::new_from_path(&test_sigma).unwrap();
        let mut engine = DetectionEngine::new(&rules).unwrap();

        let event_json = serde_json::json!({
            "Event": {
                "System": {
                    "Provider": { "#attributes": { "Name": "Microsoft-Windows-Sysmon" } },
                    "EventID": 1,
                    "Channel": "Microsoft-Windows-Sysmon/Operational"
                },
                "EventData": {
                    "Image": "C:\\Windows\\SysWOW64\\cmd.exe",
                    "OriginalFileName": "Cmd.Exe",
                    "CommandLine": "cmd.exe",
                    "CurrentDirectory": "C:\\WINDOWS\\system32\\",
                    "User": "AUTORITE NT\\Système",
                    "LogonId": "0x3e7",
                    "ParentImage": "C:\\Windows\\DOBOsAEp.exe",
                    "ParentCommandLine": "C:\\WINDOWS\\DOBOsAEp.exe"
                }
            },
            "product": "windows",
            "category": "process_creation"
        });
        let mut event = Event::new(event_json.clone(), event_json, Vec::new());
        event.inject_logsource_fields();
        engine.put_events(vec![event]);
        engine.process_events();
        let alerts = engine.get_alerts();
        assert_eq!(
            alerts.len(),
            1,
            "elevated system shell rule must match User with AUTORI"
        );
    }

    /// Regression: registry_event_add_local_hidden_user rule must match
    /// Sysmon EventID 13 with TargetObject containing SAM path and Image
    /// ending with lsass.exe.
    #[test]
    fn test_registry_hidden_user_matches() {
        let sigma_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("sigma");
        let rule_path = sigma_dir
            .join("rules/windows/registry/registry_event/registry_event_add_local_hidden_user.yml");
        if !rule_path.exists() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let test_sigma = dir.path().join("sigma");
        let test_rules = test_sigma.join("rules/windows/registry/registry_event");
        fs::create_dir_all(&test_rules).unwrap();
        fs::copy(
            &rule_path,
            test_rules.join("registry_event_add_local_hidden_user.yml"),
        )
        .unwrap();

        let rules = SigmahqRules::new_from_path(&test_sigma).unwrap();
        let mut engine = DetectionEngine::new(&rules).unwrap();

        let event_json = serde_json::json!({
            "Event": {
                "System": {
                    "Provider": { "#attributes": { "Name": "Microsoft-Windows-Sysmon" } },
                    "EventID": 13,
                    "Channel": "Microsoft-Windows-Sysmon/Operational"
                },
                "EventData": {
                    "RuleName": "Hidden Local Account Created",
                    "EventType": "SetValue",
                    "Image": "C:\\Windows\\system32\\lsass.exe",
                    "TargetObject": "HKLM\\SAM\\SAM\\Domains\\Account\\Users\\Names\\hideme0007$\\(Default)",
                    "Details": "Binary Data"
                }
            },
            "product": "windows",
            "category": "registry_event"
        });
        let mut event = Event::new(event_json.clone(), event_json, Vec::new());
        event.inject_logsource_fields();
        engine.put_events(vec![event]);
        engine.process_events();
        let alerts = engine.get_alerts();
        assert_eq!(
            alerts.len(),
            1,
            "registry hidden user rule must match Sysmon EventID 13 with SAM path"
        );
    }

    fn channels_for(logsource: &str) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        let yaml = format!(
            r#"title: channel rule
id: 11111111-1111-1111-1111-111111111111
status: stable
author: Test Author
logsource:
{logsource}
detection:
  selection:
    foo: bar
  condition: selection
"#
        );
        fs::write(rules_dir.join("chan_rule.yml"), yaml).unwrap();
        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
        let engine = DetectionEngine::new(&rules).unwrap();
        engine.resolve_channels(&HashMap::new())
    }

    #[test]
    fn test_resolve_channels_pipeline_rewrites_sysmon_category() {
        // process_creation is routed to service: sysmon by the windows
        // pipeline (#437) → the Security channel is no longer collected.
        let channels = channels_for("  product: windows\n  category: process_creation\n");
        assert_eq!(channels, vec!["Microsoft-Windows-Sysmon/Operational"]);
    }

    #[test]
    fn test_resolve_channels_sysmon_subcategory() {
        let channels = channels_for("  product: windows\n  category: registry_delete\n");
        assert_eq!(channels, vec!["Microsoft-Windows-Sysmon/Operational"]);
    }

    #[test]
    fn test_resolve_channels_service_only() {
        let channels = channels_for("  product: windows\n  service: sysmon\n");
        assert_eq!(channels, vec!["Microsoft-Windows-Sysmon/Operational"]);
    }

    #[test]
    fn test_resolve_channels_service_security() {
        let channels = channels_for("  product: windows\n  service: security\n");
        assert_eq!(channels, vec!["Security"]);
    }

    #[test]
    fn test_resolve_channels_unmapped_category() {
        // A category absent from CATEGORY_CHANNELS (login was removed — not a
        // valid Sigma taxonomy category) resolves to no channels (fail-closed).
        let channels = channels_for("  product: windows\n  category: login\n");
        assert!(channels.is_empty());
    }

    #[test]
    fn test_resolve_channels_ps_module() {
        let channels = channels_for("  product: windows\n  category: ps_module\n");
        assert_eq!(
            channels,
            vec![
                "Microsoft-Windows-PowerShell/Operational".to_string(),
                "PowerShellCore/Operational".to_string()
            ]
        );
    }

    #[test]
    fn test_resolve_channels_custom_map() {
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(
            rules_dir.join("chan_rule.yml"),
            rule_with_category("11111111-1111-1111-1111-111111111111", "process_creation"),
        )
        .unwrap();
        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
        let engine = DetectionEngine::new(&rules).unwrap();
        let mut custom_map = HashMap::new();
        custom_map.insert(
            "Custom-Channel/Operational".to_string(),
            "sysmon".to_string(),
        );
        let channels = engine.resolve_channels(&custom_map);
        assert_eq!(
            channels,
            vec![
                "Custom-Channel/Operational".to_string(),
                "Microsoft-Windows-Sysmon/Operational".to_string()
            ]
        );
    }

    #[test]
    fn test_resolve_channels_union_across_rules() {
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(
            rules_dir.join("a_proc.yml"),
            rule_with_category("11111111-1111-1111-1111-111111111111", "process_creation"),
        )
        .unwrap();
        let yaml = rule_with_category("22222222-2222-2222-2222-222222222222", "login")
            .replace("category: login", "category: login\n  service: security");
        fs::write(rules_dir.join("b_login.yml"), yaml).unwrap();
        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
        let engine = DetectionEngine::new(&rules).unwrap();
        let channels = engine.resolve_channels(&HashMap::new());
        assert_eq!(
            channels,
            vec![
                "Microsoft-Windows-Sysmon/Operational".to_string(),
                "Security".to_string()
            ]
        );
    }

    #[test]
    fn test_resolve_channels_ignores_non_windows() {
        let channels = channels_for("  product: linux\n  category: process_creation\n");
        assert!(channels.is_empty());
    }

    #[test]
    fn test_resolve_channels_unknown_service() {
        let channels = channels_for("  product: windows\n  service: nonexistent\n");
        assert!(channels.is_empty());
    }

    #[test]
    fn test_resolve_channels_service_case_insensitive() {
        // "Sysmon" (mixed case) must resolve just like "sysmon".
        let channels = channels_for("  product: windows\n  service: Sysmon\n");
        assert_eq!(channels, vec!["Microsoft-Windows-Sysmon/Operational"]);
    }

    #[test]
    fn test_resolve_channels_category_case_insensitive() {
        // "Ps_Module" (mixed case) must resolve just like "ps_module".
        let channels = channels_for("  product: windows\n  category: Ps_Module\n");
        assert_eq!(
            channels,
            vec![
                "Microsoft-Windows-PowerShell/Operational".to_string(),
                "PowerShellCore/Operational".to_string()
            ]
        );
    }

    #[test]
    fn test_new_lenient_skips_failing_rules() {
        let good_rule = r#"title: Good Rule
id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa
status: stable
level: low
author: Test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image: "foo"
  condition: selection
"#;

        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(rules_dir.join("bad_rule.yml"), BAD_RULE_YAML).unwrap();
        fs::write(rules_dir.join("good_rule.yml"), good_rule).unwrap();

        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();

        // new_lenient should succeed and return the engine plus failed rules
        let (engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();

        // Good rule should be loaded
        assert_eq!(engine.rule_count(), 1);

        // One rule should have failed
        assert_eq!(failed.len(), 1);
        let (idx, _err) = &failed[0];
        // The bad rule is at some index; verify it's captured
        assert!(*idx < rules.len());
    }

    /// A rule that parses but cannot be compiled.
    ///
    /// The invariant these tests exercise is a *compile* failure, so the
    /// fixture must survive `parse_sigma_yaml`: rsigma drops a rule that fails
    /// to parse before it ever reaches `Engine::add_rules`, which would make
    /// the engine succeed and the test assert nothing. Since rsigma 0.24 the
    /// obvious semantic abuses (`|contains|fieldref`, `|gt|lt`, a numeric value
    /// under `|contains`) are parse errors, not compile errors.
    ///
    /// A lookahead is the case the parser deliberately lets through: pySigma
    /// accepts it, `fancy-regex` validates it, and only the evaluator's regex
    /// engine — which has no lookaround — rejects it, as `InvalidRegex`.
    const BAD_RULE_YAML: &str = r#"title: Bad Rule
id: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb
status: experimental
level: low
author: Test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|re: "(?=foo)bar"
  condition: selection
"#;

    /// The rule from #129: an `|expand` filter whose `%known_cdcs%`
    /// placeholder no pipeline resolves.
    const PLACEHOLDER_RULE_YAML: &str = r#"title: ADCS CDC Chase Certificate Request
id: cccccccc-cccc-4ccc-9ccc-cccccccccccc
status: test
author: Test Author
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
"#;

    /// A rule using one of the five standard placeholders of the Sigma
    /// specification.
    const STANDARD_PLACEHOLDER_RULE_YAML: &str = r#"title: Standard placeholder rule
id: eeeeeeee-eeee-4eee-9eee-eeeeeeeeeeee
status: test
author: Test Author
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4886
    Attributes|contains|expand: '%Servers%'
  condition: selection
"#;

    /// `%...%` is literal text unless the value carries `|expand`; SigmaHQ
    /// ships such values (`'%systemroot%\system32\w32time.dll'`), so the
    /// placeholder policy must not touch them.
    const LITERAL_PERCENT_RULE_YAML: &str = r#"title: Literal percent value
id: dddddddd-dddd-4ddd-9ddd-dddddddddddd
status: test
author: Test Author
logsource:
  product: windows
  service: security
detection:
  selection:
    TargetObject|endswith: '%systemroot%\system32\w32time.dll'
  condition: selection
"#;

    fn rules_from(entries: &[(&str, &str)]) -> SigmahqRules {
        let dir = tempfile::tempdir().unwrap();
        let rules_dir = dir.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        for (name, body) in entries {
            fs::write(rules_dir.join(name), body).unwrap();
        }
        SigmahqRules::new_from_path(&dir.path().join("sigma")).unwrap()
    }

    fn placeholder_vars(entries: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        entries
            .iter()
            .map(|(name, values)| {
                (
                    (*name).to_string(),
                    values.iter().map(|value| (*value).to_string()).collect(),
                )
            })
            .collect()
    }

    fn security_event(attributes: &str) -> Event {
        let json = serde_json::json!({
            "Event": {
                "System": {
                    "EventID": 4886,
                    "Channel": "Security"
                },
                "EventData": { "Attributes": attributes }
            }
        });
        let mut event = Event::new(json.clone(), json, Vec::new());
        event.inject_logsource_fields();
        event
    }

    #[test]
    fn test_new_returns_add_rules_error_for_bad_rules() {
        let rules = rules_from(&[("bad.yml", BAD_RULE_YAML)]);
        let err = match DetectionEngine::new(&rules) {
            Ok(_) => panic!("DetectionEngine::new must fail for an uncompilable rule"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            DetectionError::AddRules { count: 1, total: 1 }
        ));
    }

    #[test]
    fn test_reload_rules_tolerates_bad_rules() {
        let good = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
        let mut engine = DetectionEngine::new(&good).unwrap();
        assert_eq!(engine.rule_count(), 1);

        // Strict `new` would reject bad rules; `reload_rules` is lenient
        // (warn per rule, keep the compilable ones).
        let with_bad = rules_from(&[("good.yml", MINIMAL_RULE_YAML), ("bad.yml", BAD_RULE_YAML)]);
        // Both rules reached the engine: the bad one was rejected at compile,
        // not dropped at parse, so the reload had something to skip.
        assert_eq!(with_bad.rules().len(), 2);
        engine.reload_rules(&with_bad).unwrap();
        assert_eq!(engine.rule_count(), 1);
    }

    #[test]
    fn test_new_with_hir_cache_write_failure_is_warned() {
        // A directory is not a writable cache file: fs::write must fail, and
        // engine construction must still succeed (warn, not abort).
        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join("not-a-file");
        fs::create_dir(&cache_dir).unwrap();

        let rules = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
        let engine = DetectionEngine::new_with_hir_cache(&rules, Some(cache_dir)).unwrap();
        assert_eq!(engine.rule_count(), 1);
    }

    #[test]
    fn test_new_with_hir_cache_warm_start() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("rules.hir");
        let rules = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);

        // Cold start: compiles and persists a versioned cache file.
        let cold = DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
        assert_eq!(cold.rule_count(), 1);
        let cached_bytes = std::fs::read(&cache).unwrap();
        assert!(
            cached_bytes.contains(&b'\n'),
            "cache file must be key + newline + blob"
        );

        // Warm start: same ruleset + pipeline key → loads the blob, does not
        // rewrite the file, and still matches events like a fresh engine.
        let warm = DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
        assert_eq!(warm.rule_count(), 1);
        assert_eq!(
            std::fs::read(&cache).unwrap(),
            cached_bytes,
            "warm start must not rewrite the cache file"
        );

        let event_json = serde_json::json!({"event_id": 1});
        let mut cold = cold;
        let mut warm = warm;
        cold.put_events(vec![Event::new(event_json.clone(), event_json, Vec::new())]);
        let warm_json = serde_json::json!({"event_id": 1});
        warm.put_events(vec![Event::new(warm_json.clone(), warm_json, Vec::new())]);
        cold.process_events();
        warm.process_events();
        assert_eq!(cold.get_alerts().len(), warm.get_alerts().len());
    }

    // ─── Correlation engine tests ────────────────────────────────────────

    use sigmacatch_core::rule::CorrelationLoadConfig;

    const RULE_A_YAML: &str = r#"title: Rule A
name: rule_a
id: 11111111-1111-1111-1111-111111111111
status: stable
level: low
author: Test Author
logsource:
  product: windows
detection:
  selection:
    event_id: 1
  condition: selection
"#;

    const RULE_B_YAML: &str = r#"title: Rule B
name: rule_b
id: 22222222-2222-2222-2222-222222222222
status: stable
level: high
author: Test Author
logsource:
  product: windows
detection:
  selection:
    event_id: 2
  condition: selection
"#;

    fn rules_with_correlations(
        entries: &[(&str, &str)],
        max_timespan_secs: u64,
        event_count_max: usize,
    ) -> SigmahqRules {
        let dir = tempfile::tempdir().unwrap();
        let rules_dir = dir.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        for (name, body) in entries {
            fs::write(rules_dir.join(name), body).unwrap();
        }
        SigmahqRules::new_from_path_with_correlations(
            &dir.path().join("sigma"),
            CorrelationLoadConfig {
                enabled: true,
                max_timespan_secs,
                event_count_max,
            },
        )
        .unwrap()
    }

    fn timed_event(kind: u64, sec: u32, extra: serde_json::Value) -> Event {
        let mut json = serde_json::json!({
            "event_id": kind,
            "Event": {
                "System": {
                    "TimeCreated": {
                        "#attributes": {
                            "SystemTime": format!("2026-01-01T00:00:{sec:02}Z")
                        }
                    }
                }
            }
        });
        if let (Some(target), Some(extra)) = (json.as_object_mut(), extra.as_object()) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        Event::new(json.clone(), json, b"raw".to_vec())
    }

    const EVENT_COUNT_CORRELATION: &str = r#"title: Burst
id: 55555555-5555-5555-5555-555555555555
status: experimental
level: medium
correlation:
  type: event_count
  rules:
    - 11111111-1111-1111-1111-111111111111
  timespan: 5m
  condition:
    gte: 3
"#;

    fn correlation_engine(
        rules: &SigmahqRules,
        max_timespan_secs: u64,
        event_count_max: usize,
    ) -> DetectionEngine {
        DetectionEngine::new_with_correlation_options(
            rules,
            None,
            &EngineConfig::default(),
            &BTreeMap::new(),
            CorrelationOptions {
                max_timespan_secs,
                event_count_max,
                ..CorrelationOptions::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn correlation_event_count_emits_contributing_alerts_and_locks_base_rule() {
        let rules = rules_with_correlations(
            &[
                ("a.yml", RULE_A_YAML),
                ("corr.yml", EVENT_COUNT_CORRELATION),
            ],
            900,
            100,
        );
        let mut engine = correlation_engine(&rules, 900, 100);
        assert!(engine.has_correlations());
        let base_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
        assert!(engine.is_locked_rule(&base_id));

        // Two events below the threshold: three detection alerts, no firing.
        engine.put_events(vec![
            timed_event(1, 1, serde_json::json!({})),
            timed_event(1, 2, serde_json::json!({})),
        ]);
        engine.process_events();
        let alerts = engine.get_alerts();
        assert_eq!(alerts.iter().filter(|a| !a.is_correlation()).count(), 2);
        assert_eq!(alerts.iter().filter(|a| a.is_correlation()).count(), 0);

        // Third event fires the correlation with 3 contributing events.
        engine.put_event(timed_event(1, 3, serde_json::json!({})));
        engine.process_events();
        let alerts = engine.get_alerts();
        let corr: Vec<_> = alerts.iter().filter(|a| a.is_correlation()).collect();
        assert_eq!(corr.len(), 1);
        assert_eq!(corr[0].rule_id, corr_id);
        let contributing = corr[0].contributing.as_ref().unwrap();
        assert_eq!(contributing.len(), 3);
        assert!(
            contributing.iter().all(|a| a.rule_id == base_id),
            "contributing alerts are the raw base-rule alerts"
        );
        assert!(corr[0].rule_path.is_some());

        // Captured: later firings are ignored and the base rule is unlocked.
        engine.mark_correlation_captured(&corr_id);
        assert!(!engine.is_locked_rule(&base_id));
        engine.put_event(timed_event(1, 4, serde_json::json!({})));
        engine.process_events();
        let alerts = engine.get_alerts();
        assert!(
            alerts.iter().all(|a| !a.is_correlation()),
            "a captured correlation must not fire again"
        );
    }

    #[test]
    fn correlation_value_count_requires_distinct_values() {
        let corr = r#"title: Many Users
id: 66666666-6666-6666-6666-666666666666
status: experimental
correlation:
  type: value_count
  rules:
    - 11111111-1111-1111-1111-111111111111
  timespan: 5m
  condition:
    field: User
    gte: 2
"#;
        let rules =
            rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", corr)], 900, 100);
        let mut engine = correlation_engine(&rules, 900, 100);

        engine.put_events(vec![
            timed_event(1, 1, serde_json::json!({ "User": "alice" })),
            timed_event(1, 2, serde_json::json!({ "User": "alice" })),
        ]);
        engine.process_events();
        let alerts = engine.get_alerts();
        assert_eq!(alerts.iter().filter(|a| a.is_correlation()).count(), 0);

        engine.put_event(timed_event(1, 3, serde_json::json!({ "User": "bob" })));
        engine.process_events();
        let alerts = engine.get_alerts();
        let corr: Vec<_> = alerts.iter().filter(|a| a.is_correlation()).collect();
        assert_eq!(corr.len(), 1);
        assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 3);
    }

    #[test]
    fn correlation_temporal_ordered_requires_a_then_b() {
        let corr = r#"title: A then B
id: 77777777-7777-4777-8777-777777777777
status: experimental
correlation:
  type: temporal_ordered
  rules:
    - 11111111-1111-1111-1111-111111111111
    - 22222222-2222-2222-2222-222222222222
  timespan: 5m
  condition:
    gte: 2
"#;
        let rules = rules_with_correlations(
            &[
                ("a.yml", RULE_A_YAML),
                ("b.yml", RULE_B_YAML),
                ("corr.yml", corr),
            ],
            900,
            100,
        );

        // B then A: wrong order, no firing.
        let mut engine = correlation_engine(&rules, 900, 100);
        engine.put_events(vec![
            timed_event(2, 1, serde_json::json!({})),
            timed_event(1, 2, serde_json::json!({})),
        ]);
        engine.process_events();
        let alerts = engine.get_alerts();
        assert_eq!(alerts.iter().filter(|a| a.is_correlation()).count(), 0);

        // A then B, in a fresh window: fires with both events.
        let mut engine = correlation_engine(&rules, 900, 100);
        engine.put_events(vec![
            timed_event(1, 3, serde_json::json!({})),
            timed_event(2, 4, serde_json::json!({})),
        ]);
        engine.process_events();
        let alerts = engine.get_alerts();
        let corr: Vec<_> = alerts.iter().filter(|a| a.is_correlation()).collect();
        assert_eq!(corr.len(), 1);
        assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn correlation_absence_fires_on_advance_clock() {
        let corr = r#"title: Missing B
id: 88888888-8888-4888-8888-888888888888
status: experimental
correlation:
  type: temporal
  rules:
    - rule_a
    - rule_b
  timespan: 5m
  condition: rule_a and not rule_b
"#;
        let rules = rules_with_correlations(
            &[
                ("a.yml", RULE_A_YAML),
                ("b.yml", RULE_B_YAML),
                ("corr.yml", corr),
            ],
            900,
            100,
        );
        let mut engine = correlation_engine(&rules, 900, 100);

        let event = timed_event(1, 1, serde_json::json!({}));
        let ts = event.event_time().unwrap();
        engine.put_event(event);
        engine.process_events();
        let alerts = engine.get_alerts();
        assert_eq!(alerts.iter().filter(|a| a.is_correlation()).count(), 0);

        let emitted = engine.advance_correlation_clock(ts + 300 + 1);
        assert_eq!(emitted.len(), 1);
        assert!(emitted[0].is_correlation());
        let contributing = emitted[0].contributing.as_ref().unwrap();
        assert_eq!(contributing.len(), 1);
        assert_eq!(
            contributing[0].rule_id,
            Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap()
        );
    }

    #[test]
    fn correlation_capture_refused_when_buffer_evicted_the_event() {
        let corr = r#"title: Burst Two
id: 99999999-9999-4999-8999-999999999999
status: experimental
correlation:
  type: event_count
  rules:
    - 11111111-1111-1111-1111-111111111111
  timespan: 5m
  condition:
    gte: 2
"#;
        let rules =
            rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", corr)], 900, 100);
        // 1-second retention over a 5-minute correlation window: the first
        // event is evicted from the raw-alert buffer while rsigma still
        // references it.
        let mut engine = correlation_engine(&rules, 1, 100);

        engine.put_event(timed_event(1, 1, serde_json::json!({})));
        engine.process_events();
        assert_eq!(
            engine
                .get_alerts()
                .iter()
                .filter(|a| a.is_correlation())
                .count(),
            0
        );

        // An unrelated event at t+5 evicts the t+1 alert from the raw-alert
        // buffer, while rsigma's 5-minute window still references it.
        engine.put_event(timed_event(99, 5, serde_json::json!({})));
        engine.process_events();
        let _ = engine.get_alerts();

        // The second A at t+10 fires with refs [t+1, t+10]: the capture must
        // be refused, not truncated.
        engine.put_event(timed_event(1, 10, serde_json::json!({})));
        engine.process_events();
        let alerts = engine.get_alerts();
        assert_eq!(
            alerts.iter().filter(|a| a.is_correlation()).count(),
            0,
            "a firing with an evicted contributing ref must be refused"
        );
    }

    /// A firing resets its window: a captured sample fires exactly once on
    /// replay, and a refused firing is followed by a fresh window rather than
    /// re-firing on every later event.
    #[test]
    fn correlation_window_resets_after_a_firing() {
        let corr = EVENT_COUNT_CORRELATION.replace("gte: 3", "gte: 2");
        let rules =
            rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", &corr)], 900, 100);
        let mut engine = correlation_engine(&rules, 900, 100);
        engine.put_events(
            (1..=4)
                .map(|s| timed_event(1, s, serde_json::json!({})))
                .collect(),
        );
        engine.process_events();
        let corr: Vec<_> = engine
            .get_alerts()
            .into_iter()
            .filter(|a| a.is_correlation())
            .collect();
        assert_eq!(
            corr.len(),
            2,
            "fires at the 2nd and 4th event, not at the 3rd"
        );
        assert!(
            corr.iter()
                .all(|c| c.contributing.as_ref().unwrap().len() == 2)
        );
    }

    /// A window holding more events than `event_count_max` is refused instead
    /// of being captured with only the newest refs.
    #[test]
    fn correlation_window_over_event_count_max_is_refused() {
        let corr = r#"title: Two Users
id: 66666666-6666-6666-6666-666666666666
status: experimental
correlation:
  type: value_count
  rules:
    - 11111111-1111-1111-1111-111111111111
  timespan: 5m
  condition:
    field: User
    gte: 2
"#;
        let rules = rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", corr)], 900, 2);
        let mut engine = correlation_engine(&rules, 900, 2);
        engine.put_events(vec![
            timed_event(1, 1, serde_json::json!({ "User": "alice" })),
            timed_event(1, 2, serde_json::json!({ "User": "alice" })),
            timed_event(1, 3, serde_json::json!({ "User": "bob" })),
        ]);
        engine.process_events();
        assert_eq!(
            engine
                .get_alerts()
                .iter()
                .filter(|a| a.is_correlation())
                .count(),
            0,
            "3 events in the window, event_count_max 2: the sample would be truncated"
        );

        // The same window under event_count_max 3 is captured whole.
        let rules = rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", corr)], 900, 3);
        let mut engine = correlation_engine(&rules, 900, 3);
        engine.put_events(vec![
            timed_event(1, 1, serde_json::json!({ "User": "alice" })),
            timed_event(1, 2, serde_json::json!({ "User": "alice" })),
            timed_event(1, 3, serde_json::json!({ "User": "bob" })),
        ]);
        engine.process_events();
        let corr: Vec<_> = engine
            .get_alerts()
            .into_iter()
            .filter(|a| a.is_correlation())
            .collect();
        assert_eq!(corr.len(), 1);
        assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 3);
    }

    /// A noisy base rule of one correlation must not evict the buffered
    /// events of another correlation's base rule.
    #[test]
    fn correlation_noisy_base_rule_does_not_evict_another_rule() {
        let noisy = r#"title: Per Host
id: 66666666-6666-6666-6666-666666666666
status: experimental
correlation:
  type: event_count
  rules:
    - 22222222-2222-2222-2222-222222222222
  group-by:
    - Host
  timespan: 5m
  condition:
    gte: 2
"#;
        let corr = EVENT_COUNT_CORRELATION.replace("gte: 3", "gte: 2");
        let rules = rules_with_correlations(
            &[
                ("a.yml", RULE_A_YAML),
                ("b.yml", RULE_B_YAML),
                ("corr.yml", &corr),
                ("noisy.yml", noisy),
            ],
            900,
            2,
        );
        let mut engine = correlation_engine(&rules, 900, 2);
        let mut events = vec![timed_event(1, 1, serde_json::json!({}))];
        // Five B events, one host each: the per-host correlation never fires.
        events.extend(
            (2..=6).map(|s| timed_event(2, s, serde_json::json!({ "Host": format!("h{s}") }))),
        );
        events.push(timed_event(1, 7, serde_json::json!({})));
        engine.put_events(events);
        engine.process_events();
        let corr: Vec<_> = engine
            .get_alerts()
            .into_iter()
            .filter(|a| a.is_correlation())
            .collect();
        assert_eq!(corr.len(), 1, "the first A survived the burst of B");
        assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 2);
    }

    /// One event matching the base rules of two correlations contributes to
    /// each with that correlation's own base-rule alert.
    #[test]
    fn correlation_contributing_alert_is_the_correlations_own_base_rule() {
        let rule_a2 = RULE_A_YAML
            .replace("title: Rule A", "title: Rule A2")
            .replace("name: rule_a", "name: rule_a2")
            .replace(
                "11111111-1111-1111-1111-111111111111",
                "33333333-3333-3333-3333-333333333333",
            );
        let corr_a = EVENT_COUNT_CORRELATION.replace("gte: 3", "gte: 1");
        let corr_a2 = EVENT_COUNT_CORRELATION
            .replace("gte: 3", "gte: 1")
            .replace(
                "55555555-5555-5555-5555-555555555555",
                "66666666-6666-6666-6666-666666666666",
            )
            .replace(
                "11111111-1111-1111-1111-111111111111",
                "33333333-3333-3333-3333-333333333333",
            );
        let rules = rules_with_correlations(
            &[
                ("a.yml", RULE_A_YAML),
                ("a2.yml", &rule_a2),
                ("corr_a.yml", &corr_a),
                ("corr_a2.yml", &corr_a2),
            ],
            900,
            100,
        );
        let mut engine = correlation_engine(&rules, 900, 100);
        engine.put_event(timed_event(1, 1, serde_json::json!({})));
        engine.process_events();
        let corr: Vec<_> = engine
            .get_alerts()
            .into_iter()
            .filter(|a| a.is_correlation())
            .collect();
        assert_eq!(corr.len(), 2);
        let a = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let a2 = Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap();
        for c in &corr {
            let expected =
                if c.rule_id == Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap() {
                    a
                } else {
                    a2
                };
            assert_eq!(c.contributing.as_ref().unwrap()[0].rule_id, expected);
        }
    }

    /// Two correlations share a base rule: capturing one keeps it locked for
    /// the other.
    #[test]
    fn correlation_shared_base_rule_stays_locked_until_both_are_captured() {
        let other = EVENT_COUNT_CORRELATION.replace(
            "55555555-5555-5555-5555-555555555555",
            "66666666-6666-6666-6666-666666666666",
        );
        let rules = rules_with_correlations(
            &[
                ("a.yml", RULE_A_YAML),
                ("corr.yml", EVENT_COUNT_CORRELATION),
                ("other.yml", &other),
            ],
            900,
            100,
        );
        let mut engine = correlation_engine(&rules, 900, 100);
        let base = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        engine.mark_correlation_captured(
            &Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap(),
        );
        assert!(engine.is_locked_rule(&base));
        engine.mark_correlation_captured(
            &Uuid::parse_str("66666666-6666-6666-6666-666666666666").unwrap(),
        );
        assert!(!engine.is_locked_rule(&base));
    }

    /// `correlation_max_timespan` larger than `i64::MAX` must not wrap into a
    /// negative retention that evicts every buffered alert.
    #[test]
    fn correlation_huge_max_timespan_keeps_the_buffer() {
        let corr = EVENT_COUNT_CORRELATION.replace("gte: 3", "gte: 2");
        let rules =
            rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", &corr)], 900, 100);
        let mut engine = correlation_engine(&rules, u64::MAX, 100);
        engine.put_events(vec![
            timed_event(1, 1, serde_json::json!({})),
            timed_event(1, 2, serde_json::json!({})),
        ]);
        engine.process_events();
        assert_eq!(
            engine
                .get_alerts()
                .iter()
                .filter(|a| a.is_correlation())
                .count(),
            1
        );
    }

    /// Event stamped at `secs` (the auditd shape `event_time` reads: integer
    /// epoch milliseconds).
    fn wall_event(kind: u64, secs: i64) -> Event {
        let json = serde_json::json!({ "event_id": kind, "stamp": { "timestamp": secs * 1000 } });
        Event::new(json.clone(), json, b"raw".to_vec())
    }

    fn wall_now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    /// Live capture: a pending absence fires once the wall clock passes its
    /// deadline, without waiting for a later event. A one-shot replay never
    /// jumps to the wall clock.
    #[test]
    fn correlation_live_clock_fires_a_pending_absence() {
        let corr = r#"title: Missing B
id: 88888888-8888-4888-8888-888888888888
status: experimental
correlation:
  type: temporal
  rules:
    - rule_a
    - rule_b
  timespan: 5m
  condition: rule_a and not rule_b
"#;
        let rules = rules_with_correlations(
            &[
                ("a.yml", RULE_A_YAML),
                ("b.yml", RULE_B_YAML),
                ("corr.yml", corr),
            ],
            900,
            100,
        );
        let a_ten_minutes_ago = wall_event(1, wall_now() - 600);

        let mut one_shot = correlation_engine(&rules, 900, 100);
        one_shot.put_event(a_ten_minutes_ago.clone());
        one_shot.process_events();
        assert!(one_shot.get_alerts().iter().all(|a| !a.is_correlation()));

        let mut live = correlation_engine(&rules, 900, 100);
        live.set_live_correlation_clock(true);
        live.put_event(a_ten_minutes_ago);
        live.process_events();
        let corr: Vec<_> = live
            .get_alerts()
            .into_iter()
            .filter(|a| a.is_correlation())
            .collect();
        assert_eq!(corr.len(), 1);
        assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 1);
    }

    /// An event stamped far in the future does not drag the correlation
    /// clock forward and evict the buffered alerts.
    #[test]
    fn correlation_future_event_time_is_clamped() {
        let corr = EVENT_COUNT_CORRELATION.replace("gte: 3", "gte: 2");
        let rules =
            rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", &corr)], 900, 100);
        let mut engine = correlation_engine(&rules, 900, 100);
        let now = wall_now();
        engine.put_events(vec![
            wall_event(1, now - 30),
            wall_event(99, now + 86_400),
            wall_event(1, now),
        ]);
        engine.process_events();
        assert_eq!(
            engine
                .get_alerts()
                .iter()
                .filter(|a| a.is_correlation())
                .count(),
            1,
            "the first A is still buffered"
        );
    }

    /// The replay clock advances past the absence grace too, and only the
    /// correlations the entry names are evaluated.
    #[test]
    fn replay_honours_absence_grace_and_compiles_only_the_named_correlation() {
        let absence = r#"title: Missing B
id: 88888888-8888-4888-8888-888888888888
status: experimental
correlation:
  type: temporal
  rules:
    - rule_a
    - rule_b
  timespan: 5m
  condition: rule_a and not rule_b
rsigma.absence_grace: 10m
"#;
        let burst = EVENT_COUNT_CORRELATION.replace("gte: 3", "gte: 1");
        let rules = rules_with_correlations(
            &[
                ("a.yml", RULE_A_YAML),
                ("b.yml", RULE_B_YAML),
                ("absence.yml", absence),
                ("burst.yml", &burst),
            ],
            3600,
            100,
        );
        let (engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();
        assert!(failed.is_empty());
        let absence_id = Uuid::parse_str("88888888-8888-4888-8888-888888888888").unwrap();
        let events = vec![timed_event(1, 1, serde_json::json!({}))];

        let only_absence: HashSet<Uuid> = std::iter::once(absence_id).collect();
        let corr: Vec<_> = engine
            .evaluate_with_correlations(&events, 0, &only_absence)
            .into_iter()
            .filter(|a| a.is_correlation())
            .collect();
        assert_eq!(
            corr.len(),
            1,
            "fires past timespan + grace; burst not compiled"
        );
        assert_eq!(corr[0].rule_id, absence_id);
    }

    /// One batch delivers each source in turn (an initial drain reads a whole
    /// channel, then the next one). The correlation sees the batch in event
    /// time: B's recent hit must not evict its older hit before A's older
    /// event arrives, or the firing pairs events farther apart than the
    /// timespan.
    #[test]
    fn correlation_batch_is_merged_by_event_time() {
        let corr = r#"title: A then B
id: 99999999-9999-4999-8999-999999999999
status: experimental
correlation:
  type: temporal_ordered
  rules:
    - rule_a
    - rule_b
  timespan: 5m
  condition:
    gte: 2
"#;
        let rules = rules_with_correlations(
            &[
                ("a.yml", RULE_A_YAML),
                ("b.yml", RULE_B_YAML),
                ("corr.yml", corr),
            ],
            900,
            100,
        );
        let mut engine = correlation_engine(&rules, 900, 100);
        let t = wall_now() - 3600;
        // Channel B drained first, then channel A.
        engine.put_events(vec![
            wall_event(2, t + 2),
            wall_event(2, t + 402),
            wall_event(1, t),
            wall_event(1, t + 400),
        ]);
        engine.process_events();
        let corr: Vec<_> = engine
            .get_alerts()
            .into_iter()
            .filter(|a| a.is_correlation())
            .collect();
        assert!(!corr.is_empty());
        let times: Vec<i64> = corr[0]
            .contributing
            .as_ref()
            .unwrap()
            .iter()
            .filter_map(|a| a.event_time())
            .collect();
        assert_eq!(times, vec![t, t + 2], "the first A and the first B");
    }

    /// A replay is not bound by the wall clock: a fresh sample captured east
    /// of UTC, whose dateless lines read in UTC land up to hours ahead of now,
    /// still replays.
    #[test]
    fn replay_accepts_events_ahead_of_the_wall_clock() {
        let rules = rules_with_correlations(
            &[
                ("a.yml", RULE_A_YAML),
                ("corr.yml", EVENT_COUNT_CORRELATION),
            ],
            900,
            100,
        );
        let (engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();
        assert!(failed.is_empty());
        let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
        let hour_ahead = wall_now() + 3600;
        let events: Vec<Event> = (0..3).map(|i| wall_event(1, hour_ahead + i)).collect();
        let ids: HashSet<Uuid> = std::iter::once(corr_id).collect();
        let corr: Vec<_> = engine
            .evaluate_with_correlations(&events, hour_ahead, &ids)
            .into_iter()
            .filter(|a| a.is_correlation())
            .collect();
        assert_eq!(corr.len(), 1);
        assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 3);
    }

    /// Without a compiled correlation (lenient constructor), an internal base
    /// rule still emits no alert of its own.
    #[test]
    fn internal_base_rule_is_silent_without_correlation_state() {
        let multi = format!("{RULE_A_YAML}---\n{EVENT_COUNT_CORRELATION}");
        let rules = rules_with_correlations(&[("combo.yml", &multi)], 900, 100);
        let (mut engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();
        assert!(failed.is_empty());
        engine.put_event(timed_event(1, 1, serde_json::json!({})));
        engine.process_events();
        assert!(engine.get_alerts().is_empty());
    }

    #[test]
    fn correlation_internal_base_rule_emits_no_detection_alert() {
        let multi = format!("{RULE_A_YAML}---\n{EVENT_COUNT_CORRELATION}");
        let rules = rules_with_correlations(&[("combo.yml", &multi)], 900, 100);
        let mut engine = correlation_engine(&rules, 900, 100);
        let base_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        assert!(engine.is_locked_rule(&base_id));

        engine.put_event(timed_event(1, 1, serde_json::json!({})));
        engine.process_events();
        let alerts = engine.get_alerts();
        assert!(
            alerts.is_empty(),
            "internal base rule alerts are not emitted: {alerts:?}"
        );

        engine.put_events(vec![
            timed_event(1, 2, serde_json::json!({})),
            timed_event(1, 3, serde_json::json!({})),
        ]);
        engine.process_events();
        let alerts = engine.get_alerts();
        let corr: Vec<_> = alerts.iter().filter(|a| a.is_correlation()).collect();
        assert_eq!(corr.len(), 1);
        assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 3);
    }

    #[test]
    fn test_new_with_hir_cache_invalidates_on_rule_change() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("rules.hir");
        let rules = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
        DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
        let cached_bytes = std::fs::read(&cache).unwrap();

        // Different rule set → key mismatch → recompiles and overwrites.
        let more = rules_from(&[
            ("good.yml", MINIMAL_RULE_YAML),
            ("other.yml", SECOND_RULE_YAML),
        ]);
        let engine = DetectionEngine::new_with_hir_cache(&more, Some(cache.clone())).unwrap();
        assert_eq!(engine.rule_count(), 2);
        assert_ne!(
            std::fs::read(&cache).unwrap(),
            cached_bytes,
            "rule change must rewrite the cache file"
        );
    }

    #[test]
    fn test_warm_start_after_reload_rewrite() {
        // Mirrors the live flow: cold compile of a rule set, then a mid-run
        // reload (rules retired) rewrites the cache keyed on the remaining
        // set, then a fresh process re-parses just those rules and must
        // cold-load from the rewritten key.
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("rules.hir");
        let b_id = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
        let mut remaining =
            rules_from(&[("a.yml", MINIMAL_RULE_YAML), ("b.yml", SECOND_RULE_YAML)]);

        let mut engine =
            DetectionEngine::new_with_hir_cache(&remaining, Some(cache.clone())).unwrap();
        assert_eq!(engine.rule_count(), 2);

        remaining.remove_id(&b_id);
        engine.reload_rules(&remaining).unwrap();
        let reload_bytes = std::fs::read(&cache).unwrap();
        drop(engine);

        let fresh = rules_from(&[("a.yml", MINIMAL_RULE_YAML)]);
        let engine2 = DetectionEngine::new_with_hir_cache(&fresh, Some(cache.clone())).unwrap();
        assert_eq!(engine2.rule_count(), 1);
        assert_eq!(
            std::fs::read(&cache).unwrap(),
            reload_bytes,
            "re-parse of the remaining set must warm-start from the reload-rewritten key"
        );
    }

    #[test]
    fn test_save_load_hir_roundtrip_and_accessors() {
        let rules = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("valid.hir");
        // 0.25 keeps rule HIR only on request; `new_with_hir_cache` enables
        // retention so `save_hir` can persist the compiled engine.
        let mut engine = DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
        assert_eq!(engine.rule_count(), 1);

        let blob = engine.save_hir().unwrap();
        assert!(!blob.is_empty());

        let mut other = DetectionEngine::new(&rules).unwrap();
        other.load_hir(&blob).unwrap();

        // Accessors.
        assert_eq!(engine.engine().rule_count(), 1);
        assert_eq!(engine.engine_mut().rule_count(), 1);
        assert_eq!(engine.stats().events_processed, 0);

        // No-op: rules already loaded, but the FIFO getter must drain.
        engine.put_events(vec![Event::new(
            serde_json::json!({}),
            serde_json::json!({}),
            Vec::new(),
        )]);
        assert_eq!(engine.get_events().len(), 1);
        assert!(engine.get_events().is_empty());
    }

    #[test]
    fn test_load_hir_cache_missing_broken_and_valid() {
        let rules = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
        let dir = tempfile::tempdir().unwrap();

        // Missing cache → empty engine.
        let engine_fresh = DetectionEngine::load_hir_cache(dir.path().join("missing.hir"));
        assert_eq!(engine_fresh.rule_count(), 0);

        // Corrupt cache → warn + empty engine.
        let corrupt = dir.path().join("corrupt.hir");
        fs::write(&corrupt, b"not a hir blob").unwrap();
        let engine_corrupt = DetectionEngine::load_hir_cache(&corrupt);
        assert_eq!(engine_corrupt.rule_count(), 0);

        // Valid cache written by an engine. Retention must be on at load time
        // for `save_hir` to succeed (0.25), so build with a cache path.
        let cache = dir.path().join("valid.hir");
        let engine = DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
        let blob = engine.save_hir().unwrap();
        fs::write(&cache, blob).unwrap();
        let loaded = DetectionEngine::load_hir_cache(&cache);
        assert_eq!(loaded.rule_count(), 1);
    }

    #[test]
    fn test_explain_rule_known_and_unknown() {
        let rules = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
        let engine = DetectionEngine::new(&rules).unwrap();

        let known = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let unknown = Uuid::new_v4();

        let event_json = serde_json::json!({"event_id": 1});
        let event = Event::new(event_json.clone(), event_json, Vec::new());

        // Unknown rule → None.
        assert!(engine.explain_rule(&unknown, &event).is_none());
        // Known rule + matching event → explanation.
        let explanation = engine.explain_rule(&known, &event).unwrap();
        assert!(explanation.is_object());
    }

    /// #129: an `|expand` placeholder no pipeline resolves would be filled
    /// from the event at match time and silently disable the filter. The rule
    /// is rejected at load time instead — skipped, not fatal for the engine.
    #[test]
    fn test_unresolved_expand_placeholder_rule_is_skipped() {
        let rules = rules_from(&[
            ("good.yml", MINIMAL_RULE_YAML),
            ("placeholder.yml", PLACEHOLDER_RULE_YAML),
        ]);

        let engine = DetectionEngine::new(&rules).expect("one placeholder rule must not abort");
        assert_eq!(engine.rule_count(), 1);
        assert_eq!(rules.len(), 2);

        let skipped = engine.skipped_rules();
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].title, "ADCS CDC Chase Certificate Request");
        assert!(skipped[0].reason.contains("known_cdcs"));
        assert!(
            skipped[0]
                .path
                .as_ref()
                .is_some_and(|p| p.ends_with("placeholder.yml")),
            "the skip report must name the source file: {:?}",
            skipped[0].path
        );
    }

    /// The HIR-cache path delegates the load to rsigma-eval; the rejection
    /// must hold there too (and the rejected rule must stay out of the cache).
    #[test]
    fn test_unresolved_expand_placeholder_rule_is_skipped_with_hir_cache() {
        let rules = rules_from(&[
            ("good.yml", MINIMAL_RULE_YAML),
            ("placeholder.yml", PLACEHOLDER_RULE_YAML),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("engine.hir");

        let cold = DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
        assert_eq!(cold.rule_count(), 1);
        assert_eq!(cold.skipped_rules().len(), 1);

        // Warm start from the blob written by the cold run: still one rule,
        // and the blob carries no error that would reveal the skip, so the
        // policy has to be replayed.
        let warm = DetectionEngine::new_with_hir_cache(&rules, Some(cache)).unwrap();
        assert_eq!(warm.rule_count(), 1);
        assert_eq!(warm.skipped_rules().len(), 1);
        assert_eq!(
            warm.skipped_rules()[0].title,
            "ADCS CDC Chase Certificate Request"
        );
    }

    #[test]
    fn test_unresolved_expand_placeholder_rule_survives_reload() {
        let good = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
        let mut engine = DetectionEngine::new(&good).unwrap();
        assert_eq!(engine.rule_count(), 1);

        let both = rules_from(&[
            ("good.yml", MINIMAL_RULE_YAML),
            ("placeholder.yml", PLACEHOLDER_RULE_YAML),
        ]);
        engine.reload_rules(&both).expect("reload must not fail");
        assert_eq!(engine.rule_count(), 1);
        assert_eq!(engine.skipped_rules().len(), 1);
    }

    #[test]
    fn test_lenient_engine_reports_placeholder_rule() {
        let rules = rules_from(&[
            ("good.yml", MINIMAL_RULE_YAML),
            ("placeholder.yml", PLACEHOLDER_RULE_YAML),
        ]);
        let (engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();
        assert_eq!(engine.rule_count(), 1);
        assert_eq!(failed.len(), 1);
    }

    /// The policy only reads values that carry `|expand`: literal percent
    /// signs stay loadable, as in the SigmaHQ corpus.
    #[test]
    fn test_literal_percent_value_without_expand_still_loads() {
        let rules = rules_from(&[("literal.yml", LITERAL_PERCENT_RULE_YAML)]);
        let engine = DetectionEngine::new(&rules).unwrap();
        assert_eq!(engine.rule_count(), 1);
    }

    /// Configured placeholders are substituted instead of rejected: a custom
    /// name and a standard name both load, and the expansion changes matching.
    #[test]
    fn test_configured_placeholders_are_expanded_and_match() {
        let rules = rules_from(&[
            ("placeholder.yml", PLACEHOLDER_RULE_YAML),
            ("standard.yml", STANDARD_PLACEHOLDER_RULE_YAML),
        ]);
        let vars = placeholder_vars(&[("known_cdcs", &["cdc:trusted"]), ("Servers", &["srv-"])]);
        let mut engine =
            DetectionEngine::new_with_options(&rules, None, &EngineConfig::default(), &vars)
                .unwrap();
        assert_eq!(engine.rule_count(), 2);
        assert!(engine.skipped_rules().is_empty());

        // `cdc:trusted` is excluded by the filter; `cdc:target` matches the rule.
        engine.put_events(vec![
            security_event("cdc:trusted"),
            security_event("cdc:target"),
        ]);
        engine.process_events();
        assert_eq!(engine.get_alerts().len(), 1);

        // The standard `%Servers%` placeholder expanded to `srv-`.
        engine.put_events(vec![security_event("srv-fs01")]);
        engine.process_events();
        assert_eq!(engine.get_alerts().len(), 1);

        // Reloading re-applies the same variables, so the rules stay loaded.
        engine.reload_rules(&rules).unwrap();
        assert_eq!(engine.rule_count(), 2);
        assert!(engine.skipped_rules().is_empty());
    }

    /// The HIR cache key includes the placeholder values: a warm start with
    /// the same values replays the policy cleanly, and changing a value
    /// recompiles instead of reusing the stale expansion.
    #[test]
    fn test_placeholder_hir_cache_key_includes_values() {
        let rules = rules_from(&[("placeholder.yml", PLACEHOLDER_RULE_YAML)]);
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("engine.hir");

        let alpha = placeholder_vars(&[("known_cdcs", &["cdc:alpha"])]);
        let cold = DetectionEngine::new_with_options(
            &rules,
            Some(cache.clone()),
            &EngineConfig::default(),
            &alpha,
        )
        .unwrap();
        assert_eq!(cold.rule_count(), 1);
        assert!(cold.skipped_rules().is_empty());

        // Warm start: the blob already carries the expanded rule, and the
        // rejection scan must still accept it.
        let warm_alpha = DetectionEngine::new_with_options(
            &rules,
            Some(cache.clone()),
            &EngineConfig::default(),
            &alpha,
        )
        .unwrap();
        assert_eq!(warm_alpha.rule_count(), 1);
        assert!(warm_alpha.skipped_rules().is_empty());

        // Different values invalidate the cache: with `cdc:beta` filtered out,
        // `cdc:alpha` now matches instead of being excluded.
        let beta = placeholder_vars(&[("known_cdcs", &["cdc:beta"])]);
        let mut warm_beta =
            DetectionEngine::new_with_options(&rules, Some(cache), &EngineConfig::default(), &beta)
                .unwrap();
        assert_eq!(warm_beta.rule_count(), 1);
        assert!(warm_beta.skipped_rules().is_empty());
        warm_beta.put_events(vec![security_event("cdc:alpha")]);
        warm_beta.process_events();
        assert_eq!(warm_beta.get_alerts().len(), 1);
    }
}
