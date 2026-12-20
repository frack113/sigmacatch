// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Sigma rule management: loading, filtering, discovering, AST indexing.
//!
//! # Example
//!
//! ```rust,no_run
//! use crate::rule::{SigmahqRules, SigmaFilterConfig};
//! use std::path::Path;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let filter = SigmaFilterConfig {
//!     product: "windows".into(),
//!     min_status: None,
//!     min_level: None,
//!     author: None,
//!     max_rule_size: 1_048_576,
//! };
//! let rules = SigmahqRules::new_from_path(Path::new("sigma"))?;
//! println!("Loaded {} rules", rules.len());
//! # Ok(())
//! # }
//! ```

pub use rsigma_parser::{
    DiagnosticSeverity, Level, LogSource, SigmaCollection, SigmaRule, Status, parse_sigma_yaml,
};

pub use crate::rule::attack::SigmaRuleExt;
pub(crate) use crate::rule::discover::find_rules_dirs;
pub use crate::rule::thresholds::{LoadStats, MinLevel, MinStatus};

pub(crate) mod discover;
pub(crate) mod thresholds;

mod attack;

// Note: init_from_sigma_path was removed; use SigmahqRules::new() for production,
// SigmahqRules::new_from_path() for tests with custom directories.

use rsigma_parser::{
    AbsenceKind, ConditionOperator, CorrelationCondition, CorrelationRule, CorrelationType,
    analyze_absence,
};
use sha1::{Digest, Sha1};
use sigmacatch_sysmon_format::to_hex;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

/// Rule loading filters. All fields are optional — `None` means no filtering.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "snake_case")]
pub struct SigmaFilterConfig {
    /// SigmaHQ `product` to keep (`windows`/`linux`); empty = no filter.
    pub product: String,
    /// Keep only rules whose status ranks at or above this.
    pub min_status: Option<MinStatus>,
    /// Keep only rules whose level ranks at or above this.
    pub min_level: Option<MinLevel>,
    /// Reject rules whose YAML exceeds this many bytes (0 = no limit).
    pub max_rule_size: usize,
    /// Keep only rules authored by this author (normalized).
    pub author: Option<String>,
}

impl Default for SigmaFilterConfig {
    fn default() -> Self {
        Self {
            // Empty = no product filter; the runner applies the collector's
            // product via `apply_collector_product_default`. The old default
            // ("windows") blocked platform-specific collectors from loading
            // their rules.
            product: String::new(),
            min_status: None,
            min_level: None,
            max_rule_size: 1024 * 1024,
            author: None,
        }
    }
}

impl SigmaFilterConfig {
    /// Filter with every knob disabled (loads everything).
    pub fn new() -> Self {
        Self::default()
    }

    /// Normalize author: trim, lowercase, and treat empty string as no filter.
    pub fn normalize(&mut self) {
        if let Some(a) = self.author.as_mut() {
            *a = a.trim().to_lowercase();
        }
        if self.author.as_deref() == Some("") {
            self.author = None;
        }
    }
}

/// Correlation-loading limits applied while reading a rule tree.
#[derive(Debug, Clone, Copy)]
pub struct CorrelationLoadConfig {
    /// Keep correlation rules instead of dropping them.
    pub enabled: bool,
    /// Largest capturable `timespan`, in seconds.
    pub max_timespan_secs: u64,
    /// Largest capturable contributing-event count.
    pub event_count_max: usize,
}

impl Default for CorrelationLoadConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_timespan_secs: 15 * 60,
            event_count_max: 100,
        }
    }
}

/// In-memory rule set with per-rule paths and load statistics.
#[derive(Debug, Clone, Default)]
pub struct SigmahqRules {
    rules: Vec<SigmaRule>,
    rule_paths: HashMap<Uuid, PathBuf>,
    /// Correlation rules kept when correlation capture is enabled.
    correlations: Vec<CorrelationRule>,
    /// Correlation id → source file path.
    correlation_paths: HashMap<Uuid, PathBuf>,
    /// Base-rule ids that are internal to a multi-document correlation file.
    internal_rule_ids: HashSet<Uuid>,
    /// Correlations whose file holds another document that writes its own
    /// regression entry (a second correlation, or a rule no correlation of
    /// the file references): they get their own entry subdirectory.
    shared_file_correlations: HashSet<Uuid>,
    stats: LoadStats,
    /// Rule id -> digest of the YAML file the rule was loaded from (see
    /// [`source_digest`]). Lets [`Self::fingerprint`] avoid re-serializing
    /// every rule.
    source_digests: HashMap<String, String>,
}

/// Read-only rule-set contract consumed by the detection engine.
///
/// The engine depends only on this trait, not on [`SigmahqRules`] or on the
/// rule-discovery/filtering logic. Any corpus that can expose its parsed
/// rules, their source paths and a stable fingerprint can feed the engine.
pub trait RuleProvider {
    /// Stable digest of the rule set, used as part of the HIR cache key.
    fn fingerprint(&self) -> String;

    /// Number of rules in the set.
    fn len(&self) -> usize;

    /// Whether the set is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Parsed rules, in the order they must be compiled.
    fn rules(&self) -> &[SigmaRule];

    /// Rule UUID → source file path, for alert metadata and retirement.
    fn rule_paths(&self) -> &HashMap<Uuid, PathBuf>;

    /// Correlation rules kept for evaluation (empty when correlation capture
    /// is disabled or none are loaded).
    fn correlations(&self) -> &[CorrelationRule] {
        &[]
    }

    /// Source file path for one correlation id, when known.
    fn correlation_path(&self, _id: &Uuid) -> Option<PathBuf> {
        None
    }

    /// Path the regression writer derives a correlation's entry directory
    /// from (the source path without extension). A correlation sharing its
    /// file with another output-producing document gets the virtual path
    /// `<file stem>/<id>.yml`, so the two entries never share a directory.
    fn correlation_output_path(&self, id: &Uuid) -> Option<PathBuf> {
        self.correlation_path(id)
    }

    /// True when the rule is an internal base rule of a multi-document
    /// correlation file: it feeds its correlation but never produces
    /// regression data of its own.
    fn is_internal_rule(&self, _id: &Uuid) -> bool {
        false
    }
}

impl RuleProvider for SigmahqRules {
    fn fingerprint(&self) -> String {
        SigmahqRules::fingerprint(self)
    }

    fn len(&self) -> usize {
        SigmahqRules::len(self)
    }

    fn is_empty(&self) -> bool {
        SigmahqRules::is_empty(self)
    }

    fn rules(&self) -> &[SigmaRule] {
        SigmahqRules::rules(self)
    }

    fn rule_paths(&self) -> &HashMap<Uuid, PathBuf> {
        SigmahqRules::rule_paths(self)
    }

    fn correlations(&self) -> &[CorrelationRule] {
        SigmahqRules::correlations(self)
    }

    fn correlation_path(&self, id: &Uuid) -> Option<PathBuf> {
        SigmahqRules::get_correlation_path(self, id).map(Path::to_path_buf)
    }

    fn correlation_output_path(&self, id: &Uuid) -> Option<PathBuf> {
        let path = SigmahqRules::get_correlation_path(self, id)?;
        if self.shared_file_correlations.contains(id) {
            Some(path.with_extension("").join(format!("{id}.yml")))
        } else {
            Some(path.to_path_buf())
        }
    }

    fn is_internal_rule(&self, id: &Uuid) -> bool {
        SigmahqRules::is_internal_rule(self, id)
    }
}

/// Digest of a rule file's bytes, ignoring the `regression_tests_path:` line
/// older sigmacatch versions wrote into matched rules (SigmaHQ/sigma#6471
/// dropped that key; it never affects detection, and would otherwise change
/// the digest of every rule annotated before the migration).
fn source_digest(content: &str) -> String {
    let mut hasher = Sha1::new();
    for line in content.split_inclusive('\n') {
        if !line.starts_with("regression_tests_path:") {
            hasher.update(line.as_bytes());
        }
    }
    to_hex(&hasher.finalize())
}

/// Why a correlation rule cannot be captured live.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CorrelationSkip {
    /// No valid UUID `id`: the capture cannot be keyed, named or retired.
    MissingId,
    /// Deadman absence form: there is no positive event to sample.
    Deadman,
    /// `timespan` exceeds the configured maximum (actual seconds, max seconds).
    Timespan(u64, u64),
    /// The condition requires more events than `event_count_max`
    /// (required events, maximum).
    EventCount(u64, usize),
    /// The condition shape cannot be captured as an absence sample.
    Unsupported(String),
}

/// Decide whether a correlation rule is capturable under `config`.
fn classify_correlation(
    correlation: &CorrelationRule,
    config: &CorrelationLoadConfig,
) -> std::result::Result<(), CorrelationSkip> {
    if correlation
        .id
        .as_deref()
        .and_then(|id| Uuid::parse_str(id).ok())
        .is_none_or(|id| id.is_nil())
    {
        return Err(CorrelationSkip::MissingId);
    }
    match analyze_absence(correlation) {
        Ok(Some(shape)) if shape.kind == AbsenceKind::Deadman => {
            return Err(CorrelationSkip::Deadman);
        }
        Ok(_) => {}
        Err(e) => return Err(CorrelationSkip::Unsupported(e.to_string())),
    }
    if correlation.timespan.seconds > config.max_timespan_secs {
        return Err(CorrelationSkip::Timespan(
            correlation.timespan.seconds,
            config.max_timespan_secs,
        ));
    }
    if let Some(required) = correlation_required_events(correlation)
        && required > config.event_count_max as u64
    {
        return Err(CorrelationSkip::EventCount(
            required,
            config.event_count_max,
        ));
    }
    Ok(())
}

/// Smallest number of contributing events a correlation needs, when the rule
/// type makes that number knowable from the document.
fn correlation_required_events(correlation: &CorrelationRule) -> Option<u64> {
    match correlation.correlation_type {
        CorrelationType::EventCount | CorrelationType::ValueCount => match &correlation.condition {
            CorrelationCondition::Threshold { predicates, .. } => predicates
                .iter()
                .filter_map(|(op, value)| match op {
                    ConditionOperator::Gte | ConditionOperator::Eq => Some(*value),
                    ConditionOperator::Gt => value.checked_add(1),
                    _ => None,
                })
                .max(),
            CorrelationCondition::Extended(_) => None,
        },
        CorrelationType::Temporal | CorrelationType::TemporalOrdered => {
            match analyze_absence(correlation) {
                Ok(Some(shape)) => Some(shape.positive_refs.len().max(1) as u64),
                _ => Some(correlation.rules.len().max(1) as u64),
            }
        }
        _ => None,
    }
}

/// True when the rule uses the product-less generic `category: network`
/// logsource (Sigma v2.1.0, services `connection` and `dns`).
fn is_generic_network_rule(rule: &SigmaRule) -> bool {
    rule.logsource.product.is_none()
        && rule
            .logsource
            .category
            .as_deref()
            .is_some_and(|category| category.eq_ignore_ascii_case("network"))
}

/// True when the rule is a generic network rule whose service sigmacatch
/// routes onto collected network telemetry: `connection` (Sysmon EID 3) or
/// `dns` (Sysmon EID 22). A rule without one of those services stays out of
/// scope because a compiled rule can only carry one concrete category.
fn is_routable_generic_network_rule(rule: &SigmaRule) -> bool {
    is_generic_network_rule(rule)
        && rule.logsource.service.as_deref().is_some_and(|service| {
            service.eq_ignore_ascii_case("connection") || service.eq_ignore_ascii_case("dns")
        })
}

/// Errors produced while loading Sigma rules from disk.
#[derive(Debug, Error)]
pub enum RulesError {
    /// No `rules*` directory was found under the requested root.
    #[error("No rules directories found in {0:?} — the repository may be empty or incomplete")]
    NoRulesDirs(PathBuf),
    /// A filesystem operation failed while traversing the repository.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl SigmahqRules {
    /// Load rules from the default `./sigma` directory.
    pub fn new() -> Result<Self, RulesError> {
        Self::new_from_path(Path::new("./sigma"))
    }

    /// Load rules from an explicit sigma repository root.
    pub fn new_from_path(sigma_path: &Path) -> Result<Self, RulesError> {
        Self::new_from_path_with_correlations(sigma_path, CorrelationLoadConfig::default())
    }

    /// Load rules from an explicit sigma repository root, with the
    /// correlation-loading policy applied.
    pub fn new_from_path_with_correlations(
        sigma_path: &Path,
        correlation_config: CorrelationLoadConfig,
    ) -> Result<Self, RulesError> {
        let dirs = find_rules_dirs(sigma_path)?;
        if dirs.is_empty() {
            return Err(RulesError::NoRulesDirs(sigma_path.to_path_buf()));
        }
        let mut set = SigmahqRules::default();
        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut skipped_dupes: u64 = 0;
        let mut skipped_parse_errors: u64 = 0;
        let mut skipped_timeframes: u64 = 0;
        let mut dropped_correlations: u64 = 0;
        let mut kept_correlations: u64 = 0;
        let mut skipped_deadman: u64 = 0;
        let mut skipped_timespan: u64 = 0;
        let mut skipped_event_count: u64 = 0;
        let mut skipped_unsupported: u64 = 0;
        let mut internal_base_rules: u64 = 0;
        let mut dropped_filters: u64 = 0;
        let mut out_of_scope_network: u64 = 0;
        for dir in &dirs {
            let mut pending = vec![dir.clone()];
            while let Some(current) = pending.pop() {
                if !current.exists() || !current.is_dir() {
                    continue;
                }
                for entry in std::fs::read_dir(&current)?.flatten() {
                    let path = entry.path();
                    if path.is_file() {
                        if let Some(ext) = path.extension().and_then(|e| e.to_str())
                            && (ext == "yml" || ext == "yaml")
                        {
                            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                                && name == "index.yml"
                            {
                                continue;
                            }
                            if let Ok(content) = std::fs::read_to_string(&path) {
                                let digest = source_digest(&content);
                                match parse_sigma_yaml(&content) {
                                    Ok(parsed) => {
                                        // A semantically invalid document is
                                        // reported through `diagnostics` and
                                        // still dropped from `rules`, so a
                                        // partial parse is only visible here.
                                        // Warnings mean the document was kept
                                        // with an invalid value ignored.
                                        for diag in &parsed.diagnostics {
                                            match diag.severity {
                                                DiagnosticSeverity::Error => {
                                                    skipped_parse_errors += 1;
                                                    tracing::warn!(
                                                        "Sigma rule at {path:?} rejected, its \
                                                         rules will not be detected: {diag}"
                                                    );
                                                }
                                                DiagnosticSeverity::Warning => {
                                                    tracing::warn!(
                                                        "Sigma rule at {path:?} parsed with a \
                                                         warning: {diag}"
                                                    );
                                                }
                                            }
                                        }
                                        // Correlation documents: dropped with
                                        // a counter when capture is disabled;
                                        // otherwise kept only when capturable,
                                        // with a warning per skip reason.
                                        let mut kept_in_file: Vec<CorrelationRule> = Vec::new();
                                        for correlation in &parsed.correlations {
                                            if !correlation_config.enabled {
                                                dropped_correlations += 1;
                                                tracing::warn!(
                                                    "Correlation rule {:?} at {path:?} dropped — \
                                                     correlation capture is disabled \
                                                     (regression.correlation: false)",
                                                    correlation.title
                                                );
                                                continue;
                                            }
                                            match classify_correlation(
                                                correlation,
                                                &correlation_config,
                                            ) {
                                                Ok(()) => {
                                                    kept_correlations += 1;
                                                    kept_in_file.push(correlation.clone());
                                                }
                                                Err(CorrelationSkip::MissingId) => {
                                                    skipped_unsupported += 1;
                                                    tracing::warn!(
                                                        "Correlation rule {:?} at {path:?} \
                                                         skipped — it has no valid UUID `id`, so \
                                                         its capture cannot be keyed or retired",
                                                        correlation.title
                                                    );
                                                }
                                                Err(CorrelationSkip::Deadman) => {
                                                    skipped_deadman += 1;
                                                    tracing::warn!(
                                                        "Correlation rule {:?} at {path:?} \
                                                         skipped — deadman correlations are \
                                                         not captured (a sample would be empty)",
                                                        correlation.title
                                                    );
                                                }
                                                Err(CorrelationSkip::Timespan(_, max)) => {
                                                    skipped_timespan += 1;
                                                    tracing::warn!(
                                                        "Correlation rule {:?} at {path:?} \
                                                         skipped — timespan {} exceeds \
                                                         regression.correlation_max_timespan \
                                                         ({}s)",
                                                        correlation.title,
                                                        correlation.timespan.original,
                                                        max
                                                    );
                                                }
                                                Err(CorrelationSkip::EventCount(required, max)) => {
                                                    skipped_event_count += 1;
                                                    tracing::warn!(
                                                        "Correlation rule {:?} at {path:?} \
                                                         skipped — needs {required} events, more \
                                                         than regression.event_count_max ({max})",
                                                        correlation.title
                                                    );
                                                }
                                                Err(CorrelationSkip::Unsupported(why)) => {
                                                    skipped_unsupported += 1;
                                                    tracing::warn!(
                                                        "Correlation rule {:?} at {path:?} \
                                                         skipped — absence condition cannot be \
                                                         captured: {why}",
                                                        correlation.title
                                                    );
                                                }
                                            }
                                        }
                                        // Base rules of a kept correlation that
                                        // live in the same file are internal:
                                        // they feed the correlation but never
                                        // produce regression data of their own.
                                        if !kept_in_file.is_empty() {
                                            let refs: HashSet<&str> = kept_in_file
                                                .iter()
                                                .flat_map(|c| c.rules.iter().map(String::as_str))
                                                .collect();
                                            for rule in &parsed.rules {
                                                let referenced =
                                                    rule.id
                                                        .as_deref()
                                                        .is_some_and(|id| refs.contains(id))
                                                        || rule.name.as_deref().is_some_and(
                                                            |name| refs.contains(name),
                                                        );
                                                if referenced
                                                    && let Some(uuid) = rule
                                                        .id
                                                        .as_deref()
                                                        .and_then(|id| Uuid::parse_str(id).ok())
                                                    && set.internal_rule_ids.insert(uuid)
                                                {
                                                    internal_base_rules += 1;
                                                }
                                            }
                                        }
                                        // Entries that would share the file's
                                        // directory: each kept correlation plus
                                        // every rule none of them references.
                                        let referenced_in_file: HashSet<&str> = kept_in_file
                                            .iter()
                                            .flat_map(|c| c.rules.iter().map(String::as_str))
                                            .collect();
                                        let standalone_rules = parsed
                                            .rules
                                            .iter()
                                            .filter(|rule| {
                                                !rule.id.as_deref().is_some_and(|id| {
                                                    referenced_in_file.contains(id)
                                                }) && !rule.name.as_deref().is_some_and(|name| {
                                                    referenced_in_file.contains(name)
                                                })
                                            })
                                            .count();
                                        let shared_file = kept_in_file.len() + standalone_rules > 1;
                                        for correlation in kept_in_file {
                                            if shared_file
                                                && let Some(uuid) = correlation
                                                    .id
                                                    .as_deref()
                                                    .and_then(|id| Uuid::parse_str(id).ok())
                                            {
                                                set.shared_file_correlations.insert(uuid);
                                            }
                                            if let Some(uuid) = correlation
                                                .id
                                                .as_deref()
                                                .and_then(|id| Uuid::parse_str(id).ok())
                                            {
                                                set.correlation_paths.insert(uuid, path.clone());
                                            }
                                            set.correlations.push(correlation);
                                        }
                                        // Filter documents are parsed but not
                                        // applied by sigmacatch yet: count and
                                        // warn so the loss is never silent.
                                        for filter in &parsed.filters {
                                            dropped_filters += 1;
                                            tracing::warn!(
                                                "Filter rule {:?} at {path:?} dropped — \
                                                 sigmacatch does not apply global filter \
                                                 documents yet; the rules it targets evaluate \
                                                 without it",
                                                filter.title
                                            );
                                        }
                                        for rule in parsed.rules {
                                            if let Some(timeframe) = &rule.detection.timeframe {
                                                skipped_timeframes += 1;
                                                tracing::warn!(
                                                    "Rule {:?} declares \
                                                     `detection.timeframe: {timeframe}`, \
                                                     which sigmacatch ignores — it matches \
                                                     single events instead of aggregating \
                                                     over the window",
                                                    rule.title
                                                );
                                            }
                                            if is_generic_network_rule(&rule)
                                                && !is_routable_generic_network_rule(&rule)
                                            {
                                                out_of_scope_network += 1;
                                                tracing::warn!(
                                                    "Rule {:?} at {path:?} uses the generic \
                                                     `category: network` logsource without the \
                                                     `connection` or `dns` service — sigmacatch \
                                                     only routes those two services to collected \
                                                     network telemetry, so the rule will never \
                                                     match",
                                                    rule.title
                                                );
                                            }
                                            let id = rule.id.clone().unwrap_or_else(|| {
                                                format!("no-id-{}", path.display())
                                            });
                                            if seen_ids.insert(id.clone()) {
                                                if let Ok(uuid) = Uuid::parse_str(&id) {
                                                    set.rule_paths.insert(uuid, path.clone());
                                                }
                                                set.source_digests
                                                    .insert(id.clone(), digest.clone());
                                                set.rules.push(rule);
                                            } else {
                                                skipped_dupes += 1;
                                                tracing::debug!(
                                                    "Skipping duplicate rule id={id} from {path:?}"
                                                );
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        skipped_parse_errors += 1;
                                        tracing::warn!(
                                            "Failed to parse Sigma rule at {path:?}, \
                                             its rules will not be detected: {err}"
                                        );
                                    }
                                }
                            }
                        }
                    } else if path.is_dir() {
                        pending.push(path);
                    }
                }
            }
        }
        set.stats.rules_loaded = set.rules.len() as u64;
        set.stats.rules_total_candidate = set.rules.len() as u64;
        set.stats.rules_parse_failed = skipped_parse_errors;
        set.stats.rules_timeframe_ignored = skipped_timeframes;
        set.stats.correlation_rules_dropped = dropped_correlations;
        set.stats.correlations_loaded = kept_correlations;
        set.stats.correlation_rules_skipped_deadman = skipped_deadman;
        set.stats.correlation_rules_skipped_timespan = skipped_timespan;
        set.stats.correlation_rules_skipped_event_count = skipped_event_count;
        set.stats.correlation_rules_skipped_unsupported = skipped_unsupported;
        set.stats.internal_base_rules = internal_base_rules;
        set.stats.filter_rules_dropped = dropped_filters;
        set.stats.network_rules_out_of_scope = out_of_scope_network;
        if skipped_dupes > 0 {
            tracing::warn!("{skipped_dupes} duplicate rules skipped");
        }
        if out_of_scope_network > 0 {
            tracing::warn!(
                "{out_of_scope_network} rule(s) use the generic `category: network` logsource \
                 without the `connection` or `dns` service — sigmacatch only routes those two \
                 services to collected network telemetry"
            );
        }
        if dropped_correlations > 0 {
            tracing::warn!(
                "{dropped_correlations} correlation rule(s) dropped — correlation capture is \
                 disabled (regression.correlation: false)"
            );
        }
        let skipped_correlations =
            skipped_deadman + skipped_timespan + skipped_event_count + skipped_unsupported;
        if skipped_correlations > 0 {
            tracing::warn!(
                "{skipped_correlations} correlation rule(s) skipped — {skipped_deadman} deadman, \
                 {skipped_timespan} over correlation_max_timespan, {skipped_event_count} over \
                 event_count_max, {skipped_unsupported} unsupported (absence shape or no id)"
            );
        }
        if dropped_filters > 0 {
            tracing::warn!(
                "{dropped_filters} filter rule(s) dropped — sigmacatch does not apply global \
                 filter documents yet"
            );
        }
        if skipped_parse_errors > 0 {
            tracing::error!(
                "{skipped_parse_errors} rule file(s) failed to parse and were skipped — \
                 their rules are not being detected"
            );
        }
        Ok(set)
    }

    /// Apply the configured filters, dropping non-matching rules.
    pub fn filter(self, filters: SigmaFilterConfig) -> Self {
        let total = self.rules.len() as u64;
        let mut filtered_product = 0u64;
        let mut filtered_status = 0u64;
        let mut filtered_level = 0u64;
        let mut filtered_author = 0u64;
        let mut rules = Vec::new();
        let mut kept_ids: Vec<Uuid> = Vec::new();

        for rule in self.rules {
            // Empty filter product = no filter (keep all rules). Generic
            // `category: network` rules with a routed service apply to any
            // product that can supply network telemetry: Windows and Linux.
            let product_ok = filters.product.is_empty()
                || rule
                    .logsource
                    .product
                    .as_deref()
                    .is_some_and(|p| p == filters.product)
                || (is_routable_generic_network_rule(&rule)
                    && (filters.product.eq_ignore_ascii_case("windows")
                        || filters.product.eq_ignore_ascii_case("linux")));
            if !product_ok {
                filtered_product += 1;
                continue;
            }
            let status_ok = match (&filters.min_status, &rule.status) {
                (Some(threshold), Some(s)) => threshold.accepts(s),
                _ => true,
            };
            if !status_ok {
                filtered_status += 1;
                continue;
            }
            let level_ok = match (&filters.min_level, &rule.level) {
                (Some(threshold), Some(l)) => threshold.accepts(l),
                _ => true,
            };
            if !level_ok {
                filtered_level += 1;
                continue;
            }
            let author_ok = match (&filters.author, &rule.author) {
                (Some(filter_author), Some(rule_author)) => {
                    let filter_lower = filter_author.trim().to_lowercase();
                    rule_author
                        .to_lowercase()
                        .split(',')
                        .any(|a| a.trim() == filter_lower)
                }
                (Some(_), None) => false,
                _ => true,
            };
            if !author_ok {
                filtered_author += 1;
                continue;
            }
            let rule_id = rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok());
            if let Some(uuid) = rule_id {
                kept_ids.push(uuid);
            }
            rules.push(rule);
        }

        let mut rule_paths: HashMap<Uuid, PathBuf> = HashMap::new();
        for id in &kept_ids {
            if let Some(path) = self.rule_paths.get(id) {
                rule_paths.insert(*id, path.clone());
            }
        }

        // A correlation carries no logsource of its own: it stays only when
        // every base rule it references survived the filter. Otherwise it can
        // never fire, or would reference rules the engine no longer has.
        let kept_rule_ids: HashSet<&str> = rules.iter().filter_map(|r| r.id.as_deref()).collect();
        let kept_rule_names: HashSet<&str> =
            rules.iter().filter_map(|r| r.name.as_deref()).collect();
        let mut correlations: Vec<CorrelationRule> = Vec::new();
        let mut dropped_correlations_filtered = 0u64;
        for correlation in self.correlations {
            let all_present = correlation.rules.iter().all(|reference| {
                kept_rule_ids.contains(reference.as_str())
                    || kept_rule_names.contains(reference.as_str())
            });
            if all_present {
                correlations.push(correlation);
            } else {
                dropped_correlations_filtered += 1;
                tracing::warn!(
                    "Correlation rule {:?} dropped by the rule filter — one of its base rules \
                     was filtered out",
                    correlation.title
                );
            }
        }
        let correlations_loaded = correlations.len() as u64;
        let kept_correlation_ids: HashSet<String> =
            correlations.iter().filter_map(|c| c.id.clone()).collect();
        let correlation_paths: HashMap<Uuid, PathBuf> = self
            .correlation_paths
            .into_iter()
            .filter(|(id, _)| kept_correlation_ids.contains(&id.to_string()))
            .collect();

        // An internal base rule only exists to feed its correlation. When no
        // kept correlation references it any more, it can neither fire a
        // correlation nor write an entry of its own: drop it.
        let referenced = Self::referenced_base_rule_ids(&rules, &correlations);
        let mut internal_rule_ids = self.internal_rule_ids;
        let orphans: HashSet<Uuid> = internal_rule_ids
            .iter()
            .filter(|id| !referenced.contains(id))
            .copied()
            .collect();
        if !orphans.is_empty() {
            tracing::info!(
                "{} internal base rule(s) dropped — the correlation they feed is not loaded",
                orphans.len()
            );
            rules.retain(|r| {
                r.id.as_deref()
                    .and_then(|id| Uuid::parse_str(id).ok())
                    .is_none_or(|id| !orphans.contains(&id))
            });
            rule_paths.retain(|id, _| !orphans.contains(id));
            internal_rule_ids.retain(|id| !orphans.contains(id));
        }

        let rules_loaded = rules.len() as u64;
        Self {
            rules,
            rule_paths,
            correlations,
            correlation_paths,
            internal_rule_ids,
            shared_file_correlations: self.shared_file_correlations,
            source_digests: self.source_digests,
            stats: LoadStats {
                rules_loaded,
                rules_filtered_product: filtered_product,
                rules_filtered_status: filtered_status,
                rules_filtered_level: filtered_level,
                rules_filtered_author: filtered_author,
                rules_total_candidate: total,
                // Filtering never reparses, so the parse failures the load pass
                // recorded still stand.
                rules_parse_failed: self.stats.rules_parse_failed,
                rules_timeframe_ignored: self.stats.rules_timeframe_ignored,
                correlation_rules_dropped: self.stats.correlation_rules_dropped,
                correlations_loaded,
                correlation_rules_skipped_deadman: self.stats.correlation_rules_skipped_deadman,
                correlation_rules_skipped_timespan: self.stats.correlation_rules_skipped_timespan,
                correlation_rules_skipped_event_count: self
                    .stats
                    .correlation_rules_skipped_event_count,
                correlation_rules_skipped_unsupported: self
                    .stats
                    .correlation_rules_skipped_unsupported,
                correlation_rules_filtered: dropped_correlations_filtered,
                internal_base_rules: self.stats.internal_base_rules,
                filter_rules_dropped: self.stats.filter_rules_dropped,
                network_rules_out_of_scope: self.stats.network_rules_out_of_scope,
            },
        }
    }

    /// Borrowed view of the loaded rules.
    pub fn rules(&self) -> &[SigmaRule] {
        &self.rules
    }

    /// Correlation rules kept for evaluation.
    pub fn correlations(&self) -> &[CorrelationRule] {
        &self.correlations
    }

    /// Source file path of each kept correlation id.
    pub fn correlation_paths(&self) -> &HashMap<Uuid, PathBuf> {
        &self.correlation_paths
    }

    /// Source file path for one correlation id.
    pub fn get_correlation_path(&self, id: &Uuid) -> Option<&Path> {
        self.correlation_paths.get(id).map(|p| p.as_path())
    }

    /// True when the rule is an internal base rule of a multi-document
    /// correlation file: it feeds its correlation but never produces
    /// regression data of its own.
    pub fn is_internal_rule(&self, id: &Uuid) -> bool {
        self.internal_rule_ids.contains(id)
    }

    /// Ids of the internal base rules.
    pub fn internal_rule_ids(&self) -> &HashSet<Uuid> {
        &self.internal_rule_ids
    }

    /// Drop the correlation with this id; returns true when something was
    /// removed.
    pub fn remove_correlation(&mut self, id: &Uuid) -> bool {
        let before = self.correlations.len();
        self.correlations
            .retain(|c| uuid_of(c.id.as_deref()) != Some(*id));
        self.correlation_paths.remove(id);
        let removed = self.correlations.len() != before;
        if removed {
            self.stats.correlations_loaded = self.correlations.len() as u64;
        }
        removed
    }

    /// Map of rule UUID → source file path.
    pub fn rule_paths(&self) -> &HashMap<Uuid, PathBuf> {
        &self.rule_paths
    }

    /// Source file path for one rule id.
    pub fn get_rule_path(&self, id: &Uuid) -> Option<&Path> {
        self.rule_paths.get(id).map(|p| p.as_path())
    }

    /// Load/filter counters from the last `new_from_path`/`filter`.
    pub fn stats(&self) -> &LoadStats {
        &self.stats
    }

    /// Iterate the loaded rules.
    pub fn iter(&self) -> std::slice::Iter<'_, SigmaRule> {
        self.rules.iter()
    }

    /// Number of loaded rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// True when no rule is loaded.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Look up a rule by its Sigma `id` UUID.
    pub fn get(&self, id: &Uuid) -> Option<&SigmaRule> {
        self.rules
            .iter()
            .find(|r| uuid_of(r.id.as_deref()) == Some(*id))
    }

    /// Drop the rule with this UUID; returns true when something was removed.
    /// A correlation with the same id is dropped too, as is an internal
    /// base-rule mark on it.
    pub fn remove_id(&mut self, id: &Uuid) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| uuid_of(r.id.as_deref()) != Some(*id));
        let correlation_removed = self.remove_correlation(id);
        self.rule_paths.remove(id);
        self.source_digests
            .retain(|k, _| uuid_of(Some(k)) != Some(*id));
        self.internal_rule_ids.remove(id);
        self.rules.len() != before || correlation_removed
    }

    /// UUIDs of the loaded rules that `correlations` reference, resolved by
    /// id, `name` or title as rsigma resolves `rules:` entries.
    fn referenced_base_rule_ids<'a>(
        rules: &[SigmaRule],
        correlations: impl IntoIterator<Item = &'a CorrelationRule>,
    ) -> HashSet<Uuid> {
        let mut ref_to_id: HashMap<&str, Uuid> = HashMap::new();
        for rule in rules {
            let Some(uuid) = rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()) else {
                continue;
            };
            if let Some(id) = rule.id.as_deref() {
                ref_to_id.insert(id, uuid);
            }
            if let Some(name) = rule.name.as_deref() {
                ref_to_id.insert(name, uuid);
            }
            if !rule.title.is_empty() {
                ref_to_id.entry(rule.title.as_str()).or_insert(uuid);
            }
        }
        correlations
            .into_iter()
            .flat_map(|c| c.rules.iter())
            .filter_map(|reference| ref_to_id.get(reference.as_str()).copied())
            .collect()
    }

    /// Drop all rules whose UUIDs are in `ids`; more efficient than calling
    /// [`Self::remove_id`] in a loop when removing many rules. Correlations
    /// with a matching id are dropped too, so an already-covered correlation
    /// is skipped like an already-covered rule.
    ///
    /// A base rule of a correlation that stays loaded is not dropped: its own
    /// data already exists, so it is marked internal instead (it feeds the
    /// correlation, never writes an entry of its own, and is retired once the
    /// correlation is captured).
    pub fn remove_ids(&mut self, ids: &std::collections::HashSet<Uuid>) {
        if ids.is_empty() {
            return;
        }
        let surviving: Vec<&CorrelationRule> = self
            .correlations
            .iter()
            .filter(|c| {
                c.id.as_deref()
                    .and_then(|id| Uuid::parse_str(id).ok())
                    .is_none_or(|id| !ids.contains(&id))
            })
            .collect();
        let protected = Self::referenced_base_rule_ids(&self.rules, surviving);
        let covered_base_rules: Vec<Uuid> = ids.intersection(&protected).copied().collect();
        let ids: HashSet<Uuid> = ids
            .iter()
            .filter(|id| !protected.contains(id))
            .copied()
            .collect();
        // Ids are compared as UUIDs: the spelling (case) in the rule file
        // must not keep a covered rule loaded.
        let kept = |id: Option<&str>| uuid_of(id).is_none_or(|id| !ids.contains(&id));
        self.internal_rule_ids.extend(covered_base_rules);
        self.rules.retain(|r| kept(r.id.as_deref()));
        self.correlations.retain(|c| kept(c.id.as_deref()));
        self.rule_paths.retain(|k, _| !ids.contains(k));
        self.correlation_paths.retain(|k, _| !ids.contains(k));
        self.source_digests.retain(|k, _| kept(Some(k)));
        self.internal_rule_ids.retain(|id| !ids.contains(id));
        self.stats.correlations_loaded = self.correlations.len() as u64;
    }

    /// Convert into an evaluation-ready Sigma collection.
    pub fn to_collection(&self) -> SigmaCollection {
        let mut collection = SigmaCollection::new();
        collection.rules = self.rules.clone();
        collection
    }

    /// Canonical JSON serialization of any rule (sub)value.
    ///
    /// The rule's named detection selections and custom attributes are
    /// `HashMap`s whose iteration order is randomized per process, and
    /// `serde_json` here is built with the `preserve_order` feature (its `Map`
    /// is `IndexMap`-backed), so even `to_value(...)` keeps that order. To get
    /// a digest that is reproducible across processes, every object's entries
    /// are recursively sorted by key before serialization.
    fn canonical_json_bytes(value: &impl serde::Serialize) -> Vec<u8> {
        let value = serde_json::to_value(value).unwrap_or_default();
        serde_json::to_vec(&Self::sort_json_keys(value)).unwrap_or_default()
    }

    /// Recursively sort object entries by key for stable serialization.
    fn sort_json_keys(value: serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Object(map) => {
                let mut entries: Vec<(String, serde_json::Value)> = map.into_iter().collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                serde_json::Value::Object(
                    entries
                        .into_iter()
                        .map(|(key, value)| (key, Self::sort_json_keys(value)))
                        .collect(),
                )
            }
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.into_iter().map(Self::sort_json_keys).collect())
            }
            other => other,
        }
    }

    /// Stable, order-independent fingerprint of the loaded rule set.
    ///
    /// Computed from the serialized form of each rule, sorted before the final
    /// hash, so it is invariant to `read_dir` traversal order and to which of
    /// two identical-id sources wins the dedup, while changing with any rule
    /// content. Used to key the HIR persistence cache.
    ///
    /// Older sigmacatch versions annotated each matched rule's YAML on disk
    /// with a `regression_tests_path:` key (removed by SigmaHQ/sigma#6471).
    /// That annotation is surfaced as a rule `custom_attribute` and serialized,
    /// but it never affects detection — so it is stripped here to keep the
    /// fingerprint of an un-migrated clone stable across runs.
    ///
    /// Both `custom_attributes` and the rule's named `detection` selections are
    /// `HashMap`s, whose iteration order is randomized per process (and
    /// preserved by `serde_json`'s `preserve_order` `Map`). Every rule is
    /// therefore serialized with object keys recursively sorted
    /// (`canonical_json_bytes`), and surviving custom attributes are hashed
    /// separately in key-sorted order, so identical rule content always yields
    /// the same fingerprint no matter which process computes it.
    pub fn fingerprint(&self) -> String {
        let mut digests: Vec<String> = self
            .rules
            .iter()
            .map(|rule| {
                // Fast path: the rule came from a file whose bytes were hashed
                // at load time, so the digest covers its whole content.
                if let Some(id) = rule.id.as_deref()
                    && let Some(source) = self.source_digests.get(id)
                {
                    let mut hasher = Sha1::new();
                    hasher.update(b"src\0");
                    hasher.update(id.as_bytes());
                    hasher.update([0]);
                    hasher.update(source.as_bytes());
                    return to_hex(&hasher.finalize());
                }
                let mut sanitized = rule.clone();
                sanitized.custom_attributes.clear();
                let mut hasher = Sha1::new();
                hasher.update(Self::canonical_json_bytes(&sanitized));
                let mut attrs: Vec<(String, Vec<u8>)> = rule
                    .custom_attributes
                    .iter()
                    .filter(|(k, _)| k.as_str() != "regression_tests_path")
                    .map(|(k, v)| (k.clone(), Self::canonical_json_bytes(v)))
                    .collect();
                attrs.sort_by(|a, b| a.0.cmp(&b.0));
                for (key, value) in attrs {
                    hasher.update(key.as_bytes());
                    hasher.update([0]);
                    hasher.update(&value);
                }
                to_hex(&hasher.finalize())
            })
            .collect();
        digests.sort();
        let mut hasher = Sha1::new();
        hasher.update(b"sigmacatch-ruleset-v1");
        for digest in &digests {
            hasher.update(digest.as_bytes());
            hasher.update(b"\n");
        }
        to_hex(&hasher.finalize())
    }
}

/// A rule id as a UUID, whatever its spelling (case) in the rule file;
/// `None` when absent or not a UUID.
fn uuid_of(id: Option<&str>) -> Option<Uuid> {
    Uuid::parse_str(id?).ok()
}

#[cfg(test)]
mod tests;
