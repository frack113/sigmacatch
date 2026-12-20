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

use crate::util::to_hex;
use rsigma_parser::{
    AbsenceKind, ConditionOperator, CorrelationCondition, CorrelationRule, CorrelationType,
    analyze_absence,
};
use sha1::{Digest, Sha1};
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

    /// Consume the set, returning the rules.
    pub fn into_rules(self) -> Vec<SigmaRule> {
        self.rules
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
mod tests {
    use super::*;
    use std::fs;

    const MINIMAL_RULE: &str = r#"title: Test Rule
id: 11111111-1111-1111-1111-111111111111
status: stable
level: critical
author: Test Author
logsource:
  product: windows
  service: sysmon
  category: process_creation
detection:
  selection:
    EventID: 1
  condition: selection
"#;

    fn write_rules(dir: &Path, files: &[(&str, &str)]) {
        for (name, content) in files {
            fs::write(dir.join(name), content).unwrap();
        }
    }

    /// rsigma 0.24 rejects a string modifier placed before `fieldref` while
    /// parsing, so this file never reaches the engine.
    const UNPARSABLE_RULE: &str = r#"title: Unparsable Rule
id: 33333333-3333-3333-3333-333333333333
status: stable
level: critical
author: Test Author
logsource:
  product: windows
  service: sysmon
  category: process_creation
detection:
  selection:
    Image|contains|fieldref: "foo"
  condition: selection
"#;

    #[test]
    fn test_ruleset_counts_parse_failures() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[("good.yml", MINIMAL_RULE), ("bad.yml", UNPARSABLE_RULE)],
        );

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();

        // The bad rule is skipped, so it cannot be detected. That loss has to
        // be visible in the counters rather than only in a log line.
        assert_eq!(set.len(), 1);
        assert_eq!(set.stats().rules_parse_failed, 1);
        assert_eq!(set.stats().rules_loaded, 1);
    }

    #[test]
    fn test_ruleset_reports_no_parse_failures_on_clean_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("good.yml", MINIMAL_RULE)]);

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
        assert_eq!(set.stats().rules_parse_failed, 0);
    }

    /// Sigma v1.x aggregation. sigmacatch has no correlation engine, so the
    /// window is dead weight and the rule degrades to a per-event match.
    const TIMEFRAME_RULE: &str = r#"title: Aggregated Rule
id: 44444444-4444-4444-4444-444444444444
status: stable
level: critical
author: Test Author
logsource:
  product: windows
  service: sysmon
  category: process_creation
detection:
  selection:
    EventID: 1
  timeframe: 15m
  condition: selection
"#;

    #[test]
    fn test_ruleset_counts_ignored_timeframes() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[("good.yml", MINIMAL_RULE), ("agg.yml", TIMEFRAME_RULE)],
        );

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();

        // The rule still loads — the window is simply not honoured — so the
        // degradation has to be reported through the counters.
        assert_eq!(set.len(), 2);
        assert_eq!(set.stats().rules_timeframe_ignored, 1);
        assert_eq!(set.stats().rules_parse_failed, 0);
    }

    #[test]
    fn test_ruleset_reports_no_timeframes_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("good.yml", MINIMAL_RULE)]);

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
        assert_eq!(set.stats().rules_timeframe_ignored, 0);
    }

    /// Correlation documents are parsed into `SigmaCollection::correlations`
    /// but not evaluated: they must be counted rather than silently dropped.
    const CORRELATION_RULE: &str = r#"title: Test Correlation
id: 55555555-5555-5555-5555-555555555555
status: experimental
description: Several test events close together.
author: Test Author
level: high
correlation:
  type: event_count
  rules:
    - 11111111-1111-1111-1111-111111111111
  timespan: 5m
  condition:
    gte: 3
"#;

    #[test]
    fn test_ruleset_counts_dropped_correlations() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[("good.yml", MINIMAL_RULE), ("corr.yml", CORRELATION_RULE)],
        );

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();

        // The correlation is not evaluated, so the loss must be visible in the
        // counters instead of vanishing with the document.
        assert_eq!(set.len(), 1);
        assert_eq!(set.stats().correlation_rules_dropped, 1);
        assert_eq!(set.stats().rules_parse_failed, 0);
    }

    #[test]
    fn test_ruleset_reports_no_dropped_correlations_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("good.yml", MINIMAL_RULE)]);

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
        assert_eq!(set.stats().correlation_rules_dropped, 0);
    }

    const DEADMAN_CORRELATION: &str = r#"title: Host stopped sending heartbeats
id: 77777777-7777-4777-8777-777777777777
status: experimental
correlation:
  type: temporal
  group-by:
    - host.id
  timespan: 10m
  condition: not host_heartbeat
"#;

    fn enabled_correlations() -> CorrelationLoadConfig {
        CorrelationLoadConfig {
            enabled: true,
            max_timespan_secs: 15 * 60,
            event_count_max: 100,
        }
    }

    #[test]
    fn correlation_enabled_keeps_a_capturable_correlation() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[("good.yml", MINIMAL_RULE), ("corr.yml", CORRELATION_RULE)],
        );

        let set = SigmahqRules::new_from_path_with_correlations(
            &tmp.path().join("sigma"),
            enabled_correlations(),
        )
        .unwrap();

        assert_eq!(set.len(), 1);
        assert_eq!(set.stats().correlation_rules_dropped, 0);
        assert_eq!(set.stats().correlations_loaded, 1);
        assert_eq!(set.correlations().len(), 1);
        let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
        assert!(set.get_correlation_path(&corr_id).is_some());
        // The base rule is in a different file: not internal.
        assert!(
            !set.is_internal_rule(
                &Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap()
            )
        );

        let filtered = set.filter(SigmaFilterConfig::default());
        assert_eq!(filtered.correlations().len(), 1);
        assert_eq!(filtered.stats().correlations_loaded, 1);
    }

    #[test]
    fn correlation_enabled_skips_deadman_timespan_and_event_count() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        let too_long = CORRELATION_RULE.replace("timespan: 5m", "timespan: 30m");
        let too_many = CORRELATION_RULE
            .replace(
                "55555555-5555-5555-5555-555555555555",
                "55555555-5555-5555-5555-555555555556",
            )
            .replace("gte: 3", "gte: 200");
        write_rules(
            &rules_dir,
            &[
                ("good.yml", MINIMAL_RULE),
                ("deadman.yml", DEADMAN_CORRELATION),
                ("long.yml", &too_long),
                ("many.yml", &too_many),
            ],
        );

        let set = SigmahqRules::new_from_path_with_correlations(
            &tmp.path().join("sigma"),
            enabled_correlations(),
        )
        .unwrap();

        assert_eq!(set.correlations().len(), 0);
        assert_eq!(set.stats().correlations_loaded, 0);
        assert_eq!(set.stats().correlation_rules_skipped_deadman, 1);
        assert_eq!(set.stats().correlation_rules_skipped_timespan, 1);
        assert_eq!(set.stats().correlation_rules_skipped_event_count, 1);
    }

    /// In a multi-document YAML, the base rules of the correlation in the same
    /// file are internal: no regression entry of their own.
    #[test]
    fn correlation_internal_base_rules_are_marked() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        let multi = format!("{MINIMAL_RULE}\n---\n{CORRELATION_RULE}");
        write_rules(&rules_dir, &[("combo.yml", &multi)]);

        let mut set = SigmahqRules::new_from_path_with_correlations(
            &tmp.path().join("sigma"),
            enabled_correlations(),
        )
        .unwrap();

        assert_eq!(set.len(), 1);
        assert_eq!(set.correlations().len(), 1);
        assert_eq!(set.stats().internal_base_rules, 1);
        assert!(
            set.is_internal_rule(&Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap())
        );
        let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
        assert!(!set.is_internal_rule(&corr_id));
        assert!(set.remove_correlation(&corr_id));
        assert!(set.correlations().is_empty());
    }

    /// Rule ids are compared as UUIDs (#219): a rule whose id is written in
    /// uppercase is found by `get` and dropped by `remove_ids`/`remove_id`.
    #[test]
    fn an_uppercase_rule_id_is_found_and_removed_as_a_uuid() {
        const UPPER: &str = "title: Upper\nid: AAAAAAAA-AAAA-4AAA-9AAA-AAAAAAAAAAAA\nstatus: test\n\
            level: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    \
            EventID: 1\n  condition: selection\n";
        let id = Uuid::parse_str("aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa").unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("upper.yml", UPPER)]);
        let load = || SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();

        let mut set = load();
        assert_eq!(set.get(&id).map(|r| r.title.as_str()), Some("Upper"));
        set.remove_ids(&std::iter::once(id).collect());
        assert!(set.rules().is_empty());
        assert!(set.get(&id).is_none());

        let mut set = load();
        assert!(set.remove_id(&id));
        assert!(set.rules().is_empty());
    }

    #[test]
    fn remove_ids_drops_matching_correlations() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[("good.yml", MINIMAL_RULE), ("corr.yml", CORRELATION_RULE)],
        );
        let mut set = SigmahqRules::new_from_path_with_correlations(
            &tmp.path().join("sigma"),
            enabled_correlations(),
        )
        .unwrap();
        let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
        assert!(set.get_correlation_path(&corr_id).is_some());

        let ids: HashSet<Uuid> = [
            corr_id,
            Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
        ]
        .into_iter()
        .collect();
        set.remove_ids(&ids);

        assert!(set.correlations().is_empty());
        assert!(set.get_correlation_path(&corr_id).is_none());
        assert_eq!(set.stats().correlations_loaded, 0);
        assert!(set.rules().is_empty());
    }

    /// The runner removes every rule that already has regression data before
    /// filtering. A base rule of a still-loaded correlation must survive that
    /// (as an internal rule), or `filter` drops the correlation with it.
    #[test]
    fn remove_ids_keeps_covered_base_rule_of_a_loaded_correlation() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[("good.yml", MINIMAL_RULE), ("corr.yml", CORRELATION_RULE)],
        );
        let mut set = SigmahqRules::new_from_path_with_correlations(
            &tmp.path().join("sigma"),
            enabled_correlations(),
        )
        .unwrap();
        let base_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        assert!(!set.is_internal_rule(&base_id));

        set.remove_ids(&std::iter::once(base_id).collect());
        assert_eq!(set.rules().len(), 1, "base rule kept for its correlation");
        assert!(
            set.is_internal_rule(&base_id),
            "covered base rule writes no entry of its own"
        );

        let filtered = set.filter(SigmaFilterConfig::default());
        assert_eq!(filtered.correlations().len(), 1);
        assert_eq!(filtered.stats().correlation_rules_filtered, 0);
        assert!(filtered.is_internal_rule(&base_id));
    }

    /// An internal base rule whose correlation is filtered out has nothing
    /// left to feed: it is dropped instead of staying silenced forever.
    #[test]
    fn filter_drops_internal_rules_whose_correlation_is_gone() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        let linux_rule = MINIMAL_RULE
            .replace(
                "11111111-1111-1111-1111-111111111111",
                "22222222-2222-2222-2222-222222222222",
            )
            .replace("product: windows", "product: linux");
        let correlation = CORRELATION_RULE.replace(
            "    - 11111111-1111-1111-1111-111111111111\n",
            "    - 11111111-1111-1111-1111-111111111111\n    - 22222222-2222-2222-2222-222222222222\n",
        );
        let multi = format!("{MINIMAL_RULE}\n---\n{correlation}");
        write_rules(
            &rules_dir,
            &[("combo.yml", &multi), ("linux.yml", &linux_rule)],
        );
        let set = SigmahqRules::new_from_path_with_correlations(
            &tmp.path().join("sigma"),
            enabled_correlations(),
        )
        .unwrap();
        let internal = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        assert!(set.is_internal_rule(&internal));

        let filtered = set.filter(SigmaFilterConfig {
            product: "windows".to_string(),
            ..SigmaFilterConfig::default()
        });
        assert!(filtered.correlations().is_empty());
        assert!(
            filtered.get(&internal).is_none(),
            "orphan internal rule dropped"
        );
        assert!(!filtered.is_internal_rule(&internal));
        assert!(filtered.get_rule_path(&internal).is_none());
    }

    /// A correlation alone with its base rules keeps the file's directory; one
    /// sharing its file with a standalone rule gets its own subdirectory.
    #[test]
    fn correlation_sharing_its_file_gets_its_own_output_path() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        let standalone = MINIMAL_RULE.replace(
            "11111111-1111-1111-1111-111111111111",
            "22222222-2222-2222-2222-222222222222",
        );
        let alone = format!("{MINIMAL_RULE}\n---\n{CORRELATION_RULE}");
        let shared_correlation = CORRELATION_RULE.replace(
            "55555555-5555-5555-5555-555555555555",
            "66666666-6666-6666-6666-666666666666",
        );
        let shared = format!("{shared_correlation}\n---\n{standalone}");
        write_rules(
            &rules_dir,
            &[("alone.yml", &alone), ("shared.yml", &shared)],
        );
        let set = SigmahqRules::new_from_path_with_correlations(
            &tmp.path().join("sigma"),
            enabled_correlations(),
        )
        .unwrap();

        let alone_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
        assert_eq!(
            RuleProvider::correlation_output_path(&set, &alone_id),
            Some(rules_dir.join("alone.yml"))
        );
        let shared_id = Uuid::parse_str("66666666-6666-6666-6666-666666666666").unwrap();
        assert_eq!(
            RuleProvider::correlation_output_path(&set, &shared_id),
            Some(rules_dir.join("shared").join(format!("{shared_id}.yml")))
        );
        let filtered = set.filter(SigmaFilterConfig::default());
        assert_eq!(
            RuleProvider::correlation_output_path(&filtered, &shared_id),
            Some(rules_dir.join("shared").join(format!("{shared_id}.yml")))
        );
    }

    #[test]
    fn correlation_without_uuid_id_is_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        let no_id = CORRELATION_RULE.replace("id: 55555555-5555-5555-5555-555555555555\n", "");
        write_rules(
            &rules_dir,
            &[("good.yml", MINIMAL_RULE), ("corr.yml", &no_id)],
        );
        let set = SigmahqRules::new_from_path_with_correlations(
            &tmp.path().join("sigma"),
            enabled_correlations(),
        )
        .unwrap();
        assert!(set.correlations().is_empty());
        assert_eq!(set.stats().correlation_rules_skipped_unsupported, 1);
    }

    #[test]
    fn filter_drops_correlation_whose_base_rule_is_filtered_out() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[("good.yml", MINIMAL_RULE), ("corr.yml", CORRELATION_RULE)],
        );
        let set = SigmahqRules::new_from_path_with_correlations(
            &tmp.path().join("sigma"),
            enabled_correlations(),
        )
        .unwrap();

        let linux_filter = SigmaFilterConfig {
            product: "linux".to_string(),
            ..SigmaFilterConfig::default()
        };
        let filtered = set.clone().filter(linux_filter);
        assert!(filtered.rules().is_empty());
        assert!(filtered.correlations().is_empty());
        assert_eq!(filtered.stats().correlations_loaded, 0);
        assert_eq!(filtered.stats().correlation_rules_filtered, 1);
        let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
        assert!(filtered.get_correlation_path(&corr_id).is_none());

        let windows_filter = SigmaFilterConfig {
            product: "windows".to_string(),
            ..SigmaFilterConfig::default()
        };
        let filtered = set.filter(windows_filter);
        assert_eq!(filtered.rules().len(), 1);
        assert_eq!(filtered.correlations().len(), 1);
        assert_eq!(filtered.stats().correlations_loaded, 1);
        assert_eq!(filtered.stats().correlation_rules_filtered, 0);
    }

    #[test]
    fn test_ruleset_filter_preserves_dropped_correlation_count() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[("good.yml", MINIMAL_RULE), ("corr.yml", CORRELATION_RULE)],
        );

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
        let filtered = set.filter(SigmaFilterConfig::default());

        assert_eq!(filtered.stats().correlation_rules_dropped, 1);
    }

    /// Filter documents are parsed into `SigmaCollection::filters` but not
    /// applied: they must be counted rather than silently dropped.
    const FILTER_RULE: &str = r#"title: Test Filter
id: 66666666-6666-6666-6666-666666666666
status: test
description: Excludes a noisy event from the targeted rule.
author: Test Author
logsource:
  product: windows
  service: sysmon
  category: process_creation
filter:
  rules:
    - 11111111-1111-1111-1111-111111111111
  selection:
    EventID: 1
  condition: not selection
"#;

    #[test]
    fn test_ruleset_counts_dropped_filters() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[("good.yml", MINIMAL_RULE), ("filter.yml", FILTER_RULE)],
        );

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();

        // The filter is not applied, so the targeted rule keeps evaluating
        // without it; the loss must be visible in the counters.
        assert_eq!(set.len(), 1);
        assert_eq!(set.stats().filter_rules_dropped, 1);
        assert_eq!(set.stats().rules_parse_failed, 0);
    }

    #[test]
    fn test_ruleset_reports_no_dropped_filters_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("good.yml", MINIMAL_RULE)]);

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
        assert_eq!(set.stats().filter_rules_dropped, 0);
    }

    #[test]
    fn test_ruleset_filter_preserves_dropped_filter_count() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[("good.yml", MINIMAL_RULE), ("filter.yml", FILTER_RULE)],
        );

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
        let filtered = set.filter(SigmaFilterConfig::default());

        assert_eq!(filtered.stats().filter_rules_dropped, 1);
    }

    /// Sigma v2.1.0 generic network logsource (product-less `category: network`)
    /// with a routed service: kept on Windows/Linux and rewritten by the
    /// detection pipeline onto Sysmon-schema network/DNS telemetry.
    const GENERIC_NETWORK_RULE: &str = r#"title: Generic Network Rule
id: 88888888-8888-8888-8888-888888888888
status: test
description: Generic DNS query rule on the product-less network category.
author: Test Author
logsource:
  category: network
  service: dns
detection:
  selection:
    dns.question.name|endswith: '.evil.example'
  condition: selection
"#;

    /// A generic network rule without a routed service cannot be mapped to a
    /// single concrete category and stays out of scope.
    const UNROUTABLE_NETWORK_RULE: &str = r#"title: Unroutable Network Rule
id: 77777777-7777-7777-7777-777777777777
status: test
description: Generic network rule without a supported service.
author: Test Author
logsource:
  category: network
  service: http
detection:
  selection:
    destination.port: 80
  condition: selection
"#;

    /// A `category: network` rule scoped to a product is not the generic
    /// logsource and keeps its normal path.
    const PRODUCT_NETWORK_RULE: &str = r#"title: Product Network Rule
id: 99999999-9999-9999-9999-999999999999
status: test
description: Product-scoped network rule, not the generic category.
author: Test Author
logsource:
  product: linux
  category: network
detection:
  selection:
    dns.question.name|endswith: '.evil.example'
  condition: selection
"#;

    #[test]
    fn test_ruleset_keeps_routable_generic_network_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[
                ("good.yml", MINIMAL_RULE),
                ("net.yml", GENERIC_NETWORK_RULE),
            ],
        );

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();

        // `service: dns` is routed by the detection pipeline, so it is not an
        // out-of-scope rule.
        assert_eq!(set.len(), 2);
        assert_eq!(set.stats().network_rules_out_of_scope, 0);
        assert_eq!(set.stats().rules_parse_failed, 0);
    }

    #[test]
    fn test_ruleset_counts_unroutable_generic_network_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[
                ("good.yml", MINIMAL_RULE),
                ("net.yml", UNROUTABLE_NETWORK_RULE),
            ],
        );

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
        assert_eq!(set.len(), 2);
        assert_eq!(set.stats().network_rules_out_of_scope, 1);
        assert_eq!(set.stats().rules_parse_failed, 0);
    }

    #[test]
    fn test_ruleset_ignores_product_scoped_network_category() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("net.yml", PRODUCT_NETWORK_RULE)]);

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
        assert_eq!(set.len(), 1);
        assert_eq!(set.stats().network_rules_out_of_scope, 0);
    }

    #[test]
    fn test_ruleset_reports_no_network_rules_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("good.yml", MINIMAL_RULE)]);

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
        assert_eq!(set.stats().network_rules_out_of_scope, 0);
    }

    #[test]
    fn test_ruleset_filter_keeps_generic_network_on_windows_and_linux() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[
                ("good.yml", MINIMAL_RULE),
                ("net.yml", GENERIC_NETWORK_RULE),
            ],
        );

        let sigma_dir = tmp.path().join("sigma");
        let load = || SigmahqRules::new_from_path(&sigma_dir).unwrap();

        let windows_filter = SigmaFilterConfig {
            product: "windows".to_string(),
            ..Default::default()
        };
        let on_windows = load().filter(windows_filter);
        assert_eq!(on_windows.len(), 2);
        assert_eq!(on_windows.stats().rules_filtered_product, 0);

        let linux_filter = SigmaFilterConfig {
            product: "linux".to_string(),
            ..Default::default()
        };
        let on_linux = load().filter(linux_filter);
        assert_eq!(on_linux.len(), 1);
        assert_eq!(
            on_linux.rules()[0].id.as_deref(),
            Some("88888888-8888-8888-8888-888888888888")
        );

        let macos_filter = SigmaFilterConfig {
            product: "macos".to_string(),
            ..Default::default()
        };
        let on_macos = load().filter(macos_filter);
        assert_eq!(on_macos.len(), 0);
        assert_eq!(on_macos.stats().rules_filtered_product, 2);
    }

    #[test]
    fn test_ruleset_filter_preserves_network_out_of_scope_count() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[
                ("good.yml", MINIMAL_RULE),
                ("net.yml", UNROUTABLE_NETWORK_RULE),
            ],
        );

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
        let filtered = set.filter(SigmaFilterConfig::default());

        assert_eq!(filtered.stats().network_rules_out_of_scope, 1);
    }

    #[test]
    fn test_ruleset_filter_preserves_parse_failure_count() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("sigma").join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(
            &rules_dir,
            &[("good.yml", MINIMAL_RULE), ("bad.yml", UNPARSABLE_RULE)],
        );

        let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
        let filtered = set.filter(SigmaFilterConfig::default());

        assert_eq!(filtered.stats().rules_parse_failed, 1);
    }

    #[test]
    fn test_ruleset_load_with_filter() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules_dir = sigma.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();

        let windows_low = MINIMAL_RULE
            .replace(
                "id: 11111111-1111-1111-1111-111111111111",
                "id: 22222222-2222-2222-2222-222222222222",
            )
            .replace("level: critical", "level: low");
        let linux_rule = MINIMAL_RULE
            .replace(
                "id: 11111111-1111-1111-1111-111111111111",
                "id: 33333333-3333-3333-3333-333333333333",
            )
            .replace("  product: windows", "  product: linux");

        write_rules(
            &rules_dir,
            &[
                ("win_crit.yml", MINIMAL_RULE),
                ("win_low.yml", &windows_low),
                ("linux.yml", &linux_rule),
            ],
        );

        let set = SigmahqRules::new_from_path(&sigma)
            .unwrap()
            .filter(SigmaFilterConfig {
                product: "windows".to_string(),
                min_status: Some(MinStatus(Status::Stable)),
                min_level: Some(MinLevel(Level::Critical)),
                author: None,
                max_rule_size: 1024 * 1024,
            });

        assert_eq!(set.len(), 1);
        assert_eq!(
            set.rules()[0].id.as_deref(),
            Some("11111111-1111-1111-1111-111111111111")
        );
        assert_eq!(set.stats().rules_loaded, 1);
        assert_eq!(set.stats().rules_total_candidate, 3);
        assert_eq!(set.stats().rules_filtered_product, 1);
        assert_eq!(set.stats().rules_filtered_level, 1);
        assert_eq!(set.stats().rules_filtered_status, 0);
    }

    #[test]
    fn test_ruleset_skip_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules_dir = sigma.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("win.yml", MINIMAL_RULE)]);

        let mut set = SigmahqRules::new_from_path(&sigma).unwrap();
        let rule_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        set.remove_id(&rule_id);

        assert!(set.is_empty());
    }

    #[test]
    fn test_ruleset_get() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules_dir = sigma.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("win.yml", MINIMAL_RULE)]);

        let set = SigmahqRules::new_from_path(&sigma).unwrap();

        let rule_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        assert!(set.get(&rule_id).is_some());
        assert!(set.get(&Uuid::nil()).is_none());
    }

    #[test]
    fn test_ruleset_to_collection() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules_dir = sigma.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("win.yml", MINIMAL_RULE)]);

        let set = SigmahqRules::new_from_path(&sigma).unwrap();

        let collection = set.to_collection();
        assert_eq!(collection.rules.len(), 1);
        assert_eq!(
            collection.rules[0].id.as_deref(),
            Some("11111111-1111-1111-1111-111111111111")
        );
    }

    #[test]
    fn test_ruleset_init_from_sigma_path() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules = sigma.join("rules");
        let rules_windows = sigma.join("rules-windows");
        fs::create_dir_all(&rules).unwrap();
        fs::create_dir_all(&rules_windows).unwrap();
        write_rules(&rules, &[("win.yml", MINIMAL_RULE)]);

        let mut other = MINIMAL_RULE.to_string();
        other = other.replace(
            "id: 11111111-1111-1111-1111-111111111111",
            "id: 22222222-2222-2222-2222-222222222222",
        );
        write_rules(&rules_windows, &[("win2.yml", &other)]);

        let set = SigmahqRules::new_from_path(&sigma).unwrap();

        assert_eq!(set.len(), 2);
        assert_eq!(set.stats().rules_loaded, 2);
    }

    #[test]
    fn test_ruleset_init_from_sigma_path_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let err = SigmahqRules::new_from_path(tmp.path()).unwrap_err();
        assert!(err.to_string().contains("No rules directories found"));
    }

    #[test]
    fn test_ruleset_filter_thresholds() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma_dir = tmp.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();

        let windows_low = MINIMAL_RULE
            .replace(
                "id: 11111111-1111-1111-1111-111111111111",
                "id: 22222222-2222-2222-2222-222222222222",
            )
            .replace("level: critical", "level: low");

        write_rules(
            &rules_dir,
            &[
                ("win_crit.yml", MINIMAL_RULE),
                ("win_low.yml", &windows_low),
            ],
        );

        let set = SigmahqRules::new_from_path(&sigma_dir).unwrap();
        assert_eq!(set.len(), 2);

        let filtered = set.filter(SigmaFilterConfig {
            product: "windows".to_string(),
            min_status: Some(MinStatus(Status::Stable)),
            min_level: Some(MinLevel(Level::Critical)),
            author: None,
            max_rule_size: 1024 * 1024,
        });
        assert_eq!(filtered.len(), 1);
        assert_eq!(
            filtered.rules()[0].id.as_deref(),
            Some("11111111-1111-1111-1111-111111111111")
        );
        assert_eq!(filtered.stats().rules_loaded, 1);
        assert_eq!(filtered.stats().rules_total_candidate, 2);
        assert_eq!(filtered.stats().rules_filtered_status, 0);
        assert_eq!(filtered.stats().rules_filtered_level, 1);
        assert_eq!(filtered.stats().rules_filtered_product, 0);
    }

    #[test]
    fn test_ruleset_filter_no_thresholds_is_noop() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma_dir = tmp.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("win.yml", MINIMAL_RULE)]);

        let set = SigmahqRules::new_from_path(&sigma_dir).unwrap();

        let filtered = set.filter(SigmaFilterConfig::new());
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered.stats().rules_loaded, 1);
        assert_eq!(filtered.stats().rules_total_candidate, 1);
    }

    #[test]
    fn test_ruleset_filter_product() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules_dir = sigma.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();

        let linux_crit = MINIMAL_RULE
            .replace(
                "id: 11111111-1111-1111-1111-111111111111",
                "id: 33333333-3333-3333-3333-333333333333",
            )
            .replace("  product: windows", "  product: linux");
        write_rules(
            &rules_dir,
            &[("win.yml", MINIMAL_RULE), ("linux.yml", &linux_crit)],
        );

        let all = SigmahqRules::new_from_path(&sigma).unwrap();

        let windows = all.clone().filter(SigmaFilterConfig {
            product: "windows".to_string(),
            ..Default::default()
        });
        assert_eq!(windows.len(), 1);
        assert_eq!(
            windows.rules()[0].id.as_deref(),
            Some("11111111-1111-1111-1111-111111111111")
        );
        assert_eq!(windows.stats().rules_loaded, 1);
        assert_eq!(windows.stats().rules_total_candidate, 2);
        assert_eq!(windows.stats().rules_filtered_product, 1);

        let linux = all.clone().filter(SigmaFilterConfig {
            product: "linux".to_string(),
            ..Default::default()
        });
        assert_eq!(linux.len(), 1);
        assert_eq!(linux.stats().rules_total_candidate, 2);
        assert_eq!(linux.stats().rules_filtered_product, 1);

        let none = all.filter(SigmaFilterConfig {
            product: "macos".to_string(),
            ..Default::default()
        });
        assert!(none.is_empty());
        assert_eq!(none.stats().rules_total_candidate, 2);
        assert_eq!(none.stats().rules_filtered_product, 2);
    }

    /// The fingerprint follows the rule file bytes: any edit changes it, a
    /// legacy `regression_tests_path:` annotation does not, and a rule filtered
    /// out of the set no longer contributes.
    #[test]
    fn test_fingerprint_tracks_file_bytes_not_the_annotation() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules_dir = sigma.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("a.yml", MINIMAL_RULE)]);
        let base = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();
        assert_eq!(
            base,
            SigmahqRules::new_from_path(&sigma).unwrap().fingerprint(),
            "fingerprint is stable across loads"
        );

        // Annotation written by an older sigmacatch version: same fingerprint.
        let annotated = format!(
            "{MINIMAL_RULE}regression_tests_path: regression_data/rules/windows/x/info.yml\n"
        );
        write_rules(&rules_dir, &[("a.yml", &annotated)]);
        assert_eq!(
            base,
            SigmahqRules::new_from_path(&sigma).unwrap().fingerprint()
        );

        // A detection edit: different fingerprint (a stale cache would be wrong).
        let edited = MINIMAL_RULE.replace("level: critical", "level: low");
        assert_ne!(edited, MINIMAL_RULE);
        write_rules(&rules_dir, &[("a.yml", &edited)]);
        assert_ne!(
            base,
            SigmahqRules::new_from_path(&sigma).unwrap().fingerprint()
        );

        // Removing the rule changes it too.
        write_rules(&rules_dir, &[("a.yml", MINIMAL_RULE)]);
        let mut set = SigmahqRules::new_from_path(&sigma).unwrap();
        let id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        assert!(set.remove_id(&id));
        assert_ne!(base, set.fingerprint());
    }

    #[test]
    fn test_ruleset_remove_id() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules_dir = sigma.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();

        let windows_low = MINIMAL_RULE
            .replace(
                "id: 11111111-1111-1111-1111-111111111111",
                "id: 22222222-2222-2222-2222-222222222222",
            )
            .replace("level: critical", "level: low");
        write_rules(
            &rules_dir,
            &[
                ("win_crit.yml", MINIMAL_RULE),
                ("win_low.yml", &windows_low),
            ],
        );

        let mut set = SigmahqRules::new_from_path(&sigma).unwrap();
        assert_eq!(set.len(), 2);

        let id1 = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let id2 = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
        let id_absent = Uuid::parse_str("00000000-0000-0000-0000-000000000000").unwrap();
        assert!(set.remove_id(&id1));
        assert_eq!(set.len(), 1);
        assert!(set.get(&id2).is_some());

        assert!(!set.remove_id(&id_absent));
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn test_ruleset_filter_cascade_counts() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma_dir = tmp.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();

        let win_low = MINIMAL_RULE
            .replace(
                "id: 11111111-1111-1111-1111-111111111111",
                "id: 22222222-2222-2222-2222-222222222222",
            )
            .replace("level: critical", "level: low");
        let linux = MINIMAL_RULE
            .replace(
                "id: 11111111-1111-1111-1111-111111111111",
                "id: 33333333-3333-3333-3333-333333333333",
            )
            .replace("  product: windows", "  product: linux");

        write_rules(
            &rules_dir,
            &[
                ("win_crit.yml", MINIMAL_RULE),
                ("win_low.yml", &win_low),
                ("linux.yml", &linux),
            ],
        );

        let set = SigmahqRules::new_from_path(&sigma_dir)
            .unwrap()
            .filter(SigmaFilterConfig {
                product: "windows".to_string(),
                min_status: Some(MinStatus(Status::Stable)),
                min_level: Some(MinLevel(Level::Critical)),
                author: None,
                max_rule_size: 1024 * 1024,
            });

        let s = set.stats();
        assert_eq!(
            s.rules_loaded
                + s.rules_filtered_product
                + s.rules_filtered_status
                + s.rules_filtered_level
                + s.rules_filtered_author,
            s.rules_total_candidate
        );
    }

    #[test]
    fn test_ruleset_filter_author() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma_dir = tmp.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();

        let other_author = MINIMAL_RULE
            .replace(
                "id: 11111111-1111-1111-1111-111111111111",
                "id: 22222222-2222-2222-2222-222222222222",
            )
            .replace("author: Test Author", "author: Other Author");

        let multi_author = MINIMAL_RULE
            .replace(
                "id: 11111111-1111-1111-1111-111111111111",
                "id: 33333333-3333-3333-3333-333333333333",
            )
            .replace("author: Test Author", "author: frack113, Other Author");

        let no_author = MINIMAL_RULE
            .replace(
                "id: 11111111-1111-1111-1111-111111111111",
                "id: 44444444-4444-4444-4444-444444444444",
            )
            .replace("author: Test Author", "");

        write_rules(
            &rules_dir,
            &[
                ("a.yml", MINIMAL_RULE),
                ("b.yml", &other_author),
                ("c.yml", &multi_author),
                ("d.yml", &no_author),
            ],
        );

        let set = SigmahqRules::new_from_path(&sigma_dir).unwrap();
        assert_eq!(set.len(), 4);

        let filtered = set.clone().filter(SigmaFilterConfig {
            product: "windows".to_string(),
            min_status: Some(MinStatus(Status::Stable)),
            min_level: Some(MinLevel(Level::Critical)),
            author: Some("frack113".to_string()),
            max_rule_size: 1024 * 1024,
        });
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered.stats().rules_loaded, 1);
        assert_eq!(filtered.stats().rules_total_candidate, 4);
        assert_eq!(filtered.stats().rules_filtered_author, 3);

        let filtered2 = set.clone().filter(SigmaFilterConfig {
            product: "windows".to_string(),
            min_status: Some(MinStatus(Status::Stable)),
            min_level: Some(MinLevel(Level::Critical)),
            author: Some("Test Author".to_string()),
            max_rule_size: 1024 * 1024,
        });
        assert_eq!(filtered2.len(), 1);
        assert_eq!(filtered2.stats().rules_filtered_author, 3);

        let filtered_case = set.clone().filter(SigmaFilterConfig {
            product: "windows".to_string(),
            min_status: Some(MinStatus(Status::Stable)),
            min_level: Some(MinLevel(Level::Critical)),
            author: Some("FRACK113".to_string()),
            max_rule_size: 1024 * 1024,
        });
        assert_eq!(filtered_case.len(), 1);
        assert_eq!(
            filtered_case.rules()[0].id.as_deref(),
            Some("33333333-3333-3333-3333-333333333333")
        );

        let filtered_whitespace = set.clone().filter(SigmaFilterConfig {
            product: "windows".to_string(),
            min_status: Some(MinStatus(Status::Stable)),
            min_level: Some(MinLevel(Level::Critical)),
            author: Some(" frack113 ".to_string()),
            max_rule_size: 1024 * 1024,
        });
        assert_eq!(filtered_whitespace.len(), 1);

        let filtered3 = set.filter(SigmaFilterConfig {
            product: "windows".to_string(),
            min_status: Some(MinStatus(Status::Stable)),
            min_level: Some(MinLevel(Level::Critical)),
            author: Some("frack113".to_string()),
            max_rule_size: 1024 * 1024,
        });
        assert_eq!(filtered3.len(), 1);
        assert_eq!(filtered3.stats().rules_filtered_author, 3);
    }

    #[test]
    fn test_filter_config_normalize_author() {
        let mut config = SigmaFilterConfig {
            author: Some("  Frack113  ".to_string()),
            ..Default::default()
        };
        config.normalize();
        assert_eq!(config.author, Some("frack113".to_string()));

        let mut config = SigmaFilterConfig {
            author: Some("   ".to_string()),
            ..Default::default()
        };
        config.normalize();
        assert_eq!(config.author, None);

        let mut config = SigmaFilterConfig {
            author: Some(String::new()),
            ..Default::default()
        };
        config.normalize();
        assert_eq!(config.author, None);
    }

    #[test]
    fn test_fingerprint_stable_across_file_names() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules_dir = sigma.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("win.yml", MINIMAL_RULE)]);

        let first = SigmahqRules::new_from_path(&sigma).unwrap();

        // Same rule content under a different file name: fingerprint identical.
        let sigma2 = tmp.path().join("sigma2");
        let rules2 = sigma2.join("rules");
        fs::create_dir_all(&rules2).unwrap();
        write_rules(&rules2, &[("renamed.yml", MINIMAL_RULE)]);
        let second = SigmahqRules::new_from_path(&sigma2).unwrap();

        assert_eq!(first.fingerprint(), second.fingerprint());

        // Changing rule content rotates the fingerprint.
        let changed = MINIMAL_RULE.replace("level: critical", "level: low");
        write_rules(&rules2, &[("renamed.yml", &changed)]);
        let third = SigmahqRules::new_from_path(&sigma2).unwrap();
        assert_ne!(first.fingerprint(), third.fingerprint());
    }

    #[test]
    fn test_fingerprint_ignores_regression_tests_path_annotation() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules_dir = sigma.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        write_rules(&rules_dir, &[("win.yml", MINIMAL_RULE)]);
        let before = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();

        // An older sigmacatch appended a non-standard `regression_tests_path:`
        // line to matched rules (removed by SigmaHQ/sigma#6471). It is surfaced
        // as a rule custom_attribute and serialized, but must not rotate the
        // fingerprint of an un-migrated clone.
        let annotated =
            format!("{MINIMAL_RULE}regression_tests_path: regression_data/tests/info.yml\n");
        write_rules(&rules_dir, &[("win.yml", &annotated)]);
        let after = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();

        assert_eq!(
            before, after,
            "the regression_tests_path annotation must not change the fingerprint"
        );

        // Any detection-relevant change still rotates it.
        let changed = annotated.replace("level: critical", "level: low");
        write_rules(&rules_dir, &[("win.yml", &changed)]);
        let mutated = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();
        assert_ne!(
            before, mutated,
            "detection content change must rotate the fingerprint"
        );
    }

    #[test]
    fn test_fingerprint_stable_across_parses_of_annotated_rule() {
        // HIR cache correctness relies on the fingerprint being reproducible
        // across processes. custom_attribute serialization must therefore not
        // depend on HashMap iteration order (random per instance/process).
        let tmp = tempfile::tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules_dir = sigma.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        let annotated =
            format!("{MINIMAL_RULE}regression_tests_path: regression_data/tests/info.yml\n");
        write_rules(&rules_dir, &[("win.yml", &annotated)]);

        let first = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();
        let second = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();
        assert_eq!(
            first, second,
            "fingerprint must be deterministic for identical rule content"
        );
    }

    #[test]
    fn test_fingerprint_order_independent() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let rules_dir = sigma.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();

        let other = MINIMAL_RULE
            .replace(
                "id: 11111111-1111-1111-1111-111111111111",
                "id: 22222222-2222-2222-2222-222222222222",
            )
            .replace("level: critical", "level: low");
        write_rules(&rules_dir, &[("a.yml", MINIMAL_RULE), ("b.yml", &other)]);
        let forward = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();

        write_rules(&rules_dir, &[("b.yml", &other), ("a.yml", MINIMAL_RULE)]);
        let backward = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();

        assert_eq!(forward, backward);
    }
}
