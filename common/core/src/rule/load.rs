// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Loading a Sigma root: rule and correlation files, and why a correlation
//! cannot be captured live.

use super::filter::{is_generic_network_rule, is_routable_generic_network_rule};
use super::{
    CorrelationLoadConfig, DiagnosticSeverity, RulesError, SigmahqRules, parse_sigma_yaml,
    source_digest,
};
use crate::rule::discover::find_rules_dirs;
use rsigma_parser::{
    AbsenceKind, ConditionOperator, CorrelationCondition, CorrelationRule, CorrelationType,
    analyze_absence,
};
use std::collections::HashSet;
use std::path::Path;
use uuid::Uuid;

/// Why a correlation rule cannot be captured live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CorrelationSkip {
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

impl SigmahqRules {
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
}
