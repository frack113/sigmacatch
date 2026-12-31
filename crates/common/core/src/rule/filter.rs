// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Rule filtering: the configured product, status, level, size and author filters.

use super::{LoadStats, MinLevel, MinStatus, SigmaRule, SigmahqRules, retain_targeted_filters};
use rsigma_parser::CorrelationRule;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use uuid::Uuid;

/// Rule loading filters. All fields are optional — `None` means no filtering.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "snake_case")]
pub struct SigmaFilterConfig {
    /// SigmaHQ `product` to keep (`windows`/`linux`/`macos`); empty = no filter.
    pub product: String,
    /// Keep only rules whose status ranks at or above this.
    pub min_status: Option<MinStatus>,
    /// Keep only rules whose level ranks at or above this.
    pub min_level: Option<MinLevel>,
    /// Intended byte bound on a rule's YAML (config validates 1024..10 MB).
    /// Not enforced by [`SigmahqRules::filter`] today: the filter runs on
    /// parsed rules and no rule is dropped for its size.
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

/// Services the product-less generic `category: network` logsource
/// (Sigma v2.1.0) routes to: `connection` (Sysmon EID 3 `network_connection`)
/// and `dns` (Sysmon EID 22 `dns_query`), in variant order.
pub const GENERIC_NETWORK_SERVICES: [&str; 2] = ["connection", "dns"];

/// True when the rule uses the product-less generic `category: network`
/// logsource (Sigma v2.1.0, services `connection` and `dns`).
pub fn is_generic_network_rule(rule: &SigmaRule) -> bool {
    rule.logsource.product.is_none()
        && rule
            .logsource
            .category
            .as_deref()
            .is_some_and(|category| category.eq_ignore_ascii_case("network"))
}

/// Services of the generic network logsource `rule` must be compiled for:
/// its declared `connection` or `dns` service, both when it names none (the
/// rule covers both taxonomy services and is split across the concrete
/// categories `network_connection` and `dns_query`), and none when the
/// service is outside the taxonomy.
pub fn generic_network_services(rule: &SigmaRule) -> &'static [&'static str] {
    if !is_generic_network_rule(rule) {
        return &[];
    }
    match rule.logsource.service.as_deref() {
        None => &GENERIC_NETWORK_SERVICES,
        Some(service) if service.eq_ignore_ascii_case("connection") => {
            &GENERIC_NETWORK_SERVICES[..1]
        }
        Some(service) if service.eq_ignore_ascii_case("dns") => &GENERIC_NETWORK_SERVICES[1..],
        Some(_) => &[],
    }
}

/// True when the rule is a generic network rule whose service sigmacatch
/// routes onto collected network telemetry: `connection` (Sysmon EID 3),
/// `dns` (Sysmon EID 22), or no service at all (both, split at compile time).
/// A rule with another service stays out of scope.
pub(super) fn is_routable_generic_network_rule(rule: &SigmaRule) -> bool {
    !generic_network_services(rule).is_empty()
}

impl SigmahqRules {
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
        let kept_ids: HashSet<&str> = rules.iter().filter_map(|r| r.id.as_deref()).collect();
        // A filter none of the kept rules is a target of narrows nothing.
        let (mut filters, mut filter_digests) = (self.filters, self.filter_digests);
        let dropped_filters = retain_targeted_filters(&mut filters, &mut filter_digests, &rules);
        let loaded_filters = filters.len() as u64;
        let source_digests = self
            .source_digests
            .into_iter()
            .filter(|(id, _)| kept_ids.contains(id.as_str()))
            .collect();
        Self {
            rules,
            rule_paths,
            correlations,
            correlation_paths,
            internal_rule_ids,
            shared_file_correlations: self.shared_file_correlations,
            source_digests,
            filters,
            filter_digests,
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
                filter_rules_dropped: dropped_filters,
                filter_rules_loaded: loaded_filters,
                network_rules_out_of_scope: self.stats.network_rules_out_of_scope,
            },
        }
    }
}
