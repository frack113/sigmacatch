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
pub use crate::rule::thresholds::{LoadStats, MinLevel, MinStatus};

pub(crate) mod discover;
pub(crate) mod thresholds;

mod attack;

// Note: init_from_sigma_path was removed; use SigmahqRules::new() for production,
// SigmahqRules::new_from_path() for tests with custom directories.

use rayon::prelude::*;
use rsigma_parser::CorrelationRule;
use sha1::{Digest, Sha1};
use sigmacatch_sysmon_format::to_hex;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

mod load;

mod filter;
pub use filter::SigmaFilterConfig;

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
    /// One digest per rule, sorted before the final hash, so it is invariant to
    /// `read_dir` traversal order and to which of two identical-id sources wins
    /// the dedup, while changing with any rule content. Used to key the HIR
    /// persistence cache.
    ///
    /// A rule with a UUID id and a known source file is digested from that
    /// file's bytes, read here rather than at load time so a tool that never
    /// keys a HIR cache on the set pays no hashing. Older sigmacatch versions
    /// annotated each matched rule's YAML on disk with a
    /// `regression_tests_path:` key (removed by SigmaHQ/sigma#6471). That
    /// annotation never affects detection — so [`source_digest`] strips it and
    /// keeps the fingerprint of an un-migrated clone stable across runs.
    ///
    /// A rule without a readable source file is digested from its serialized
    /// form. Both `custom_attributes` and the rule's named `detection`
    /// selections are `HashMap`s, whose iteration order is randomized per
    /// process (and preserved by `serde_json`'s `preserve_order` `Map`). Every
    /// such rule is serialized with object keys recursively sorted
    /// (`canonical_json_bytes`), and surviving custom attributes are hashed
    /// separately in key-sorted order, so identical rule content always yields
    /// the same fingerprint no matter which process computes it.
    pub fn fingerprint(&self) -> String {
        let mut digests: Vec<String> = self
            .rules
            .par_iter()
            .map(|rule| {
                // Fast path: hash the source file's bytes instead of
                // re-serializing the rule, so an annotation the loader strips
                // (`regression_tests_path:`) cannot rotate the fingerprint.
                // Reading the file only here — a caller that never keys a HIR
                // cache on the set never pays the hashing.
                if let Some(id) = rule.id.as_deref()
                    && let Some(path) = Uuid::parse_str(id)
                        .ok()
                        .and_then(|uuid| self.rule_paths.get(&uuid))
                    && let Ok(source) = std::fs::read_to_string(path)
                {
                    let mut hasher = Sha1::new();
                    hasher.update(b"src\0");
                    hasher.update(id.as_bytes());
                    hasher.update([0]);
                    hasher.update(source_digest(&source).as_bytes());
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

    /// A copy of this set holding only the rules and correlations named by
    /// `ids`, plus the base rules those correlations reference (a correlation
    /// cannot be evaluated without them).
    ///
    /// A validation tool replaying a small regression corpus against a large
    /// rule tree compiles only what the entries actually name: the rest of the
    /// tree stays parsed for reference validation but never reaches the
    /// engine. Ids are compared as UUIDs; a document without a UUID id is never
    /// selected, and the per-rule paths, correlation paths and internal
    /// base-rule marks of what is kept travel with it.
    pub fn subset(&self, ids: &HashSet<Uuid>) -> Self {
        let correlations: Vec<CorrelationRule> = self
            .correlations
            .iter()
            .filter(|c| uuid_of(c.id.as_deref()).is_some_and(|id| ids.contains(&id)))
            .cloned()
            .collect();
        let referenced = Self::referenced_base_rule_ids(&self.rules, correlations.iter());
        let keep = |id: Option<&str>| {
            uuid_of(id).is_some_and(|id| ids.contains(&id) || referenced.contains(&id))
        };
        let rules: Vec<SigmaRule> = self
            .rules
            .iter()
            .filter(|rule| keep(rule.id.as_deref()))
            .cloned()
            .collect();
        let kept_rules: HashSet<Uuid> = rules
            .iter()
            .filter_map(|rule| uuid_of(rule.id.as_deref()))
            .collect();
        let kept_correlations: HashSet<Uuid> = correlations
            .iter()
            .filter_map(|c| uuid_of(c.id.as_deref()))
            .collect();
        let mut stats = self.stats.clone();
        stats.rules_loaded = rules.len() as u64;
        stats.rules_total_candidate = rules.len() as u64;
        stats.correlations_loaded = correlations.len() as u64;
        Self {
            rules,
            rule_paths: self
                .rule_paths
                .iter()
                .filter(|(id, _)| kept_rules.contains(id))
                .map(|(id, path)| (*id, path.clone()))
                .collect(),
            correlations,
            correlation_paths: self
                .correlation_paths
                .iter()
                .filter(|(id, _)| kept_correlations.contains(id))
                .map(|(id, path)| (*id, path.clone()))
                .collect(),
            internal_rule_ids: self
                .internal_rule_ids
                .intersection(&kept_rules)
                .copied()
                .collect(),
            shared_file_correlations: self
                .shared_file_correlations
                .intersection(&kept_correlations)
                .copied()
                .collect(),
            stats,
        }
    }
}

/// A rule id as a UUID, whatever its spelling (case) in the rule file;
/// `None` when absent or not a UUID.
fn uuid_of(id: Option<&str>) -> Option<Uuid> {
    Uuid::parse_str(id?).ok()
}

#[cfg(test)]
mod tests;
