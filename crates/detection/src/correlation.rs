// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Correlation state for the detection engine: a separate rsigma
//! `CorrelationEngine` fed with sigmacatch's own detections, a bounded buffer
//! of the raw [`Alert`]s its references point back to, and the base-rule lock.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

use rsigma_eval::correlation::compile_correlation;
use rsigma_eval::pipeline::apply_pipelines_to_correlation;
use rsigma_eval::{
    CorrelationAction, CorrelationConfig, CorrelationEngine, CorrelationEventMode,
    EvaluationResult, GroupByField, GroupKey, TimestampFallback,
};
use rsigma_parser::{CorrelationRule, FilterRule, SigmaCollection, SigmaRule};
use serde_json::Value;
use sigmacatch_core::rule::RuleProvider;
use sigmacatch_core::types::Alert;
use uuid::Uuid;

use crate::Pipelines;
use crate::indexed_event::IndexedEvent;

/// Everything needed to rebuild a fresh [`CorrelationState`] for one replay
/// entry (the base rules its correlations reference and the correlations
/// themselves), independent of the live detection engine.
#[derive(Clone)]
pub(crate) struct CorrelationTemplate {
    /// Base rules referenced by at least one correlation.
    base_rules: Vec<SigmaRule>,
    /// Kept correlation rules.
    correlations: Vec<CorrelationRule>,
    /// Global filters; the ones targeting a base rule narrow it.
    filters: Vec<FilterRule>,
    /// Correlation id → path its regression entry directory derives from
    /// ([`RuleProvider::correlation_output_path`]).
    correlation_paths: HashMap<Uuid, PathBuf>,
    /// Correlation id → replay horizon: `timespan` plus the absence
    /// `rsigma.absence_grace` and `rsigma.absence_max_lag` it may wait for.
    horizons: HashMap<Uuid, u64>,
}

impl CorrelationTemplate {
    /// Collect the template from a rule provider; `None` when no correlation
    /// is loaded.
    pub(crate) fn from_rules(rules: &dyn RuleProvider) -> Option<Self> {
        if rules.correlations().is_empty() {
            return None;
        }
        let mut ref_to_id: HashMap<String, Uuid> = HashMap::new();
        for rule in rules.rules() {
            let Some(uuid) = rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()) else {
                continue;
            };
            if let Some(id) = rule.id.as_deref() {
                ref_to_id.insert(id.to_string(), uuid);
            }
            if let Some(name) = rule.name.as_deref() {
                ref_to_id.insert(name.to_string(), uuid);
            }
            if !rule.title.is_empty() {
                ref_to_id.entry(rule.title.clone()).or_insert(uuid);
            }
        }

        let mut referenced: HashSet<Uuid> = HashSet::new();
        for correlation in rules.correlations() {
            for reference in &correlation.rules {
                if let Some(id) = ref_to_id.get(reference) {
                    referenced.insert(*id);
                }
            }
        }
        let base_rules: Vec<SigmaRule> = rules
            .rules()
            .iter()
            .filter(|rule| {
                rule.id
                    .as_deref()
                    .and_then(|id| Uuid::parse_str(id).ok())
                    .is_some_and(|id| referenced.contains(&id))
            })
            .cloned()
            .collect();
        let mut correlation_paths = HashMap::new();
        let mut horizons = HashMap::new();
        for correlation in rules.correlations() {
            let Some(id) = correlation
                .id
                .as_deref()
                .and_then(|id| Uuid::parse_str(id).ok())
            else {
                continue;
            };
            horizons.insert(id, replay_horizon_secs(correlation));
            if let Some(path) = rules.correlation_output_path(&id) {
                correlation_paths.insert(id, path);
            }
        }
        Some(Self {
            base_rules,
            correlations: rules.correlations().to_vec(),
            filters: rules.filters().to_vec(),
            correlation_paths,
            horizons,
        })
    }

    /// The template restricted to the correlations in `ids` (a replay entry
    /// only compiles what it tests). `None` when none of them is loaded.
    pub(crate) fn subset(&self, ids: &HashSet<Uuid>) -> Option<Self> {
        let correlations: Vec<CorrelationRule> = self
            .correlations
            .iter()
            .filter(|c| {
                c.id.as_deref()
                    .and_then(|id| Uuid::parse_str(id).ok())
                    .is_some_and(|id| ids.contains(&id))
            })
            .cloned()
            .collect();
        if correlations.is_empty() {
            return None;
        }
        Some(Self {
            base_rules: self.base_rules.clone(),
            correlations,
            filters: self.filters.clone(),
            correlation_paths: self
                .correlation_paths
                .iter()
                .filter(|(id, _)| ids.contains(id))
                .map(|(id, path)| (*id, path.clone()))
                .collect(),
            horizons: self
                .horizons
                .iter()
                .filter(|(id, _)| ids.contains(id))
                .map(|(id, secs)| (*id, *secs))
                .collect(),
        })
    }

    /// Longest replay horizon among the template's correlations: advancing
    /// the clock this far past the last event fires every pending absence.
    pub(crate) fn horizon_secs(&self) -> u64 {
        self.horizons.values().copied().max().unwrap_or(0)
    }
}

/// `timespan` plus the absence grace and maximum lag rsigma adds to a
/// deadline (`rsigma.absence_grace`, `rsigma.absence_max_lag`).
fn replay_horizon_secs(correlation: &CorrelationRule) -> u64 {
    let attribute = |key: &str| {
        correlation
            .custom_attributes
            .get(key)
            .and_then(|value| value.as_str())
            .and_then(|value| rsigma_parser::Timespan::parse(value).ok())
            .map_or(0, |ts| ts.seconds)
    };
    correlation
        .timespan
        .seconds
        .saturating_add(attribute("rsigma.absence_grace"))
        .saturating_add(attribute("rsigma.absence_max_lag"))
}

/// The `group-by` fields of `correlation` as rsigma compiles them once its
/// processing pipelines are applied: the buffer resolves an event's group key
/// with the same fields rsigma uses for its own group.
fn correlation_group_by(
    pipelines: &Pipelines,
    correlation: &CorrelationRule,
) -> rsigma_eval::Result<Vec<GroupByField>> {
    let mut transformed = correlation.clone();
    let mut ordered: Vec<_> = pipelines.ordered().into_iter().cloned().collect();
    ordered.sort_by_key(|pipeline| pipeline.priority);
    apply_pipelines_to_correlation(&ordered, &mut transformed)?;
    Ok(compile_correlation(&transformed)?.group_by)
}

/// Correlation limits from the `regression` config section.
#[derive(Debug, Clone, Copy)]
pub struct CorrelationOptions {
    /// Largest capturable correlation `timespan`, in seconds. Bounds the
    /// alert buffer retention.
    pub max_timespan_secs: u64,
    /// Largest contributing sample a firing may carry. rsigma reports one ref
    /// more (`max_correlation_events = event_count_max + 1`) so a larger
    /// window is detected and refused; each group of each base rule retains as
    /// many alerts.
    pub event_count_max: usize,
    /// Bound event times by the wall clock (rsigma `clamp_future_timestamps`):
    /// an event a little ahead is moved to now, one far ahead is skipped.
    /// Live capture keeps it; a replay turns it off, since a fresh sample is
    /// not in the future of its own events.
    pub bound_by_wall_clock: bool,
}

impl Default for CorrelationOptions {
    fn default() -> Self {
        Self {
            max_timespan_secs: 15 * 60,
            event_count_max: 100,
            bound_by_wall_clock: true,
        }
    }
}

/// One correlation rule accepted by the rsigma engine.
struct LoadedCorrelation {
    id: Uuid,
    path: Option<PathBuf>,
    /// Base-rule UUIDs resolved from this correlation's `rules:` references.
    base_rule_ids: HashSet<Uuid>,
    /// `group-by` fields as rsigma compiled them (pipelines applied), so the
    /// buffer computes the same group key rsigma computed for an event.
    group_by: Vec<GroupByField>,
}

/// One retention bucket: the alerts of one base rule held for one
/// correlation's `group-by` group.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BucketKey {
    correlation_id: Uuid,
    rule_id: Uuid,
    group_key: GroupKey,
}

/// Live correlation state owned by the detection engine.
pub(crate) struct CorrelationState {
    engine: CorrelationEngine,
    loaded: Vec<LoadedCorrelation>,
    /// Correlations already captured as regression data: their later firings
    /// are ignored.
    captured: HashSet<Uuid>,
    /// Base rules locked because an uncaptured correlation references them.
    referenced_rule_ids: HashSet<Uuid>,
    /// Alert buffer keyed by the sigmacatch sequence id exposed to rsigma as
    /// the event id: one alert per locked base rule the event matched.
    buffer: HashMap<u64, Vec<Alert>>,
    /// Per bucket, buffer insertion order for time and size eviction: rsigma
    /// retains `event_count_max + 1` refs per (correlation, group), so one
    /// group's events never evict another group's.
    order: HashMap<BucketKey, VecDeque<(u64, i64)>>,
    /// Buckets holding each buffered alert: it leaves `buffer` when the last
    /// one drops it.
    retained: HashMap<(u64, Uuid), usize>,
    /// Base rule UUID → the rule reference strings rsigma passes when it
    /// resolves group-by aliases (id, then name).
    rule_refs: HashMap<Uuid, Vec<String>>,
    next_seq: u64,
    max_timespan_secs: i64,
    /// Retained events per bucket: one more than `event_count_max`, so a
    /// window holding too many events is seen as such, like rsigma's
    /// `max_correlation_events`.
    max_events_per_group: usize,
    /// Event count cap for a correlation alert's contributing sample. rsigma
    /// reports up to `event_count_max + 1` refs: reaching that many means the
    /// window held more events than a sample may carry, and the firing is
    /// refused instead of writing a truncated sample.
    event_count_max: usize,
}

impl CorrelationState {
    /// Build the correlation state for `template`. Returns `None` when no
    /// correlation could be compiled.
    pub(crate) fn build(
        template: &CorrelationTemplate,
        pipelines: &Pipelines,
        options: CorrelationOptions,
    ) -> Option<Self> {
        // reorder_window stays 0: with a reorder window rsigma serializes held
        // events and loses our overridden event_id(), breaking ref mapping.
        // One extra ref beyond event_count_max exposes a truncated window.
        // Reset after a firing: the next firing needs a fresh window, so a
        // captured sample fires exactly once on replay (match_count: 1) even
        // when an earlier firing of the same window was refused.
        let event_count_max = options.event_count_max.max(1);
        let config = CorrelationConfig {
            correlation_event_mode: CorrelationEventMode::Refs,
            max_correlation_events: event_count_max.saturating_add(1),
            action_on_match: CorrelationAction::Reset,
            reorder_window: 0,
            timestamp_fallback: TimestampFallback::Skip,
            clamp_future_timestamps: options.bound_by_wall_clock,
            ..CorrelationConfig::default()
        };
        let config_for_probe = config.clone();
        let mut engine = CorrelationEngine::new(config);
        for pipeline in pipelines.ordered() {
            engine.add_pipeline(pipeline.clone());
        }

        // Reference string (id, name or title) → rule UUID, as rsigma resolves
        // correlation `rules:` entries; rule_refs keeps the (id, name) strings
        // rsigma uses to resolve group-by aliases.
        let mut ref_to_id: HashMap<String, Uuid> = HashMap::new();
        let mut rule_refs: HashMap<Uuid, Vec<String>> = HashMap::new();
        for rule in &template.base_rules {
            let Some(uuid) = rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok()) else {
                continue;
            };
            let mut refs = Vec::new();
            if let Some(id) = rule.id.as_deref() {
                ref_to_id.insert(id.to_string(), uuid);
                refs.push(id.to_string());
            }
            if let Some(name) = rule.name.as_deref() {
                ref_to_id.insert(name.to_string(), uuid);
                refs.push(name.to_string());
            }
            if !rule.title.is_empty() {
                ref_to_id.entry(rule.title.clone()).or_insert(uuid);
            }
            rule_refs.insert(uuid, refs);
        }

        // The base rules of every kept correlation, added to the engine once.
        let per_correlation: Vec<HashSet<Uuid>> = template
            .correlations
            .iter()
            .map(|correlation| {
                let mut base_rule_ids = HashSet::new();
                for reference in &correlation.rules {
                    match ref_to_id.get(reference) {
                        Some(id) => {
                            base_rule_ids.insert(*id);
                        }
                        None => tracing::warn!(
                            "Correlation {:?} references rule {:?}, which is not loaded",
                            correlation.title,
                            reference
                        ),
                    }
                }
                base_rule_ids
            })
            .collect();
        let referenced: HashSet<Uuid> = per_correlation
            .iter()
            .flat_map(|ids| ids.iter().copied())
            .collect();
        // A service-less generic network base rule compiles as both routed
        // variants, like in the main engine.
        let base_rules: Vec<SigmaRule> = template
            .base_rules
            .iter()
            .filter(|rule| {
                rule.id
                    .as_deref()
                    .and_then(|id| Uuid::parse_str(id).ok())
                    .is_some_and(|id| referenced.contains(&id))
            })
            .flat_map(|rule| {
                crate::pipelines::routed_variants(rule)
                    .into_iter()
                    .map(|variant| variant.into_owned())
            })
            .collect();
        if template.filters.is_empty() {
            for rule in &base_rules {
                if let Err(e) = engine.add_rule(rule) {
                    tracing::warn!(
                        "Base rule {:?} could not be added to the correlation engine: {e}",
                        rule.title
                    );
                }
            }
        } else {
            // Global filters narrow the base rules too: one collection load
            // lets the pipelines rewrite each filter in the context of the
            // rule it targets, as in the main engine.
            let mut collection = SigmaCollection::new();
            collection.rules = base_rules;
            collection.filters = template.filters.clone();
            if let Err(e) = engine.add_collection(&collection) {
                // One base rule that does not compile must not cost every
                // correlation: find it with a rule-by-rule load, report it, and
                // load the others with their filters.
                tracing::warn!(
                    "Correlation base rules could not be loaded with their global filters: {e}; \
                     locating the base rule(s) that do not compile"
                );
                let total = collection.rules.len();
                let mut kept = Vec::new();
                for rule in collection.rules {
                    let mut probe = CorrelationEngine::new(config_for_probe.clone());
                    for pipeline in pipelines.ordered() {
                        probe.add_pipeline(pipeline.clone());
                    }
                    match probe.add_rule(&rule) {
                        Ok(()) => kept.push(rule),
                        Err(e) => tracing::warn!(
                            "Correlation base rule {:?} could not be added: {e}",
                            rule.title
                        ),
                    }
                }
                if kept.len() == total {
                    // No rule fails on its own: the filter itself does.
                    return None;
                }
                collection.rules = kept;
                let mut fresh = CorrelationEngine::new(config_for_probe.clone());
                for pipeline in pipelines.ordered() {
                    fresh.add_pipeline(pipeline.clone());
                }
                if let Err(e) = fresh.add_collection(&collection) {
                    tracing::warn!(
                        "Correlation base rules could not be loaded with their global filters: {e}"
                    );
                    return None;
                }
                engine = fresh;
            }
        }

        let mut loaded: Vec<LoadedCorrelation> = Vec::new();
        for (correlation, base_rule_ids) in template.correlations.iter().zip(per_correlation) {
            let group_by = match correlation_group_by(pipelines, correlation) {
                Ok(group_by) => group_by,
                Err(e) => {
                    tracing::warn!(
                        "Correlation {:?} could not be added to the correlation engine: {e}",
                        correlation.title
                    );
                    continue;
                }
            };
            if let Err(e) = engine.add_correlation(correlation) {
                tracing::warn!(
                    "Correlation {:?} could not be added to the correlation engine: {e}",
                    correlation.title
                );
                continue;
            }
            let id = correlation
                .id
                .as_deref()
                .and_then(|id| Uuid::parse_str(id).ok())
                .unwrap_or(Uuid::nil());
            loaded.push(LoadedCorrelation {
                id,
                path: template.correlation_paths.get(&id).cloned(),
                base_rule_ids,
                group_by,
            });
        }

        if loaded.is_empty() {
            return None;
        }

        let referenced_rule_ids = loaded
            .iter()
            .flat_map(|c| c.base_rule_ids.iter().copied())
            .collect();

        Some(Self {
            engine,
            loaded,
            captured: HashSet::new(),
            referenced_rule_ids,
            buffer: HashMap::new(),
            order: HashMap::new(),
            retained: HashMap::new(),
            rule_refs,
            next_seq: 0,
            max_timespan_secs: i64::try_from(options.max_timespan_secs).unwrap_or(i64::MAX),
            max_events_per_group: event_count_max.saturating_add(1),
            event_count_max,
        })
    }

    /// Process one event's detections, buffering `alerts` before the
    /// correlation engine runs so the firing can resolve its own event.
    /// Returns the correlation alerts emitted by this event.
    pub(crate) fn process_event(
        &mut self,
        event: &sigmacatch_core::types::Event,
        detections: Vec<EvaluationResult>,
        timestamp_secs: i64,
        alerts: &[Alert],
    ) -> Vec<Alert> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        let indexed = IndexedEvent::with_id(&event.event_json, Some(seq));
        let mut buffered: HashSet<Uuid> = HashSet::new();
        for alert in alerts {
            if self.referenced_rule_ids.contains(&alert.rule_id) && buffered.insert(alert.rule_id) {
                let buckets = self.buckets_for(&indexed, alert.rule_id);
                self.push_buffer(seq, timestamp_secs, alert.clone(), &buckets);
            }
        }

        let results = self
            .engine
            .process_with_detections(&indexed, detections, timestamp_secs);
        let emitted = self.collect_alerts(results);
        self.evict(timestamp_secs);
        emitted
    }

    /// Advance the correlation event-time clock to `to_secs`, firing any
    /// pending absence deadline. Returns the correlation alerts emitted.
    pub(crate) fn advance_clock(&mut self, to_secs: i64) -> Vec<Alert> {
        let results = self.engine.advance_clock(None, to_secs);
        let emitted = self.collect_alerts(results);
        self.evict(to_secs);
        emitted
    }

    /// Mark a correlation as captured: its later firings are ignored and the
    /// base rules no longer locked by another uncaptured correlation are
    /// released.
    pub(crate) fn mark_captured(&mut self, id: &Uuid) {
        if !self.captured.insert(*id) {
            return;
        }
        self.referenced_rule_ids = self
            .loaded
            .iter()
            .filter(|c| !self.captured.contains(&c.id))
            .flat_map(|c| c.base_rule_ids.iter().copied())
            .collect();
        // A captured correlation's later firings are ignored: its buckets
        // keep nothing.
        let stale: Vec<BucketKey> = self
            .order
            .keys()
            .filter(|key| key.correlation_id == *id)
            .cloned()
            .collect();
        for key in stale {
            if let Some(queue) = self.order.remove(&key) {
                for (seq, _) in queue {
                    self.release(seq, &key.rule_id);
                }
            }
        }
    }

    /// True when `id` is a base rule of an uncaptured correlation and must not
    /// be retired from the detection engine yet.
    pub(crate) fn is_locked_rule(&self, id: &Uuid) -> bool {
        self.referenced_rule_ids.contains(id)
    }

    /// All base rules locked by uncaptured correlations.
    pub(crate) fn locked_rule_ids(&self) -> HashSet<Uuid> {
        self.referenced_rule_ids.clone()
    }

    /// The retention buckets an alert of `rule_id` matched by `event` belongs
    /// to: one per uncaptured correlation referencing the rule, keyed by the
    /// group key rsigma computes for the event. A correlation whose `group-by`
    /// field the event lacks receives no bucket, as rsigma ignores the event.
    fn buckets_for(&self, event: &IndexedEvent<'_>, rule_id: Uuid) -> Vec<(Uuid, GroupKey)> {
        let refs: Vec<&str> = self
            .rule_refs
            .get(&rule_id)
            .map(|refs| refs.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let mut buckets = Vec::new();
        for correlation in &self.loaded {
            if self.captured.contains(&correlation.id)
                || !correlation.base_rule_ids.contains(&rule_id)
            {
                continue;
            }
            if let Some(group_key) = GroupKey::extract(event, &correlation.group_by, &refs) {
                buckets.push((correlation.id, group_key));
            }
        }
        buckets
    }

    fn push_buffer(
        &mut self,
        seq: u64,
        timestamp_secs: i64,
        alert: Alert,
        buckets: &[(Uuid, GroupKey)],
    ) {
        if buckets.is_empty() {
            return;
        }
        let rule_id = alert.rule_id;
        self.buffer.entry(seq).or_default().push(alert);
        let mut overflow = Vec::new();
        for (correlation_id, group_key) in buckets {
            let key = BucketKey {
                correlation_id: *correlation_id,
                rule_id,
                group_key: group_key.clone(),
            };
            let queue = self.order.entry(key.clone()).or_default();
            queue.push_back((seq, timestamp_secs));
            *self.retained.entry((seq, rule_id)).or_insert(0) += 1;
            if queue.len() > self.max_events_per_group {
                overflow.push(key);
            }
        }
        for key in overflow {
            let mut dropped = Vec::new();
            if let Some(queue) = self.order.get_mut(&key) {
                while queue.len() > self.max_events_per_group {
                    if let Some(entry) = queue.pop_front() {
                        dropped.push(entry);
                    }
                }
            }
            for (old_seq, _) in dropped {
                self.release(old_seq, &key.rule_id);
            }
        }
    }

    /// Drop one bucket's hold on event `seq` for `rule_id`; the buffered alert
    /// is removed once no bucket retains it.
    fn release(&mut self, seq: u64, rule_id: &Uuid) {
        let remaining = match self.retained.get_mut(&(seq, *rule_id)) {
            Some(count) => {
                *count = count.saturating_sub(1);
                *count
            }
            None => return,
        };
        if remaining > 0 {
            return;
        }
        self.retained.remove(&(seq, *rule_id));
        self.drop_buffered(seq, rule_id);
    }

    /// Remove `rule_id`'s alert for event `seq`, and the event once no rule
    /// holds it any more.
    fn drop_buffered(&mut self, seq: u64, rule_id: &Uuid) {
        if let Some(alerts) = self.buffer.get_mut(&seq) {
            alerts.retain(|a| a.rule_id != *rule_id);
            if alerts.is_empty() {
                self.buffer.remove(&seq);
            }
        }
    }

    fn evict(&mut self, now: i64) {
        let cutoff = now.saturating_sub(self.max_timespan_secs);
        let mut dropped: Vec<(u64, Uuid)> = Vec::new();
        for (key, queue) in &mut self.order {
            while let Some(&(seq, ts)) = queue.front() {
                if ts < cutoff {
                    queue.pop_front();
                    dropped.push((seq, key.rule_id));
                } else {
                    break;
                }
            }
        }
        self.order.retain(|_, queue| !queue.is_empty());
        for (seq, rule_id) in dropped {
            self.release(seq, &rule_id);
        }
    }

    /// Turn the correlation results of one rsigma call into sigmacatch
    /// alerts. A firing whose contributing events cannot all be resolved from
    /// the buffer is skipped with a warning (never emit an incomplete sample).
    fn collect_alerts(&mut self, results: Vec<EvaluationResult>) -> Vec<Alert> {
        let mut emitted = Vec::new();
        for result in results {
            let Some(body) = result.as_correlation() else {
                continue;
            };
            let id = result
                .header
                .rule_id
                .as_deref()
                .and_then(|id| Uuid::parse_str(id).ok())
                .unwrap_or(Uuid::nil());
            if self.captured.contains(&id) {
                continue;
            }
            if !self.loaded.iter().any(|c| c.id == id) {
                continue;
            }
            let base_rule_ids = self
                .loaded
                .iter()
                .find(|c| c.id == id)
                .map(|c| c.base_rule_ids.clone())
                .unwrap_or_default();
            let contributing = match self.resolve_contributing(body, &base_rule_ids) {
                Some(alerts) => alerts,
                None => {
                    tracing::warn!(
                        "Correlation {:?} fired but its contributing events are no longer in the \
                         buffer — capture refused",
                        result.header.rule_title
                    );
                    continue;
                }
            };
            if contributing.len() > self.event_count_max {
                tracing::warn!(
                    "Correlation {:?} fired over a window of more than {} events \
                     (event_count_max {}) — capture refused, the sample would be truncated",
                    result.header.rule_title,
                    contributing.len(),
                    self.event_count_max
                );
                continue;
            }
            let path = self
                .loaded
                .iter()
                .find(|c| c.id == id)
                .and_then(|c| c.path.clone());
            let (event_json_raw, event_json, event_raw, event_json_raw_all) =
                match contributing.first() {
                    Some(first) => (
                        first.event_json_raw.clone(),
                        first.event_json.clone(),
                        first.event_raw.clone(),
                        first.event_json_raw_all.clone(),
                    ),
                    None => (
                        Arc::new(Value::Null),
                        Arc::new(Value::Null),
                        Arc::new(Vec::new()),
                        None,
                    ),
                };
            emitted.push(Alert {
                rule_id: id,
                rule_title: result.header.rule_title.clone(),
                description: None,
                rule_path: path,
                severity: result
                    .header
                    .level
                    .as_ref()
                    .map(|l| format!("{:?}", l))
                    .unwrap_or_else(|| "unknown".to_string()),
                event_json_raw,
                event_json,
                event_raw,
                event_json_raw_all,
                contributing: Some(contributing),
            });
        }
        emitted
    }

    /// Resolve the `event_refs` of a correlation result to the buffered raw
    /// alerts, in firing order and deduplicated by event. Each event resolves
    /// to the alert of one of this correlation's own base rules.
    fn resolve_contributing(
        &self,
        body: &rsigma_eval::CorrelationBody,
        base_rule_ids: &HashSet<Uuid>,
    ) -> Option<Vec<Alert>> {
        let refs = body.event_refs.as_ref()?;
        let mut seen = HashSet::new();
        let mut alerts = Vec::with_capacity(refs.len());
        for event_ref in refs {
            let seq: u64 = event_ref.id.as_deref()?.parse().ok()?;
            if !seen.insert(seq) {
                continue;
            }
            let alert = self
                .buffer
                .get(&seq)?
                .iter()
                .find(|a| base_rule_ids.contains(&a.rule_id))?;
            alerts.push(alert.clone());
        }
        Some(alerts)
    }
}
