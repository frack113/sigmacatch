// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Loading a Sigma root: rule and correlation files, and why a correlation
//! cannot be captured live.

use super::filter::{generic_network_services, is_generic_network_rule};
use super::{
    CorrelationLoadConfig, DiagnosticSeverity, RulesError, SigmaRule, SigmahqRules, SourceDigests,
    parse_sigma_yaml, source_digest,
};
use crate::rule::discover::find_rules_dirs;
use rayon::prelude::*;
use rsigma_parser::{
    AbsenceKind, CollectionDiagnostic, ConditionOperator, CorrelationCondition, CorrelationRule,
    CorrelationType, FilterRule, SigmaCollection, analyze_absence,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Files parsed per parallel batch: bounds the transient parsed documents held
/// next to the merged rule set.
pub(super) const PARSE_BATCH: usize = 256;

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
        Self::new_from_path_with_options(sigma_path, correlation_config, SourceDigests::Load)
    }

    /// [`Self::new_from_path_with_correlations`], choosing whether each rule
    /// file is hashed at load for [`Self::fingerprint`].
    pub fn new_from_path_with_options(
        sigma_path: &Path,
        correlation_config: CorrelationLoadConfig,
        digests: SourceDigests,
    ) -> Result<Self, RulesError> {
        let dirs = find_rules_dirs(sigma_path)?;
        if dirs.is_empty() {
            return Err(RulesError::NoRulesDirs(sigma_path.to_path_buf()));
        }
        let mut loader = Loader::new(correlation_config, digests);
        loader.load_files(&rule_files(&dirs)?);
        Ok(loader.finish())
    }

    /// Load rules from an explicit list of rule directories, with the
    /// correlation-loading policy applied. Unlike
    /// [`Self::new_from_path_with_correlations`] the directories are taken as
    /// given — no `rules*` discovery, no `rules-compliance` exclusion — so a
    /// third-party layout or the upstream workflow's `--rules-paths` set is
    /// reproduced exactly. Directories holding no rule file are refused with
    /// [`RulesError::NoRulesDirs`].
    pub fn new_from_dirs_with_correlations(
        dirs: &[PathBuf],
        correlation_config: CorrelationLoadConfig,
    ) -> Result<Self, RulesError> {
        Self::new_from_dirs_with_options(dirs, correlation_config, SourceDigests::Load)
    }

    /// [`Self::new_from_dirs_with_correlations`], choosing whether each rule
    /// file is hashed at load for [`Self::fingerprint`].
    pub fn new_from_dirs_with_options(
        dirs: &[PathBuf],
        correlation_config: CorrelationLoadConfig,
        digests: SourceDigests,
    ) -> Result<Self, RulesError> {
        let files = rule_files(dirs)?;
        if files.is_empty() {
            return Err(RulesError::NoRulesDirs(
                dirs.first().cloned().unwrap_or_default(),
            ));
        }
        let mut loader = Loader::new(correlation_config, digests);
        loader.load_files(&files);
        Ok(loader.finish())
    }
}

/// Every `.yml`/`.yaml` rule file under `dirs` except `index.yml`, in walk
/// order: the first file that declares a rule id is the one kept.
fn rule_files(dirs: &[PathBuf]) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for dir in dirs {
        let mut pending = vec![dir.clone()];
        while let Some(current) = pending.pop() {
            if !current.is_dir() {
                continue;
            }
            for entry in std::fs::read_dir(&current)?.flatten() {
                let path = entry.path();
                if path.is_file() {
                    let is_yaml = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|ext| ext == "yml" || ext == "yaml");
                    let is_index = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|name| name == "index.yml");
                    if is_yaml && !is_index {
                        files.push(path);
                    }
                } else if path.is_dir() {
                    pending.push(path);
                }
            }
        }
    }
    Ok(files)
}

/// The rule set being loaded, file by file, with the counts its summary
/// reports.
struct Loader {
    set: SigmahqRules,
    correlation_config: CorrelationLoadConfig,
    digests: SourceDigests,
    seen_ids: HashSet<String>,
    skipped_dupes: u64,
}

/// One rule file with the outcome of reading and parsing it, and the digest of
/// the bytes that were parsed when one is kept.
struct ParsedFile {
    path: PathBuf,
    digest: Option<String>,
    parsed: Result<SigmaCollection, String>,
}

impl Loader {
    fn new(correlation_config: CorrelationLoadConfig, digests: SourceDigests) -> Self {
        Self {
            set: SigmahqRules::default(),
            correlation_config,
            digests,
            seen_ids: HashSet::new(),
            skipped_dupes: 0,
        }
    }

    /// Load every rule file: read and parse them in parallel batches, then
    /// merge the batch in walk order. Only the parsing is parallel, so the
    /// first file declaring a rule id is still the one kept and the diagnostics
    /// keep their deterministic order. An unreadable file is skipped silently,
    /// an unparsable one is counted and warned about.
    fn load_files(&mut self, files: &[PathBuf]) {
        let load_digests = self.digests == SourceDigests::Load;
        for batch in files.chunks(PARSE_BATCH) {
            let parsed: Vec<Option<ParsedFile>> = batch
                .par_iter()
                .map(|path| {
                    let content = std::fs::read_to_string(path).ok()?;
                    Some(ParsedFile {
                        path: path.clone(),
                        // Taken from the same bytes that are parsed, so the
                        // fingerprint keys exactly the compiled content.
                        digest: load_digests.then(|| source_digest(&content)),
                        parsed: parse_sigma_yaml(&content).map_err(|err| err.to_string()),
                    })
                })
                .collect();
            for file in parsed.into_iter().flatten() {
                self.merge_file(file);
            }
        }
    }

    /// Merge one parsed rule file into the set: diagnostics, correlation
    /// policy, dedup and rule insertion. The sequential half of loading.
    fn merge_file(&mut self, file: ParsedFile) {
        let ParsedFile {
            path,
            digest,
            parsed,
        } = file;
        let parsed = match parsed {
            Ok(parsed) => parsed,
            Err(err) => {
                self.set.stats.rules_parse_failed += 1;
                tracing::warn!(
                    "Failed to parse Sigma rule at {path:?}, \
                     its rules will not be detected: {err}"
                );
                return;
            }
        };
        self.report_diagnostics(&parsed.diagnostics, &path);
        let kept = self.keep_correlations(&parsed.correlations, &path);
        self.mark_internal_base_rules(&kept, &parsed.rules);
        self.add_correlations(kept, &parsed.rules, &path);
        self.drop_filters(&parsed.filters, &path);
        for rule in parsed.rules {
            self.add_rule(rule, &path, digest.as_deref());
        }
    }

    /// A semantically invalid document is reported through `diagnostics` and
    /// still dropped from `rules`, so a partial parse is only visible here.
    /// Warnings mean the document was kept with an invalid value ignored.
    fn report_diagnostics(&mut self, diagnostics: &[CollectionDiagnostic], path: &Path) {
        for diag in diagnostics {
            match diag.severity {
                DiagnosticSeverity::Error => {
                    self.set.stats.rules_parse_failed += 1;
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
    }

    /// The capturable correlations of a file. Every one is dropped with a
    /// counter when capture is disabled; otherwise each skip reason is
    /// counted and warned about.
    fn keep_correlations(
        &mut self,
        correlations: &[CorrelationRule],
        path: &Path,
    ) -> Vec<CorrelationRule> {
        let stats = &mut self.set.stats;
        let mut kept = Vec::new();
        for correlation in correlations {
            if !self.correlation_config.enabled {
                stats.correlation_rules_dropped += 1;
                tracing::warn!(
                    "Correlation rule {:?} at {path:?} dropped — \
                     correlation capture is disabled \
                     (regression.correlation: false)",
                    correlation.title
                );
                continue;
            }
            match classify_correlation(correlation, &self.correlation_config) {
                Ok(()) => {
                    stats.correlations_loaded += 1;
                    kept.push(correlation.clone());
                }
                Err(CorrelationSkip::MissingId) => {
                    stats.correlation_rules_skipped_unsupported += 1;
                    tracing::warn!(
                        "Correlation rule {:?} at {path:?} \
                         skipped — it has no valid UUID `id`, so \
                         its capture cannot be keyed or retired",
                        correlation.title
                    );
                }
                Err(CorrelationSkip::Deadman) => {
                    stats.correlation_rules_skipped_deadman += 1;
                    tracing::warn!(
                        "Correlation rule {:?} at {path:?} \
                         skipped — deadman correlations are \
                         not captured (a sample would be empty)",
                        correlation.title
                    );
                }
                Err(CorrelationSkip::Timespan(_, max)) => {
                    stats.correlation_rules_skipped_timespan += 1;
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
                    stats.correlation_rules_skipped_event_count += 1;
                    tracing::warn!(
                        "Correlation rule {:?} at {path:?} \
                         skipped — needs {required} events, more \
                         than regression.event_count_max ({max})",
                        correlation.title
                    );
                }
                Err(CorrelationSkip::Unsupported(why)) => {
                    stats.correlation_rules_skipped_unsupported += 1;
                    tracing::warn!(
                        "Correlation rule {:?} at {path:?} \
                         skipped — absence condition cannot be \
                         captured: {why}",
                        correlation.title
                    );
                }
            }
        }
        kept
    }

    /// Base rules of a kept correlation that live in the same file are
    /// internal: they feed the correlation but never produce regression data
    /// of their own.
    fn mark_internal_base_rules(&mut self, kept: &[CorrelationRule], rules: &[SigmaRule]) {
        if kept.is_empty() {
            return;
        }
        let refs = referenced_rules(kept);
        for rule in rules {
            if is_referenced(rule, &refs)
                && let Some(uuid) = rule.id.as_deref().and_then(|id| Uuid::parse_str(id).ok())
                && self.set.internal_rule_ids.insert(uuid)
            {
                self.set.stats.internal_base_rules += 1;
            }
        }
    }

    /// Add the kept correlations of a file, flagging the ones that share
    /// their directory with another entry: another kept correlation or a
    /// rule none of them references.
    fn add_correlations(&mut self, kept: Vec<CorrelationRule>, rules: &[SigmaRule], path: &Path) {
        let refs = referenced_rules(&kept);
        let standalone_rules = rules
            .iter()
            .filter(|rule| !is_referenced(rule, &refs))
            .count();
        let shared_file = kept.len() + standalone_rules > 1;
        for correlation in kept {
            if let Some(uuid) = correlation
                .id
                .as_deref()
                .and_then(|id| Uuid::parse_str(id).ok())
            {
                if shared_file {
                    self.set.shared_file_correlations.insert(uuid);
                }
                self.set.correlation_paths.insert(uuid, path.to_path_buf());
            }
            self.set.correlations.push(correlation);
        }
    }

    /// Filter documents are parsed but not applied by sigmacatch yet: count
    /// and warn so the loss is never silent.
    fn drop_filters(&mut self, filters: &[FilterRule], path: &Path) {
        for filter in filters {
            self.set.stats.filter_rules_dropped += 1;
            tracing::warn!(
                "Filter rule {:?} at {path:?} dropped — \
                 sigmacatch does not apply global filter \
                 documents yet; the rules it targets evaluate \
                 without it",
                filter.title
            );
        }
    }

    /// Add one rule, unless an earlier file already declared its id.
    fn add_rule(&mut self, rule: SigmaRule, path: &Path, digest: Option<&str>) {
        if let Some(timeframe) = &rule.detection.timeframe {
            self.set.stats.rules_timeframe_ignored += 1;
            tracing::warn!(
                "Rule {:?} declares \
                 `detection.timeframe: {timeframe}`, \
                 which sigmacatch ignores — it matches \
                 single events instead of aggregating \
                 over the window",
                rule.title
            );
        }
        if is_generic_network_rule(&rule) && generic_network_services(&rule).is_empty() {
            self.set.stats.network_rules_out_of_scope += 1;
            tracing::warn!(
                "Rule {:?} at {path:?} uses the generic \
                 `category: network` logsource with service {:?} — \
                 sigmacatch routes only `connection` and `dns` \
                 (a rule with no service covers both) to collected \
                 network telemetry, so the rule will never \
                 match",
                rule.title,
                rule.logsource.service
            );
        }
        let id = rule
            .id
            .clone()
            .unwrap_or_else(|| format!("no-id-{}", path.display()));
        if self.seen_ids.insert(id.clone()) {
            if let Ok(uuid) = Uuid::parse_str(&id) {
                self.set.rule_paths.insert(uuid, path.to_path_buf());
            }
            if let Some(digest) = digest {
                self.set.source_digests.insert(id, digest.to_string());
            }
            self.set.rules.push(rule);
        } else {
            self.skipped_dupes += 1;
            tracing::debug!("Skipping duplicate rule id={id} from {path:?}");
        }
    }

    /// Final counts, and one summary warning per kind of loss.
    fn finish(self) -> SigmahqRules {
        let Self {
            mut set,
            skipped_dupes,
            ..
        } = self;
        set.stats.rules_loaded = set.rules.len() as u64;
        set.stats.rules_total_candidate = set.rules.len() as u64;
        let stats = &set.stats;
        if skipped_dupes > 0 {
            tracing::warn!("{skipped_dupes} duplicate rules skipped");
        }
        let out_of_scope_network = stats.network_rules_out_of_scope;
        if out_of_scope_network > 0 {
            tracing::warn!(
                "{out_of_scope_network} rule(s) use the generic `category: network` logsource \
                 with a service outside the taxonomy — sigmacatch routes only `connection` and \
                 `dns` (a rule with no service covers both) to collected network telemetry"
            );
        }
        let dropped_correlations = stats.correlation_rules_dropped;
        if dropped_correlations > 0 {
            tracing::warn!(
                "{dropped_correlations} correlation rule(s) dropped — correlation capture is \
                 disabled (regression.correlation: false)"
            );
        }
        let skipped_deadman = stats.correlation_rules_skipped_deadman;
        let skipped_timespan = stats.correlation_rules_skipped_timespan;
        let skipped_event_count = stats.correlation_rules_skipped_event_count;
        let skipped_unsupported = stats.correlation_rules_skipped_unsupported;
        let skipped_correlations =
            skipped_deadman + skipped_timespan + skipped_event_count + skipped_unsupported;
        if skipped_correlations > 0 {
            tracing::warn!(
                "{skipped_correlations} correlation rule(s) skipped — {skipped_deadman} deadman, \
                 {skipped_timespan} over correlation_max_timespan, {skipped_event_count} over \
                 event_count_max, {skipped_unsupported} unsupported (absence shape or no id)"
            );
        }
        let dropped_filters = stats.filter_rules_dropped;
        if dropped_filters > 0 {
            tracing::warn!(
                "{dropped_filters} filter rule(s) dropped — sigmacatch does not apply global \
                 filter documents yet"
            );
        }
        let skipped_parse_errors = stats.rules_parse_failed;
        if skipped_parse_errors > 0 {
            tracing::error!(
                "{skipped_parse_errors} rule file(s) failed to parse and were skipped — \
                 their rules are not being detected"
            );
        }
        set
    }
}

/// The rule ids and names the `correlations` reference.
fn referenced_rules(correlations: &[CorrelationRule]) -> HashSet<&str> {
    correlations
        .iter()
        .flat_map(|c| c.rules.iter().map(String::as_str))
        .collect()
}

/// Whether `refs` names `rule`, by id or by name.
fn is_referenced(rule: &SigmaRule, refs: &HashSet<&str>) -> bool {
    rule.id.as_deref().is_some_and(|id| refs.contains(id))
        || rule.name.as_deref().is_some_and(|name| refs.contains(name))
}
