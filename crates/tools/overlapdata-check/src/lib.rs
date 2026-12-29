// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Cross-platform overlap validation tool.
//!
//! Given a proposed Sigma rule — and optionally its regression data — replays
//! the samples against the loaded rule corpus and reports which other rules
//! also match. The output is evidence, never a verdict: every hit carries the
//! rule id, title, level, logsource, coverage (events matched / events
//! replayed), and the fields that fired when the event replay recorded them
//! (raw-JSON pipeline replays carry counts only), so a person decides whether
//! an overlap is a duplicate or an intended one.
//!
//! Two axes run in one invocation:
//!
//! - **rule sample against corpus**: when `--regression-data` names the
//!   proposed rule's entry, its events are replayed against the corpus rules,
//!   prefiltered by a `(logsource, field, value)` index;
//! - **rule against corpus samples**: the proposed rule is replayed against
//!   every existing `regression_data` entry of the corpus — the only axis when
//!   the proposed rule carries no sample yet.
//!
//! The tool is read-only: it reports every hit, it never rewrites a rule or a
//! sample.
//!
//! # Example
//!
//! ```bash
//! # Rule with its regression data: sample replayed against the corpus
//! # and the rule replayed against the corpus samples
//! overlapdata-check --rule new_rule.yml \
//!     --regression-data sigma/regression_data/rules/windows/.../entry
//!
//! # Rule only, JSON payload for tooling
//! overlapdata-check --rule new_rule.yml --corpus ./sigma --format json
//! ```

mod args;
mod explain;
mod index;
mod report;
mod sample;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, bail};
use rayon::prelude::*;
use rsigma_parser::SigmaRule;
use sigma_regression::InfoYml;
use sigmacatch_core::config::Config;
use sigmacatch_core::rule::{RuleProvider, SigmahqRules, parse_sigma_yaml};
use sigmacatch_core::types::Event;
use sigmacatch_detection::{DetectionEngine, NamedYaml, count_raw_json_matches};
use uuid::Uuid;

use crate::args::{Format, Options, Parsed, Target};
use crate::explain::Evidence;
use crate::index::CandidateIndex;
use crate::report::{EntryReport, Hit, LogsourceSummary, Report, RuleInfo, display_path};
use crate::sample::{RawDocuments, load_entry};

/// Tool name recorded in the JSON payload.
const TOOL: &str = "overlapdata-check";

/// A compiled-rule corpus handed to the detection engine.
struct RuleSet {
    rules: Vec<SigmaRule>,
    rule_paths: HashMap<Uuid, PathBuf>,
    fingerprint: String,
}

impl RuleSet {
    fn new(rules: Vec<SigmaRule>, rule_paths: HashMap<Uuid, PathBuf>) -> Self {
        let mut ids: Vec<String> = rules.iter().filter_map(|rule| rule.id.clone()).collect();
        ids.sort();
        let fingerprint = format!("{TOOL}:{}:{}", rules.len(), ids.join(","));
        Self {
            rules,
            rule_paths,
            fingerprint,
        }
    }
}

impl RuleProvider for RuleSet {
    fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    fn len(&self) -> usize {
        self.rules.len()
    }

    fn rules(&self) -> &[SigmaRule] {
        &self.rules
    }

    fn rule_paths(&self) -> &HashMap<Uuid, PathBuf> {
        &self.rule_paths
    }
}

/// Hit counts and evidence accumulated over every replay part of one entry.
#[derive(Default)]
struct Tally {
    counts: BTreeMap<Uuid, usize>,
    evidence: HashMap<Uuid, Evidence>,
}

impl Tally {
    fn add_counts(&mut self, counts: impl IntoIterator<Item = (Uuid, usize)>) {
        for (rule_id, count) in counts {
            if count > 0 {
                *self.counts.entry(rule_id).or_default() += count;
            }
        }
    }

    fn add_evidence(&mut self, rule_id: Uuid, evidence: Evidence) {
        if !evidence.matched_fields.is_empty() || !evidence.selections.is_empty() {
            self.evidence.entry(rule_id).or_insert(evidence);
        }
    }

    fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    /// Attach metadata and roles, sort the rows, and turn them into report
    /// hits over `events_len` replayed events. `other_role` labels every rule
    /// that is not one of `under_test_ids` (`overlap` or `match`).
    fn into_hits(
        self,
        metas: &HashMap<Uuid, RuleInfo>,
        under_test_ids: &[Uuid],
        events_len: usize,
        other_role: &'static str,
    ) -> Vec<Hit> {
        let mut hits: Vec<Hit> = self
            .counts
            .into_iter()
            .map(|(rule_id, count)| {
                let role = if under_test_ids.contains(&rule_id) {
                    "under_test"
                } else {
                    other_role
                };
                Hit {
                    rule: rule_or_unknown(metas, rule_id),
                    role,
                    hits: count,
                    events: events_len,
                    coverage: format!("{count}/{events_len}"),
                    evidence: self.evidence.get(&rule_id).cloned().unwrap_or_default(),
                }
            })
            .collect();
        sort_hits(&mut hits);
        hits
    }
}

/// Run the checker on `args` (the process argv, program name first).
///
/// Prints the report and returns the process exit code: 0 when the run
/// completes (or after `--help` / `--version`), 2 on a usage error; errors
/// loading the inputs are returned as `Err` and the binary exits 1 on them.
pub fn run(args: Vec<String>) -> anyhow::Result<ExitCode> {
    let options = match args::parse(&args) {
        Parsed::Run(options) => options,
        Parsed::Exit(code) => return Ok(code),
    };
    let report = analyze(&options)?;
    match options.format {
        Format::Json => {
            let payload =
                serde_json::to_string_pretty(&report).context("cannot serialize the report")?;
            println!("{payload}");
        }
        Format::Markdown => println!("{}", report::markdown(&report)),
    }
    Ok(ExitCode::SUCCESS)
}

fn analyze(options: &Options) -> anyhow::Result<Report> {
    let corpus = &options.corpus;
    if !corpus.is_dir() {
        bail!("corpus root is not a directory: {}", corpus.display());
    }
    let corpus_rules = SigmahqRules::new_from_path(corpus)
        .with_context(|| format!("cannot load the rule corpus from {}", corpus.display()))?;
    let mut warnings: Vec<String> = Vec::new();
    let parse_failed = corpus_rules.stats().rules_parse_failed;
    if parse_failed > 0 {
        warnings.push(format!(
            "{parse_failed} corpus rule file(s) failed to parse and were skipped"
        ));
    }
    let placeholders = load_placeholders(corpus, &mut warnings)?;

    let (proposed_rules, under_test_ids, proposed_path) = match &options.target {
        Target::RuleFile(path) => {
            let (rules, ids) = load_proposed_rule(path)?;
            (rules, ids, path.clone())
        }
        Target::RuleId(id) => {
            let path = corpus_rules
                .get_rule_path(id)
                .ok_or_else(|| anyhow::anyhow!("rule id {id} is not in the loaded corpus"))?
                .to_path_buf();
            let (rules, ids) = load_proposed_rule(&path)?;
            if !ids.contains(id) {
                bail!("rule file {} does not declare id {id}", path.display());
            }
            (rules, ids, path)
        }
        Target::AllEntries => (Vec::new(), Vec::new(), PathBuf::new()),
    };
    let all_entries = matches!(options.target, Target::AllEntries);
    let under_test_set: HashSet<Uuid> = under_test_ids.iter().copied().collect();

    // Metadata and paths of the reportable corpus rules. A rule without a
    // UUID id cannot be attributed to a report row, so it is left out of both
    // the index and the compiled candidates; a corpus rule carrying an
    // under-test id is the proposed rule itself (a working copy), so the
    // proposed file replaces it.
    let mut metas: HashMap<Uuid, RuleInfo> = HashMap::new();
    let mut corpus_paths: HashMap<Uuid, PathBuf> = HashMap::new();
    let mut reportable: Vec<SigmaRule> = Vec::new();
    let mut idless = 0usize;
    for rule in corpus_rules.rules() {
        let Some(id) = rule.id.as_deref().and_then(|raw| Uuid::parse_str(raw).ok()) else {
            idless += 1;
            continue;
        };
        if under_test_set.contains(&id) {
            continue;
        }
        reportable.push(rule.clone());
        let path = corpus_rules.get_rule_path(&id);
        if let Some(path) = path {
            corpus_paths.insert(id, path.to_path_buf());
        }
        metas.insert(id, rule_info(rule, path));
    }
    if idless > 0 {
        warnings.push(format!(
            "{idless} corpus rule(s) without a UUID id cannot be reported and are skipped"
        ));
    }
    for (rule, id) in proposed_rules.iter().zip(&under_test_ids) {
        metas.insert(*id, rule_info(rule, Some(&proposed_path)));
    }

    let index = CandidateIndex::new(&reportable);

    let mut entries: Vec<EntryReport> = Vec::new();
    let pr_info_path = match (&options.regression_data, all_entries) {
        (_, true) => None,
        (Some(raw), false) => {
            let info_path = if raw.is_dir() {
                raw.join("info.yml")
            } else {
                raw.clone()
            };
            if !info_path.is_file() {
                bail!("regression data entry not found: {}", info_path.display());
            }
            let info = InfoYml::load(&info_path)
                .with_context(|| format!("cannot load {}", info_path.display()))?;
            let entry = pr_sample_overlap(
                &info_path,
                &info,
                &reportable,
                &index,
                &proposed_rules,
                &under_test_ids,
                &metas,
                &corpus_paths,
                &proposed_path,
                &placeholders,
                options.max_events,
                &mut warnings,
            )?;
            entries.push(entry);
            Some(info_path)
        }
        (None, false) => None,
    };

    if all_entries {
        let (matrix_entries, matrix_warnings) = all_entries_overlaps(
            corpus,
            &reportable,
            &corpus_paths,
            &metas,
            &placeholders,
            options.max_events,
        )?;
        warnings.extend(matrix_warnings);
        entries.extend(matrix_entries);
    } else {
        // Axis 2 runs whether or not the rule carries its own sample.
        let (corpus_entries, corpus_warnings) = corpus_sample_overlaps(
            corpus,
            pr_info_path.as_deref(),
            &proposed_rules,
            &under_test_ids,
            &metas,
            &proposed_path,
            &placeholders,
            options.max_events,
        )?;
        warnings.extend(corpus_warnings);
        entries.extend(corpus_entries);
    }

    let under_test = if all_entries {
        Vec::new()
    } else {
        proposed_rules
            .iter()
            .map(|rule| rule_info(rule, Some(&proposed_path)))
            .collect()
    };
    Ok(Report {
        tool: TOOL,
        version: args::VERSION,
        mode: if all_entries {
            "all_entries"
        } else {
            "overlap"
        },
        under_test,
        corpus: display_path(&options.corpus),
        corpus_rules: reportable.len(),
        max_events: options.max_events,
        entries,
        warnings,
    })
}

/// `--all-entries`: replay every corpus regression sample against the whole
/// corpus and list the rules that match each entry.
fn all_entries_overlaps(
    corpus: &Path,
    corpus_rules: &[SigmaRule],
    corpus_paths: &HashMap<Uuid, PathBuf>,
    metas: &HashMap<Uuid, RuleInfo>,
    placeholders: &BTreeMap<String, Vec<String>>,
    max_events: usize,
) -> anyhow::Result<(Vec<EntryReport>, Vec<String>)> {
    let provider = RuleSet::new(corpus_rules.to_vec(), corpus_paths.clone());
    let (engine, failed) = DetectionEngine::new_lenient_with_placeholders(&provider, placeholders)
        .context("cannot build the detection engine")?;
    let mut warnings = Vec::new();
    if !failed.is_empty() {
        warnings.push(format!(
            "{} corpus rule(s) failed to compile and were not evaluated",
            failed.len()
        ));
    }
    if !engine.skipped_rules().is_empty() {
        warnings.push(format!(
            "{} corpus rule(s) were skipped (unresolved |expand placeholder) and were not \
             evaluated",
            engine.skipped_rules().len()
        ));
    }

    let regression_dir = corpus.join("regression_data");
    if !regression_dir.is_dir() {
        warnings.push(format!(
            "no regression_data directory under {}: nothing to scan",
            display_path(corpus)
        ));
        return Ok((Vec::new(), warnings));
    }
    let entries = sigmacatch_core::regression::list_all(&regression_dir);

    let results: Vec<Result<EntryReport, String>> = entries
        .par_iter()
        .map(|info_path| {
            let info = InfoYml::load(info_path)
                .map_err(|e| format!("{}: invalid info.yml — {e}", display_path(info_path)))?;
            let sample = load_entry(info_path, &info, max_events)
                .map_err(|e| format!("{}: {e}", display_path(info_path)))?;
            let total_events = sample.total_events;
            let replayed_events =
                sample.events.len() + sample.raw.as_ref().map_or(0, |raw| raw.len());

            let mut tally = Tally::default();
            if !sample.events.is_empty() {
                replay_events(&engine, &sample.events, &mut tally);
            }
            if let Some(raw) = &sample.raw {
                replay_raw(corpus_rules, raw, &display_path(info_path), &mut tally)?;
            }
            // The rules the entry itself names stay marked as under_test, so
            // the report separates the intended rule from extra matches.
            let own: Vec<Uuid> = info.rules.iter().map(|rule| rule.id).collect();
            let hits = tally.into_hits(metas, &own, replayed_events, "match");
            Ok(EntryReport {
                direction: "corpus_entry",
                regression_data: entry_label(info_path),
                total_events,
                replayed_events,
                hits,
            })
        })
        .collect();

    let mut reports = Vec::new();
    for result in results {
        match result {
            Ok(entry) => reports.push(entry),
            Err(warning) => warnings.push(warning),
        }
    }
    Ok((reports, warnings))
}

/// Load the `placeholders:` block of a corpus `config.yaml`, when present.
fn load_placeholders(
    corpus: &Path,
    warnings: &mut Vec<String>,
) -> anyhow::Result<BTreeMap<String, Vec<String>>> {
    let config_path = corpus.join("config.yaml");
    if !config_path.is_file() {
        return Ok(BTreeMap::new());
    }
    let placeholders = Config::load_placeholders(&config_path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", config_path.display()))?;
    let placeholders = placeholders.into_inner();
    if !placeholders.is_empty() {
        warnings.push(format!(
            "{} placeholder variable(s) from {}",
            placeholders.len(),
            display_path(&config_path)
        ));
    }
    Ok(placeholders)
}

/// Parse the proposed rule file; every rule document must carry a UUID id.
fn load_proposed_rule(path: &Path) -> anyhow::Result<(Vec<SigmaRule>, Vec<Uuid>)> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read rule file {}", path.display()))?;
    let parsed = parse_sigma_yaml(&content)
        .with_context(|| format!("cannot parse rule file {}", path.display()))?;
    if parsed.rules.is_empty() {
        bail!("no rule document in {}", path.display());
    }
    let mut ids = Vec::with_capacity(parsed.rules.len());
    for rule in &parsed.rules {
        let Some(raw_id) = rule.id.as_deref() else {
            bail!("rule {:?} in {} has no id", rule.title, path.display());
        };
        let id = Uuid::parse_str(raw_id).with_context(|| {
            format!(
                "rule {:?} in {} has an invalid id {raw_id:?}",
                rule.title,
                path.display()
            )
        })?;
        ids.push(id);
    }
    Ok((parsed.rules, ids))
}

/// Metadata of a parsed rule for the report.
fn rule_info(rule: &SigmaRule, path: Option<&Path>) -> RuleInfo {
    RuleInfo {
        id: rule
            .id
            .as_deref()
            .and_then(|raw| Uuid::parse_str(raw).ok())
            .unwrap_or(Uuid::nil()),
        title: rule.title.clone(),
        level: rule.level.as_ref().map(|level| level.as_str().to_string()),
        logsource: LogsourceSummary {
            category: rule.logsource.category.clone(),
            product: rule.logsource.product.clone(),
            service: rule.logsource.service.clone(),
        },
        path: path.map(display_path),
    }
}

/// The regression entry directory a report row names.
fn entry_label(info_path: &Path) -> String {
    display_path(info_path.parent().unwrap_or(info_path))
}

/// Replay `events` through `engine`, tallying hit counts and the evidence of
/// each rule's first matching event.
fn replay_events(engine: &DetectionEngine, events: &[Event], tally: &mut Tally) {
    let alerts = engine.evaluate(events);
    let mut first_event: HashMap<Uuid, usize> = HashMap::new();
    for alert in &alerts {
        *tally.counts.entry(alert.rule_id).or_default() += 1;
        first_event.entry(alert.rule_id).or_insert_with(|| {
            events
                .iter()
                .position(|event| Arc::ptr_eq(&event.event_json, &alert.event_json))
                .unwrap_or(0)
        });
    }
    for (rule_id, idx) in first_event {
        if let Some(event) = events.get(idx)
            && let Some(explanation) = engine.explain_rule(&rule_id, event)
        {
            tally.add_evidence(rule_id, explain::from_explanation(&explanation));
        }
    }
}

/// Replay raw JSON documents with declared pipelines/filters and tally the
/// per-rule counts (no per-event explanation is available on this path).
fn replay_raw(
    rules: &[SigmaRule],
    raw: &RawDocuments,
    label: &str,
    tally: &mut Tally,
) -> Result<(), String> {
    for group in &raw.groups {
        let pipelines: Vec<NamedYaml<'_>> = group
            .transforms
            .pipelines
            .iter()
            .map(|(label, yaml)| NamedYaml { label, yaml })
            .collect();
        let filters: Vec<NamedYaml<'_>> = group
            .transforms
            .filters
            .iter()
            .map(|(label, yaml)| NamedYaml { label, yaml })
            .collect();
        let counts = count_raw_json_matches(rules.to_vec(), &pipelines, &filters, &group.documents)
            .map_err(|e| format!("{label}: {e}"))?;
        tally.add_counts(counts);
    }
    Ok(())
}

/// Axis 1: replay the proposed rule's own sample against the corpus rules.
#[allow(clippy::too_many_arguments)]
fn pr_sample_overlap(
    info_path: &Path,
    info: &InfoYml,
    corpus_rules: &[SigmaRule],
    index: &CandidateIndex,
    proposed_rules: &[SigmaRule],
    under_test_ids: &[Uuid],
    metas: &HashMap<Uuid, RuleInfo>,
    corpus_paths: &HashMap<Uuid, PathBuf>,
    proposed_path: &Path,
    placeholders: &BTreeMap<String, Vec<String>>,
    max_events: usize,
    warnings: &mut Vec<String>,
) -> anyhow::Result<EntryReport> {
    let sample = load_entry(info_path, info, max_events)
        .map_err(|e| anyhow::anyhow!("{}: {e}", info_path.display()))?;
    let total_events = sample.total_events;
    let regression_data = entry_label(info_path);
    let replayed_events = sample.events.len() + sample.raw.as_ref().map_or(0, |raw| raw.len());

    let mut tally = Tally::default();
    if !sample.events.is_empty() {
        // Candidate prefilter over the sample's events: only rules the index
        // cannot exclude are compiled and evaluated.
        let mut candidate_indices: BTreeSet<usize> = BTreeSet::new();
        for event in &sample.events {
            candidate_indices.extend(index.candidates(&event.event_json));
        }
        let mut rules: Vec<SigmaRule> = Vec::new();
        let mut paths: HashMap<Uuid, PathBuf> = HashMap::new();
        for idx in candidate_indices {
            let rule = &corpus_rules[idx];
            rules.push(rule.clone());
            if let Some(id) = rule.id.as_deref().and_then(|raw| Uuid::parse_str(raw).ok())
                && let Some(path) = corpus_paths.get(&id)
            {
                paths.insert(id, path.clone());
            }
        }
        for (rule, id) in proposed_rules.iter().zip(under_test_ids) {
            rules.push(rule.clone());
            paths.insert(*id, proposed_path.to_path_buf());
        }
        let provider = RuleSet::new(rules, paths);
        let (engine, failed) =
            DetectionEngine::new_lenient_with_placeholders(&provider, placeholders)
                .context("cannot build the detection engine")?;
        if !failed.is_empty() {
            warnings.push(format!(
                "{} candidate rule(s) failed to compile and were not evaluated",
                failed.len()
            ));
        }
        // A skipped rule under test is an error, not a corpus candidate
        // warning: tell it apart by its source path.
        if let Some(rule) = engine
            .skipped_rules()
            .iter()
            .find(|rule| rule.path.as_deref() == Some(proposed_path))
        {
            bail!(
                "the rule under test was skipped (unresolved |expand placeholder): {}",
                rule.title
            );
        }
        if !engine.skipped_rules().is_empty() {
            warnings.push(format!(
                "{} candidate rule(s) were skipped (unresolved |expand placeholder) and were \
                 not evaluated",
                engine.skipped_rules().len()
            ));
        }
        replay_events(&engine, &sample.events, &mut tally);
    }
    if let Some(raw) = &sample.raw {
        // Raw-JSON replay compiles rules with the declared pipelines and
        // filters; the field names are the pipeline's, so the corpus index
        // cannot prune candidates here.
        let mut rules: Vec<SigmaRule> = corpus_rules.to_vec();
        rules.extend(proposed_rules.iter().cloned());
        replay_raw(&rules, raw, &display_path(info_path), &mut tally)
            .map_err(anyhow::Error::msg)?;
    }
    let hits = tally.into_hits(metas, under_test_ids, replayed_events, "overlap");

    if !hits.iter().any(|hit| hit.role == "under_test") {
        warnings.push(format!(
            "the rule under test matched none of the events in {}",
            regression_data
        ));
    }

    Ok(EntryReport {
        direction: "pr_sample",
        regression_data,
        total_events,
        replayed_events,
        hits,
    })
}

/// Axis 2: replay the proposed rule against every corpus regression sample.
#[allow(clippy::too_many_arguments)]
fn corpus_sample_overlaps(
    corpus: &Path,
    pr_info_path: Option<&Path>,
    proposed_rules: &[SigmaRule],
    under_test_ids: &[Uuid],
    metas: &HashMap<Uuid, RuleInfo>,
    proposed_path: &Path,
    placeholders: &BTreeMap<String, Vec<String>>,
    max_events: usize,
) -> anyhow::Result<(Vec<EntryReport>, Vec<String>)> {
    let mut paths: HashMap<Uuid, PathBuf> = HashMap::new();
    for id in under_test_ids {
        paths.insert(*id, proposed_path.to_path_buf());
    }
    let provider = RuleSet::new(proposed_rules.to_vec(), paths);
    let (engine, failed) = DetectionEngine::new_lenient_with_placeholders(&provider, placeholders)
        .context("cannot build the detection engine")?;
    if !failed.is_empty() {
        bail!(
            "the rule under test failed to compile ({} failure(s))",
            failed.len()
        );
    }
    if let Some(rule) = engine.skipped_rules().first() {
        bail!(
            "the rule under test was skipped (unresolved |expand placeholder): {}",
            rule.title
        );
    }

    let regression_dir = corpus.join("regression_data");
    if !regression_dir.is_dir() {
        return Ok((
            Vec::new(),
            vec![format!(
                "no regression_data directory under {}: axis 2 skipped",
                display_path(corpus)
            )],
        ));
    }
    let entries = sigmacatch_core::regression::list_all(&regression_dir);
    let pr_canonical =
        pr_info_path.map(|path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));
    let under_test_set: HashSet<Uuid> = under_test_ids.iter().copied().collect();

    let results: Vec<Result<Option<EntryReport>, String>> = entries
        .par_iter()
        .map(|info_path| {
            if let Some(pr) = &pr_canonical {
                let canonical =
                    std::fs::canonicalize(info_path).unwrap_or_else(|_| info_path.clone());
                if &canonical == pr {
                    return Ok(None);
                }
            }
            let info = InfoYml::load(info_path)
                .map_err(|e| format!("{}: invalid info.yml — {e}", display_path(info_path)))?;
            // An entry naming the rule under test is that rule's own sample.
            if info
                .rules
                .iter()
                .any(|rule| under_test_set.contains(&rule.id))
            {
                return Ok(None);
            }
            let sample = load_entry(info_path, &info, max_events)
                .map_err(|e| format!("{}: {e}", display_path(info_path)))?;
            let total_events = sample.total_events;
            let label = entry_label(info_path);
            let replayed_events =
                sample.events.len() + sample.raw.as_ref().map_or(0, |raw| raw.len());

            let mut tally = Tally::default();
            if !sample.events.is_empty() {
                replay_events(&engine, &sample.events, &mut tally);
            }
            if let Some(raw) = &sample.raw {
                replay_raw(proposed_rules, raw, &display_path(info_path), &mut tally)?;
            }
            if tally.is_empty() {
                return Ok(None);
            }
            let hits = tally.into_hits(metas, under_test_ids, replayed_events, "overlap");
            Ok(Some(EntryReport {
                direction: "corpus_sample",
                regression_data: label,
                total_events,
                replayed_events,
                hits,
            }))
        })
        .collect();

    let mut reports = Vec::new();
    let mut warnings = Vec::new();
    for result in results {
        match result {
            Ok(Some(entry)) => reports.push(entry),
            Ok(None) => {}
            Err(warning) => warnings.push(warning),
        }
    }
    Ok((reports, warnings))
}

fn rule_or_unknown(metas: &HashMap<Uuid, RuleInfo>, rule_id: Uuid) -> RuleInfo {
    metas.get(&rule_id).cloned().unwrap_or_else(|| RuleInfo {
        id: rule_id,
        title: "<unknown rule>".to_string(),
        level: None,
        logsource: LogsourceSummary::default(),
        path: None,
    })
}

/// The rule under test first, then the strongest overlaps, ids breaking ties.
fn sort_hits(hits: &mut [Hit]) {
    hits.sort_by(|a, b| {
        let under_test = (a.role != "under_test").cmp(&(b.role != "under_test"));
        under_test
            .then_with(|| b.hits.cmp(&a.hits))
            .then_with(|| a.rule.id.to_string().cmp(&b.rule.id.to_string()))
    });
}
