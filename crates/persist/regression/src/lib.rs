// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! SigmaHQ-compatible regression-data output adapter.
//!
//! # Example
//!
//! ```rust,no_run
//! use sigmacatch_output_regression::SigmahqRegression;
//! use std::path::Path;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let regression = SigmahqRegression::new_from_path(Path::new("sigma/regression_data"))?;
//! println!("Found {} regression entries", regression.len());
//! # Ok(())
//! # }
//! ```

use sigma_regression::info::InfoYml;
use sigmacatch_core::regression::{
    RegressionSink, RegressionSinkFactory, Result, clean_path, data_file_present, load_all,
    parse_json_stream, resolve_entry_data_file, resolve_entry_data_files,
};
use sigmacatch_core::types::{Alert, RegressionHeader};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use tracing::{error, info, info_span, warn};
use uuid::Uuid;

// The `info.yml` schema, its canonical layout and the log-type vocabulary
// belong to `sigma-regression`; re-exported here so existing paths keep working.
pub use sigma_regression::{info, logtype};
pub use sigmacatch_core::regression::DataFormat;

mod entry;
pub use entry::RegressionEntry;

mod correlation;
mod writer;
use writer::{Occupancy, RegressionData};

/// A rule whose EVTX generation keeps failing is blocked (logged, dropped
/// from the active skip-set, no more re-capture) after this many consecutive
/// failed cycles. Configurable at runtime via `SigmahqRegression::set_max_failed_cycles`
/// (config.yaml `regression.max_failed_cycles`); this is the default.
pub const DEFAULT_MAX_FAILED_CYCLES: u32 = 3;

/// In-memory index of existing regression data plus the write-side state
/// (author, format, failure tracking) for generating new data.
pub struct SigmahqRegression {
    entries: Vec<(PathBuf, InfoYml, RegressionEntry)>,
    author: String,
    output_path: Option<PathBuf>,
    retired: HashSet<Uuid>,
    /// Rules whose committed entry this build could not read; warned once each,
    /// not once per matching alert.
    unreadable_entries: HashSet<Uuid>,
    failed_cycles: HashMap<Uuid, u32>,
    failed_this_cycle: HashSet<Uuid>,
    blocked: Vec<Uuid>,
    max_failed_cycles: u32,
    /// Output format of the per-rule data file, set by the active collector.
    format: DataFormat,
    /// Write the auxiliary `<rule_id>.json` next to the data file
    /// (config.yaml `regression.add_json_output`). The data file + info.yml
    /// are always written; the json is optional extra.
    add_json_output: bool,
}

impl SigmahqRegression {
    /// Scan the default `./sigma/regression_data` directory.
    pub fn new() -> Result<Self> {
        Self::new_from_path(Path::new("./sigma/regression_data"))
    }

    /// Scan an explicit regression-data directory for existing entries.
    pub fn new_from_path(regression_path: &Path) -> Result<Self> {
        let entries = if regression_path.exists() {
            // `load_all` has already dropped every unparsable `info.yml` (and
            // those without `rules`), so each file is read once.
            load_all(regression_path)
        } else {
            Vec::new()
        };
        Ok(Self::from_entries(regression_path, entries))
    }

    /// Index the given `(info.yml path, parsed info)` entries, in the order
    /// given. For tools that already walked and parsed the tree once (a
    /// validator that also checks the layout), so the files are not read a
    /// second time.
    pub fn from_entries(regression_path: &Path, entries: Vec<(PathBuf, InfoYml)>) -> Self {
        let entries = entries
            .into_iter()
            .map(|(path, info)| {
                let entry = RegressionEntry::from_info(&info, &path);
                (path, info, entry)
            })
            .collect();
        Self {
            entries,
            author: String::new(),
            output_path: Some(regression_path.to_path_buf()),
            retired: HashSet::new(),
            unreadable_entries: HashSet::new(),
            failed_cycles: HashMap::new(),
            failed_this_cycle: HashSet::new(),
            blocked: Vec::new(),
            max_failed_cycles: DEFAULT_MAX_FAILED_CYCLES,
            format: DataFormat::Evtx,
            add_json_output: false,
        }
    }

    /// Set the regression data format for the active collector
    /// ([`DataFormat::Evtx`] for Windows Winevt, [`DataFormat::Log`] for
    /// auditd). Default: [`DataFormat::Evtx`].
    pub fn set_format(&mut self, format: DataFormat) {
        self.format = format;
    }

    /// Set whether the auxiliary `<rule_id>.json` is written next to the data
    /// file. Default: `false`.
    pub fn set_add_json_output(&mut self, enabled: bool) {
        self.add_json_output = enabled;
    }

    /// Configure the consecutive-failure bound after which a rule is blocked.
    /// Clamped to a minimum of 1. Default: `DEFAULT_MAX_FAILED_CYCLES` (3).
    pub fn set_max_failed_cycles(&mut self, max: u32) {
        self.max_failed_cycles = max.max(1);
    }

    /// Configured consecutive-failure bound.
    pub fn max_failed_cycles(&self) -> u32 {
        self.max_failed_cycles
    }

    /// Set the author recorded in generated `info.yml` files.
    pub fn set_author(&mut self, author: String) {
        self.author = author;
    }

    /// Configured author string.
    pub fn author(&self) -> &str {
        &self.author
    }

    /// Path where regression data was loaded from.
    pub fn path(&self) -> &Path {
        self.output_path
            .as_deref()
            .unwrap_or(Path::new("./sigma/regression_data"))
    }

    /// Number of loaded regression entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no regression entry was found.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate `(info.yml path, parsed info)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&PathBuf, &InfoYml)> {
        self.entries.iter().map(|(path, info, _)| (path, info))
    }

    /// Iterate the derived [`RegressionEntry`] records.
    pub fn entries(&self) -> impl Iterator<Item = &RegressionEntry> {
        self.entries.iter().map(|(_, _, entry)| entry)
    }

    /// Iterate full `(info.yml path, parsed info, entry)` triples.
    pub fn iter_entries(&self) -> impl Iterator<Item = (&PathBuf, &InfoYml, &RegressionEntry)> {
        self.entries.iter().map(|(p, i, e)| (p, i, e))
    }

    /// Entry at load order `index`.
    pub fn get_entry(&self, index: usize) -> Option<&RegressionEntry> {
        self.entries.get(index).map(|(_, _, entry)| entry)
    }

    /// Parsed `info.yml` for entry `index` — used by `regressiondata-check` to read
    /// the expected `match_count` declared in `test_cases`.
    pub fn get_info(&self, index: usize) -> Option<&InfoYml> {
        self.entries.get(index).map(|(_, info, _)| info)
    }

    /// Path to the `info.yml` file for entry `index`.
    pub fn get_info_path(&self, index: usize) -> Option<&Path> {
        self.entries.get(index).map(|(path, _, _)| path.as_path())
    }

    /// Rule ids with committed regression data (skippable). We only check
    /// existence and non-empty — deep structural validation is left to
    /// `regressiondata-check`.
    pub fn get_sigma_id(&self) -> Vec<Uuid> {
        self.entries
            .iter()
            .filter_map(|(info_path, info, _)| {
                let rule_id = info.rules.first().map(|m| m.id)?;
                let files = resolve_entry_data_files(info_path, info)?;
                let usable = !files.is_empty()
                    && files.iter().all(|data| {
                        data.extension()
                            .is_some_and(|ext| ext.eq_ignore_ascii_case(self.format.ext()))
                            && data_file_present(data)
                    });
                usable.then_some(rule_id)
            })
            .collect()
    }

    /// Raw bytes of the regression data file for entry `index` — used by
    /// diagnostics to re-validate stored events against their rules.
    pub fn get_raw_data(&self, index: usize) -> Option<Vec<u8>> {
        let (info_path, info, _) = self.entries.get(index)?;
        let data_path = resolve_entry_data_file(info_path, info)?;
        std::fs::read(&data_path).ok()
    }

    /// Rules whose EVTX generation failed for the configured number of
    /// consecutive cycles. Drain so the caller can drop them from the active
    /// engine (no more re-capture). In-memory only — reset on the next startup.
    pub fn take_blocked(&mut self) -> Vec<Uuid> {
        std::mem::take(&mut self.blocked)
    }

    /// Open a new failure-counting cycle. Called once per batch by the
    /// orchestrator; ensures a rule counts at most one failed generation per
    /// cycle (multiple alerts for the same rule in one batch).
    pub fn begin_cycle(&mut self) {
        self.failed_this_cycle.clear();
    }

    /// Track a failed generation. After `self.max_failed_cycles` consecutive
    /// failures the rule is blocked: logged as `error!` and retired so it is
    /// no longer re-captured. At most one failure per rule per cycle is
    /// counted (`begin_cycle` opens a new cycle), so a rule with several
    /// matching events in a single batch is not blocked early.
    fn note_generation_failure(&mut self, rule_id: &Uuid) {
        if !self.failed_this_cycle.insert(*rule_id) {
            return;
        }
        let count = self.failed_cycles.entry(*rule_id).or_insert(0);
        *count += 1;
        if *count >= self.max_failed_cycles {
            error!(
                "Rule {} blocked after {} consecutive generation failures — no more re-capture",
                rule_id, *count
            );
            self.failed_cycles.remove(rule_id);
            self.retired.insert(*rule_id);
            self.blocked.push(*rule_id);
        }
    }

    /// Read the committed auxiliary event export (`<rule_id>.json`), if
    /// present. Accepts both layouts the writer produces: a single JSON
    /// document (pretty-printed or compact) and newline-delimited JSON.
    ///
    /// Returns every record so callers can tell a one-event export from a
    /// multi-event one. A plain `from_str` would only accept the former and
    /// would make a multi-record export look absent.
    pub fn get_json_records(&self, index: usize) -> Option<Vec<serde_json::Value>> {
        let (info_path, info, _) = self.entries.get(index)?;
        let rule_id = info.rules.first()?.id;
        let dir = info_path.parent()?;
        let json_path = sigma_regression::long_path(&dir.join(format!("{rule_id}.json")));
        let bytes = std::fs::read(json_path).ok()?;
        parse_json_stream(&bytes)
    }

    /// Record a match: write/refresh the rule's regression data. Returns the
    /// written relative paths, or `None` when capture is skipped or refused
    /// (retired, blocked, no output dir, nil rule id, an entry already owned
    /// or unreadable, or a generation failure).
    ///
    /// A correlation alert (`alert.is_correlation()`) takes the separate
    /// correlation path: one data file per Path, `path` as a list in
    /// `info.yml` when there are several files (a scalar string for one), and
    /// `match_count: 1`. It returns `Some` with no path when the correlation's
    /// entry is already complete on disk.
    pub fn add(&mut self, alert: &Alert) -> Option<Vec<String>> {
        if alert.is_correlation() {
            return self.add_correlation(alert);
        }
        let output_path = self.output_path.as_ref()?;
        let rule_id = &alert.rule_id;
        if self.retired.contains(rule_id) {
            return None;
        }
        if rule_id.is_nil() {
            warn!(
                "Skipping regression for rule without a valid id: {:?}",
                alert.rule_title
            );
            return None;
        }

        let sigma_repo_path = output_path.parent().unwrap_or_else(|| Path::new("sigma"));
        let rule_rel_path = alert.rule_path.as_ref().and_then(|p| {
            clean_path(p)
                .strip_prefix(clean_path(sigma_repo_path))
                .ok()
                .map(|rel| rel.with_extension(""))
        });

        let format = self.format.for_alert(alert);
        let mut reg = RegressionData::for_rule(
            &RegressionHeader::new(*rule_id, alert.rule_title.clone()),
            output_path,
            rule_rel_path.as_deref(),
            if self.author.is_empty() {
                None
            } else {
                Some(self.author.as_str())
            },
            alert.description.as_deref(),
            format,
            self.add_json_output,
        );

        match reg.occupancy() {
            Occupancy::Absent => {}
            Occupancy::Owned => return None,
            Occupancy::Unreadable => {
                // Warn once per rule: a stock clone has hundreds of pre-6471
                // entries, and one warning per matching alert buries the run.
                if self.unreadable_entries.insert(*rule_id) {
                    warn!(
                        "Rule {rule_id}: the committed entry cannot be read by this build — left \
                         untouched (rewrite it by hand if it is a pre-6471 document)"
                    );
                }
                return None;
            }
        }

        reg.add_alert(alert.clone());

        let _gen_span = info_span!("generate", rule_id = %rule_id).entered();
        if let Err(e) = reg.generate() {
            error!("Failed to generate regression for {}: {}", rule_id, e);
            self.note_generation_failure(rule_id);
            return None;
        }

        let rel_dir = reg
            .sigma_rel_dir()
            .unwrap_or_else(|| format!("regression_data/rules/{rule_id}"));

        self.retired.insert(*rule_id);
        info!("Rule {rule_id} retired from detection engine");

        // SigmaHQ/sigma#6471 dropped `regression_tests_path: the rule no longer
        // declares where it is tested; the `info.yml` names the rule by id. The
        // rule file is therefore left untouched, and the commit set is data +
        // info.yml.
        let ext = reg.format.ext();
        let mut files = Vec::new();
        if self.add_json_output && reg.format != DataFormat::Json {
            files.push(format!("{}/{}.json", rel_dir, rule_id));
        }
        files.push(format!("{}/{}.{}", rel_dir, rule_id, ext));
        files.push(format!("{}/info.yml", rel_dir));

        Some(files)
    }
}

impl RegressionSink for SigmahqRegression {
    fn set_author(&mut self, author: String) {
        SigmahqRegression::set_author(self, author);
    }

    fn set_max_failed_cycles(&mut self, cycles: u32) {
        SigmahqRegression::set_max_failed_cycles(self, cycles);
    }

    fn set_format(&mut self, format: DataFormat) {
        SigmahqRegression::set_format(self, format);
    }

    fn set_add_json_output(&mut self, enabled: bool) {
        SigmahqRegression::set_add_json_output(self, enabled);
    }

    fn active_rule_ids(&self) -> Vec<Uuid> {
        self.get_sigma_id()
    }

    fn is_empty(&self) -> bool {
        SigmahqRegression::is_empty(self)
    }

    fn begin_cycle(&mut self) {
        SigmahqRegression::begin_cycle(self);
    }

    fn add(&mut self, alert: &Alert) -> Option<Vec<String>> {
        SigmahqRegression::add(self, alert)
    }

    fn take_blocked(&mut self) -> Vec<Uuid> {
        SigmahqRegression::take_blocked(self)
    }

    fn is_retired(&self, id: &Uuid) -> bool {
        self.retired.contains(id)
    }
}

/// Builds the SigmaHQ regression sink once the runner has resolved the
/// regression-data directory. Injected by the binary through
/// [`sigmacatch_core::regression::RegressionSinkFactory`].
pub struct SinkFactory;

impl RegressionSinkFactory for SinkFactory {
    fn build(&self, path: &Path) -> anyhow::Result<Box<dyn RegressionSink>> {
        Ok(Box::new(SigmahqRegression::new_from_path(path)?))
    }
}

#[cfg(test)]
mod tests;
