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

use sigma_regression::info::{InfoYml, SamplePath, TestConfig};
use sigma_regression::logtype::LogType;
use sigmacatch_core::regression::{
    RegressionError, RegressionSink, RegressionSinkFactory, Result, clean_path, data_file_present,
    load_all, parse_json_stream, resolve_entry_data_file, resolve_entry_data_files,
};
use sigmacatch_core::types::{Alert, RegressionHeader};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use tracing::{error, info, info_span, warn};
use uuid::Uuid;

// The `info.yml` schema, its canonical layout and the log-type vocabulary
// belong to `sigma-regression`; re-exported here so existing paths keep working.
pub use sigma_regression::{info, logtype};
pub use sigmacatch_core::regression::DataFormat;

/// A rule whose EVTX generation keeps failing is blocked (logged, dropped
/// from the active skip-set, no more re-capture) after this many consecutive
/// failed cycles. Configurable at runtime via `SigmahqRegression::set_max_failed_cycles`
/// (config.yaml `regression.max_failed_cycles`); this is the default.
pub const DEFAULT_MAX_FAILED_CYCLES: u32 = 3;

/// One loaded regression entry (one rule with existing data).
#[derive(Debug, Clone)]
pub struct RegressionEntry {
    /// Rule UUID the data belongs to.
    pub rule_id: Uuid,
    /// Rule title as recorded in `info.yml`.
    pub rule_name: String,
    /// Data format of the stored regression file.
    pub logtype: LogType,
}

impl RegressionEntry {
    fn from_info(info: &InfoYml, info_path: &Path) -> Self {
        let rule_id = info.rules.first().map(|m| m.id).unwrap_or(Uuid::nil());
        let rule_name = info_path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();
        let logtype = match info.test_cases.first() {
            None => LogType::Json,
            // `ndjson`/`jsonl` are spec spellings for JSON data. The data
            // file on disk decides how to parse it, so an old `type: ndjson`
            // over an `.evtx` path still resolves to EVTX.
            Some(t) if matches!(t.test_type.as_str(), "ndjson" | "jsonl") => {
                Self::logtype_of_data_file(info_path, info).unwrap_or(LogType::Json)
            }
            Some(t) => match LogType::from_declared(t.test_type.as_str()) {
                Some(known) => {
                    if let Some(actual) = Self::logtype_of_data_file(info_path, info)
                        && actual != known
                    {
                        warn!(
                            "{}: type '{}' disagrees with the data file ('{actual}')",
                            info_path.display(),
                            t.test_type
                        );
                    }
                    known
                }
                // An unrecognised `type` must not decide how the data file is
                // parsed. Older sigmacatch emitted "ndjson" here for the
                // auxiliary export while `path` named a `.evtx` file; taking
                // that at face value parses an EVTX blob as JSON, yields no
                // events, and the entry fails with a misleading "EMPTY".
                // The file on disk is the ground truth.
                None => {
                    let actual = Self::logtype_of_data_file(info_path, info);
                    warn!(
                        "{}: unknown type '{}'{} — using '{}' from the data file",
                        info_path.display(),
                        t.test_type,
                        if actual.is_some() {
                            ""
                        } else {
                            ", no data file"
                        },
                        actual.map(|l| l.as_str()).unwrap_or("json"),
                    );
                    actual.unwrap_or(LogType::Json)
                }
            },
        };
        Self {
            rule_id,
            rule_name,
            logtype,
        }
    }

    /// Log type implied by the data file this entry points at — the `path` of
    /// its first resolving test case, or the legacy `<rule_id>.<ext>` beside
    /// `info.yml` — or `None` when no known data file exists.
    fn logtype_of_data_file(info_path: &Path, info: &InfoYml) -> Option<LogType> {
        let ext = resolve_entry_data_file(info_path, info)?
            .extension()?
            .to_str()?
            .to_string();
        LogType::from_declared(&ext)
    }
}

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
        let mut entries = Vec::new();
        if regression_path.exists() {
            // `load_all` has already dropped every unparsable `info.yml` (and
            // those without `rules`), so each file is read once.
            for (path, info) in load_all(regression_path) {
                let entry = RegressionEntry::from_info(&info, &path);
                entries.push((path, info, entry));
            }
        }
        Ok(Self {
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
        })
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
    /// written relative paths, or `None` when retired/blocked/no output dir.
    ///
    /// A correlation alert (`alert.is_correlation()`) takes the separate
    /// correlation path: one data file per Path, `path` as a list in
    /// `info.yml`, and `match_count: 1`. It returns `Some` with no path when
    /// the correlation's entry is already complete on disk.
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

    /// Record a correlation firing: write one data file per Path (channel,
    /// log source or provider) plus an `info.yml` that names only the
    /// correlation rule with `path` as a list and `match_count: 1`.
    fn add_correlation(&mut self, alert: &Alert) -> Option<Vec<String>> {
        let output_path = self.output_path.as_ref()?.clone();
        let rule_id = &alert.rule_id;
        if self.retired.contains(rule_id) {
            return None;
        }
        if rule_id.is_nil() {
            warn!(
                "Skipping correlation regression for rule without a valid id: {:?}",
                alert.rule_title
            );
            return None;
        }
        let contributing = match alert.contributing.as_deref() {
            Some(events) if !events.is_empty() => events,
            _ => {
                warn!(
                    "Correlation {:?} has no contributing events — refusing to write an empty sample",
                    alert.rule_title
                );
                self.note_generation_failure(rule_id);
                return None;
            }
        };

        let sigma_repo_path = output_path.parent().unwrap_or_else(|| Path::new("sigma"));
        let rule_rel_path = alert.rule_path.as_ref().and_then(|p| {
            clean_path(p)
                .strip_prefix(clean_path(sigma_repo_path))
                .ok()
                .map(|rel| rel.with_extension(""))
        });
        let rule_dir = match &rule_rel_path {
            Some(rel_path) => output_path.join(rel_path),
            None => output_path.join("rules").join(rule_id.to_string()),
        };
        let rule_dir = sigma_regression::long_path(&rule_dir);

        // Existing entry guard: never overwrite another rule's info.yml, and
        // never replace a complete entry this rule already owns.
        let existing_info = rule_dir.join("info.yml");
        if existing_info.exists() {
            match InfoYml::load(&existing_info) {
                Err(_) => {
                    if self.unreadable_entries.insert(*rule_id) {
                        warn!(
                            "Correlation {rule_id}: the committed entry cannot be read by this build — left untouched"
                        );
                    }
                    // Counted as a failure so the correlation is eventually
                    // blocked and its base rules released.
                    self.note_generation_failure(rule_id);
                    return None;
                }
                Ok(existing) => {
                    let ours = existing.rules.iter().any(|r| r.id == *rule_id);
                    if ours
                        && resolve_entry_data_files(&existing_info, &existing).is_some_and(
                            |samples| {
                                !samples.is_empty()
                                    && samples.iter().all(|sample| data_file_present(sample))
                            },
                        )
                    {
                        // Already captured: nothing to write, but the caller
                        // must still mark it captured and release its base
                        // rules.
                        self.retired.insert(*rule_id);
                        return Some(Vec::new());
                    }
                    if !ours && !existing.rules.is_empty() {
                        error!(
                            "{} already describes rule(s) {} — refusing to overwrite another rule's entry",
                            existing_info.display(),
                            existing
                                .rules
                                .iter()
                                .map(|r| r.id.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                        self.note_generation_failure(rule_id);
                        return None;
                    }
                }
            }
        }

        let first = &contributing[0];
        let fmt = self.format.for_alert(first);
        if contributing.iter().any(|a| self.format.for_alert(a) != fmt) {
            error!(
                "Correlation {:?} spans several formats ({:?} and others) — formats are never mixed; capture refused",
                alert.rule_title, fmt
            );
            self.note_generation_failure(rule_id);
            return None;
        }
        // A dateless syslog line is replayed in UTC. Mixed with timed events,
        // its replay only reproduces the capture if the capture host was on
        // UTC too: refuse a sample whose replay would depend on time zones.
        if replay_depends_on_time_zone(
            contributing,
            sigmacatch_core::event_time::local_offset().is_utc(),
        ) {
            error!(
                "Correlation {:?} mixes dateless syslog lines with timed events on a host whose \
                 UTC offset is {} — the sample would not replay the same in UTC; capture refused",
                alert.rule_title,
                sigmacatch_core::event_time::local_offset()
            );
            self.note_generation_failure(rule_id);
            return None;
        }
        let provider = match fmt.resolve_provider(first) {
            Ok(provider) => provider,
            Err(e) => {
                error!(
                    "Failed to generate correlation regression for {}: {e}",
                    rule_id
                );
                self.note_generation_failure(rule_id);
                return None;
            }
        };
        for event in contributing {
            if matches!(fmt, DataFormat::Evtx | DataFormat::Log)
                && event.event_raw.len() > fmt.max_blob_size()
            {
                error!(
                    "Correlation {:?} event exceeds {} MiB — refusing to write",
                    alert.rule_title,
                    fmt.max_blob_size() / 1024 / 1024
                );
                self.note_generation_failure(rule_id);
                return None;
            }
        }

        let groups = match group_contributing(fmt, contributing) {
            Ok(groups) => groups,
            Err(reason) => {
                error!("Correlation {:?}: {reason}", alert.rule_title);
                self.note_generation_failure(rule_id);
                return None;
            }
        };

        // Each Path file is bounded like a single-event blob: the checker
        // rejects a larger sample.
        if matches!(fmt, DataFormat::Evtx | DataFormat::Log)
            && let Some((file_name, _)) = groups.iter().find(|(_, group_alerts)| {
                group_alerts
                    .iter()
                    .map(|alert| alert.event_raw.len())
                    .sum::<usize>()
                    > fmt.max_blob_size()
            })
        {
            error!(
                "Correlation {:?}: {file_name} would exceed {} MiB — refusing to write",
                alert.rule_title,
                fmt.max_blob_size() / 1024 / 1024
            );
            self.note_generation_failure(rule_id);
            return None;
        }

        let _gen_span = info_span!("generate", rule_id = %rule_id).entered();
        let dir_existed = rule_dir.exists();
        if let Err(e) = std::fs::create_dir_all(&rule_dir) {
            error!("Failed to create rule directory {:?}: {e}", rule_dir);
            self.note_generation_failure(rule_id);
            return None;
        }

        let json_ndjson = fmt == DataFormat::Json
            && groups.iter().any(|group| {
                group
                    .1
                    .iter()
                    .map(|alert| match &alert.event_json_raw_all {
                        Some(all) => all.len(),
                        None => 1,
                    })
                    .sum::<usize>()
                    > 1
            });

        let mut written: Vec<PathBuf> = Vec::new();
        let result: Result<()> = (|| {
            for (file_name, group_alerts) in &groups {
                let path = sigma_regression::long_path(&rule_dir.join(file_name));
                match fmt {
                    DataFormat::Evtx => {
                        let events: Vec<sigmacatch_output_evtx::EvtxEvent<'_>> = group_alerts
                            .iter()
                            .map(|alert| sigmacatch_output_evtx::EvtxEvent {
                                xml: alert.raw_xml(),
                                channel: alert.channel(),
                                record_id: alert.record_id(),
                            })
                            .collect();
                        sigmacatch_output_evtx::write_evtx_events(&events, &path)?;
                    }
                    DataFormat::Log => {
                        let mut file = std::fs::File::create(&path)?;
                        for alert in group_alerts {
                            file.write_all(&alert.event_raw)?;
                        }
                    }
                    DataFormat::Json => {
                        let records: Vec<&serde_json::Value> = group_alerts
                            .iter()
                            .flat_map(|alert| match &alert.event_json_raw_all {
                                Some(all) => all.iter().collect::<Vec<_>>(),
                                None => vec![alert.event_json_raw.as_ref()],
                            })
                            .collect();
                        let mut file = std::fs::File::create(&path)?;
                        if json_ndjson {
                            for rec in records {
                                writeln!(file, "{}", serde_json::to_string(rec)?)?;
                            }
                        } else {
                            let doc = serde_json::to_string_pretty(
                                records.first().copied().unwrap_or(&serde_json::Value::Null),
                            )?;
                            writeln!(file, "{doc}")?;
                        }
                    }
                }
                written.push(path);
            }
            Ok(())
        })();
        if let Err(e) = result {
            cleanup_correlation_files(&written, &rule_dir, dir_existed);
            error!(
                "Failed to generate correlation regression for {}: {e}",
                rule_id
            );
            self.note_generation_failure(rule_id);
            return None;
        }

        let rel_dir = rule_rel_path
            .as_ref()
            .map(|rel_path| {
                format!(
                    "regression_data/{}",
                    rel_path.display().to_string().replace('\\', "/")
                )
            })
            .unwrap_or_else(|| format!("regression_data/rules/{rule_id}"));
        let sigma_paths: Vec<String> = groups
            .iter()
            .map(|(file_name, _)| format!("{rel_dir}/{file_name}"))
            .collect();
        let author = if self.author.is_empty() {
            "Sigma Regression Generator"
        } else {
            self.author.as_str()
        };
        let description = alert.description.as_deref().unwrap_or("N/A");
        let ext = fmt.ext();
        let test_type = if fmt == DataFormat::Json && json_ndjson {
            "ndjson"
        } else {
            ext
        };
        let mut info = InfoYml::new(
            rule_id,
            1,
            &sigma_paths[0],
            author,
            description,
            &TestConfig {
                test_type: test_type.to_string(),
                provider,
            },
        );
        if sigma_paths.len() > 1 {
            info.test_cases[0].path = SamplePath::from(sigma_paths.clone());
        }
        let info_path = sigma_regression::long_path(&rule_dir.join("info.yml"));
        if let Err(e) = info.save(&info_path) {
            cleanup_correlation_files(&written, &rule_dir, dir_existed);
            error!(
                "Failed to generate correlation regression info.yml for {}: {e}",
                rule_id
            );
            self.note_generation_failure(rule_id);
            return None;
        }

        self.retired.insert(*rule_id);
        info!("Correlation {rule_id} retired from the correlation engine");
        tracing::info!(
            "Generated regression data ({ext}) for correlation {:?} ({} events, {} files)",
            rule_id,
            contributing.len(),
            groups.len()
        );

        let mut files: Vec<String> = sigma_paths;
        files.push(format!("{rel_dir}/info.yml"));
        Some(files)
    }
}

/// True when a sample mixes dateless lines with timed events and the capture
/// host is not on UTC: the replay reads dateless lines in UTC, so it would not
/// reproduce the capture.
fn replay_depends_on_time_zone(contributing: &[Alert], host_is_utc: bool) -> bool {
    let dateless = contributing
        .iter()
        .filter(|a| a.event_time().is_none())
        .count();
    !host_is_utc && dateless > 0 && dateless < contributing.len()
}

/// Remove partially written correlation files, and the rule directory when
/// this capture created it and it is left empty. A directory that existed
/// before (committed data, other files) is never removed.
fn cleanup_correlation_files(written: &[PathBuf], rule_dir: &Path, dir_existed: bool) {
    for path in written {
        let _ = std::fs::remove_file(path);
    }
    if !dir_existed {
        let _ = std::fs::remove_dir(rule_dir);
    }
}

/// Group a correlation's contributing alerts by Path, returning
/// `(file name, alerts)` in first-seen order. Refuses format/Path errors.
fn group_contributing(
    fmt: DataFormat,
    alerts: &[Alert],
) -> std::result::Result<Vec<(String, Vec<&Alert>)>, String> {
    let mut groups: Vec<(String, Vec<&Alert>)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for alert in alerts {
        let key = match fmt {
            DataFormat::Evtx => {
                let channel = alert.channel();
                if channel.is_empty() {
                    return Err(
                        "contributing event has no channel — cannot name its EVTX file".to_string(),
                    );
                }
                channel.to_string()
            }
            DataFormat::Log => {
                let provider = alert.provider();
                let service = alert
                    .event_json
                    .get("service")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if provider.eq_ignore_ascii_case("auditd") || service.eq_ignore_ascii_case("auditd")
                {
                    "audit.log".to_string()
                } else if !provider.is_empty() {
                    format!("{}.log", sanitize_path_component(provider))
                } else if !service.is_empty() {
                    format!("{}.log", sanitize_path_component(service))
                } else {
                    "events.log".to_string()
                }
            }
            DataFormat::Json => {
                let provider = alert.provider();
                if provider.is_empty() {
                    "events.json".to_string()
                } else {
                    format!("{}.json", sanitize_path_component(provider))
                }
            }
        };
        let file_name = match fmt {
            DataFormat::Evtx => format!("{}.evtx", sanitize_path_component(&key)),
            DataFormat::Log | DataFormat::Json => key.clone(),
        };
        if let Some(&i) = index.get(&key) {
            groups[i].1.push(alert);
        } else {
            index.insert(key, groups.len());
            groups.push((file_name, vec![alert]));
        }
    }
    if groups.is_empty() {
        return Err("no contributing events to group".to_string());
    }
    Ok(groups)
}

/// Make a channel/provider name safe as a file name, encoding path separators
/// the way SigmaHQ regression paths spell them (`%4` for `/`, `%5C` for `\`).
fn sanitize_path_component(name: &str) -> String {
    name.replace('/', "%4")
        .replace('\\', "%5C")
        .replace(':', "%3A")
        .replace('*', "%2A")
        .replace('?', "%3F")
        .replace('"', "%22")
        .replace('<', "%3C")
        .replace('>', "%3E")
        .replace('|', "%7C")
}

/// What the rule directory already holds for the rule being captured.
enum Occupancy {
    /// No entry, or an entry for another rule.
    Absent,
    /// An entry this rule owns and whose sample is on disk.
    Owned,
    /// An `info.yml` this build cannot parse: never replace it.
    Unreadable,
}

struct RegressionData {
    header: RegressionHeader,
    alerts: Vec<Alert>,
    output_path: PathBuf,
    rule_rel_path: Option<PathBuf>,
    author: Option<String>,
    description: Option<String>,
    format: DataFormat,
    add_json_output: bool,
}

impl RegressionData {
    fn for_rule(
        header: &RegressionHeader,
        output_path: &Path,
        rule_rel_path: Option<&Path>,
        author: Option<&str>,
        description: Option<&str>,
        format: DataFormat,
        add_json_output: bool,
    ) -> Self {
        Self {
            header: header.clone(),
            alerts: Vec::new(),
            output_path: output_path.to_path_buf(),
            rule_rel_path: rule_rel_path.map(|p| p.to_path_buf()),
            author: author.map(|s| s.to_string()),
            description: description.map(|s| s.to_string()),
            format,
            add_json_output,
        }
    }

    fn add_alert(&mut self, alert: Alert) {
        self.alerts.push(alert);
    }

    /// Number of JSON records the primary data file will hold: one per alert,
    /// or every grouped record when the alert carries several.
    fn record_count(&self) -> usize {
        self.alerts
            .iter()
            .map(|alert| {
                alert
                    .event_json_raw_all
                    .as_ref()
                    .map_or(1, |records| records.len())
            })
            .sum()
    }

    /// Expected number of matches, i.e. of events the rule fires on.
    ///
    /// One alert is one match (`Pipeline::engine` emits an alert per matching
    /// event), even when the alert carries a grouped sample: an auditd record
    /// group is one event with several lines, and the checker counts the hits
    /// that replay produces, not the lines it had to read. Writing the record
    /// count here declared 6 for a group the rule hits once.
    fn match_count(&self) -> usize {
        self.alerts.len()
    }

    fn rule_dir(&self) -> Result<PathBuf> {
        if let Some(rel_path) = &self.rule_rel_path {
            return Ok(self.output_path.join(rel_path));
        }
        Ok(self
            .output_path
            .join("rules")
            .join(self.header.rule_id.to_string()))
    }

    fn sigma_rel_dir(&self) -> Option<String> {
        self.rule_rel_path.as_ref().map(|rel_path| {
            let rel = rel_path.display().to_string().replace('\\', "/");
            format!("regression_data/{}", rel)
        })
    }

    /// True when the rule directory already holds an entry for this rule: its
    /// `info.yml` names it and the sample it declares is on disk.
    ///
    /// Since #6471 a committed sample may have any name, so the declared
    /// `path` decides — not `<rule_id>.<ext>`. Checking the extension alone
    /// made a re-capture overwrite an entry whose sample was named otherwise,
    /// dropping whatever else the document carried.
    ///
    /// An `info.yml` this build cannot parse is **occupied**: it may be a
    /// pre-6471 entry, which this schema rejects, and replacing it would destroy
    /// committed data the writer never understood. Measured on a stock SigmaHQ
    /// clone before this guard: 60 upstream entries overwritten in one pass.
    fn occupancy(&self) -> Occupancy {
        let Ok(dir) = self.rule_dir() else {
            return Occupancy::Absent;
        };
        let info_path = dir.join("info.yml");
        if !info_path.exists() {
            return Occupancy::Absent;
        }
        let Ok(info) = InfoYml::load(&info_path) else {
            return Occupancy::Unreadable;
        };
        let owns = info.rules.iter().any(|r| r.id == self.header.rule_id)
            && resolve_entry_data_files(&info_path, &info).is_some_and(|samples| {
                !samples.is_empty() && samples.iter().all(|sample| data_file_present(sample))
            });
        if owns {
            Occupancy::Owned
        } else {
            Occupancy::Absent
        }
    }

    /// Write the data file (+ optional auxiliary json) then info.yml. On data
    /// failure the partial artifacts are removed so the rule is re-captured
    /// later without orphaned files. The provider is resolved before any file
    /// is written so a malformed event fails fast.
    fn generate(&self) -> Result<()> {
        let Some(first) = self.alerts.first() else {
            return Err(RegressionError::Invalid(format!(
                "no matched event for rule {}",
                self.header.rule_id
            )));
        };
        let provider = self.format.resolve_provider(first)?;

        let rule_dir = self.rule_dir()?;
        let rule_dir = sigma_regression::long_path(&rule_dir);

        // An `info.yml` may name several rules, but sigmacatch mirrors one
        // rule's path per directory and writes a single-rule document. Writing
        // into a directory that an entry for another rule already owns would
        // replace its `rules` list — silently dropping a committed test.
        let existing_info = rule_dir.join("info.yml");
        if existing_info.exists()
            && let Ok(existing) = InfoYml::load(&existing_info)
            && !existing.rules.iter().any(|r| r.id == self.header.rule_id)
        {
            return Err(RegressionError::Invalid(format!(
                "{} already describes rule(s) {} — refusing to overwrite another rule's entry",
                existing_info.display(),
                existing
                    .rules
                    .iter()
                    .map(|r| r.id.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }

        std::fs::create_dir_all(&rule_dir).map_err(|e| {
            RegressionError::Invalid(format!(
                "Failed to create rule directory {:?}: {e}",
                rule_dir
            ))
        })?;

        let rule_id = &self.header.rule_id;
        let ext = self.format.ext();
        let mut written: Vec<PathBuf> = Vec::new();

        let result = self.write_data_files(&rule_dir, rule_id, ext, &mut written);
        if let Err(e) = result {
            self.cleanup_on_failure(&written, &rule_dir);
            return Err(e);
        }

        let rel_dir = self
            .sigma_rel_dir()
            .unwrap_or_else(|| format!("regression_data/rules/{rule_id}"));
        let sigma_data_path = format!("{rel_dir}/{rule_id}.{ext}");

        let author = self
            .author
            .as_deref()
            .unwrap_or("Sigma Regression Generator");
        let description = self.description.as_deref().unwrap_or("N/A");

        let test_type = if self.format == DataFormat::Json && self.record_count() > 1 {
            "ndjson"
        } else {
            ext
        };
        let info = InfoYml::new(
            rule_id,
            self.match_count(),
            &sigma_data_path,
            author,
            description,
            &TestConfig {
                test_type: test_type.to_string(),
                provider,
            },
        );
        let info_path = sigma_regression::long_path(&rule_dir.join("info.yml"));
        info.save(&info_path)?;

        tracing::info!(
            "Generated regression data ({ext}) for rule {:?} ({} events)",
            self.header.rule_id,
            self.alerts.len()
        );
        Ok(())
    }

    fn write_data_files(
        &self,
        rule_dir: &Path,
        rule_id: &Uuid,
        ext: &str,
        written: &mut Vec<PathBuf>,
    ) -> Result<()> {
        std::fs::create_dir_all(rule_dir)?;

        // The primary eBPF data file is already JSON/NDJSON: do not write a
        // second auxiliary file at the same path.
        if self.add_json_output && self.format != DataFormat::Json {
            self.write_json_output(rule_dir, rule_id, written)?;
        }

        let data_path = sigma_regression::long_path(&rule_dir.join(format!("{rule_id}.{ext}")));
        self.write_primary_data(&data_path)?;
        written.push(data_path);
        Ok(())
    }

    fn write_json_output(
        &self,
        rule_dir: &Path,
        rule_id: &Uuid,
        written: &mut Vec<PathBuf>,
    ) -> Result<()> {
        let raw_json_path = sigma_regression::long_path(&rule_dir.join(format!("{rule_id}.json")));
        let mut file = std::fs::File::create(&raw_json_path)?;
        let records: Vec<&serde_json::Value> = self
            .alerts
            .iter()
            .flat_map(|alert| match &alert.event_json_raw_all {
                Some(all) => all.iter().collect::<Vec<_>>(),
                None => vec![alert.event_json_raw.as_ref()],
            })
            .collect();
        // A lone record is a plain `.json` document: pretty-print it so
        // it stays reviewable in a diff. Several records must stay
        // newline-delimited — one compact document per line — or the
        // file is no longer valid ndjson.
        if records.len() == 1 {
            let doc = serde_json::to_string_pretty(records[0])?;
            writeln!(file, "{doc}")?;
        } else {
            for rec in records {
                writeln!(file, "{}", serde_json::to_string(rec)?)?;
            }
        }
        written.push(raw_json_path);
        Ok(())
    }

    fn write_primary_data(&self, data_path: &Path) -> Result<()> {
        match self.format {
            DataFormat::Log => {
                let mut data_file = std::fs::File::create(data_path)?;
                for alert in &self.alerts {
                    if alert.event_raw.len() > self.format.max_blob_size() {
                        return Err(RegressionError::Invalid(format!(
                            "event exceeds {} MiB — refusing to write {}",
                            self.format.max_blob_size() / 1024 / 1024,
                            data_path.display()
                        )));
                    }
                    data_file.write_all(&alert.event_raw)?;
                }
            }
            DataFormat::Evtx => {
                let alert = &self.alerts[0];
                if alert.event_raw.len() > self.format.max_blob_size() {
                    return Err(RegressionError::Invalid(format!(
                        "event exceeds {} MiB — refusing to write {}",
                        self.format.max_blob_size() / 1024 / 1024,
                        data_path.display()
                    )));
                }
                sigmacatch_output_evtx::write_evtx(
                    alert.raw_xml(),
                    alert.channel(),
                    alert.record_id(),
                    data_path,
                )?;
            }
            DataFormat::Json => {
                // Write the primary regression data as JSON: a single pretty
                // object for one alert, ndjson (one compact object per line)
                // for multiple alerts.
                let records: Vec<&serde_json::Value> = self
                    .alerts
                    .iter()
                    .flat_map(|alert| match &alert.event_json_raw_all {
                        Some(all) => all.iter().collect::<Vec<_>>(),
                        None => vec![alert.event_json_raw.as_ref()],
                    })
                    .collect();
                let mut data_file = std::fs::File::create(data_path)?;
                if records.len() <= 1 {
                    let doc = serde_json::to_string_pretty(
                        records.first().copied().unwrap_or(&serde_json::Value::Null),
                    )?;
                    writeln!(data_file, "{doc}")?;
                } else {
                    for rec in records {
                        writeln!(data_file, "{}", serde_json::to_string(rec)?)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn cleanup_on_failure(&self, written: &[PathBuf], rule_dir: &Path) {
        for path in written {
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir_all(rule_dir);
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
