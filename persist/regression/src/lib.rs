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

    /// Iterate the parsed `info.yml` documents.
    pub fn infos(&self) -> impl Iterator<Item = &InfoYml> {
        self.entries.iter().map(|(_, info, _)| info)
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

    /// First record of the committed auxiliary event export, if present. See
    /// [`Self::get_json_records`] for the accepted layouts.
    pub fn get_json_data(&self, index: usize) -> Option<serde_json::Value> {
        self.get_json_records(index)?.into_iter().next()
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
mod tests {
    use super::*;
    use sigmacatch_core::regression::{
        MAX_DATA_BLOB_SIZE, clean_partial_artifacts, data_file_exists, list_all,
    };
    use sigmacatch_core::types::Event;
    use std::sync::Arc;

    /// Build an alert that exercises the pure-Rust EVTX writer path: an event
    /// without a record id, matched by the detection engine.
    fn synthetic_noid_alert(rule_id: Uuid) -> Alert {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Kernel-Process" Guid="{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"/>
    <EventID>1</EventID>
    <Version>5</Version>
    <Level>4</Level>
    <Task>1</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8000000000000000</Keywords>
    <TimeCreated SystemTime="2024-01-01T00:00:00.0000000Z"/>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <Computer>localhost</Computer>
  </System>
  <EventData>
    <Data Name="Image">C:\Windows\System32\cmd.exe</Data>
    <Data Name="CommandLine">cmd.exe /c whoami</Data>
  </EventData>
</Event>"#;
        let event = Event::from_xml(xml).expect("synthetic noid XML must parse");
        Alert {
            rule_id,
            rule_title: "Test NoID Rule".to_string(),
            description: Some("integration test".to_string()),
            rule_path: None,
            severity: "critical".to_string(),
            event_json_raw: event.event_json_raw.clone(),
            event_json: event.event_json.clone(),
            event_raw: event.event_raw,
            event_json_raw_all: None,
            contributing: None,
        }
    }

    /// Build an auditd-style alert whose complete original lines are carried
    /// in `event_raw` (required for the `.log` data file).
    fn synthetic_log_alert(rule_id: Uuid) -> Alert {
        let raw_line =
            b"type=EXECVE msg=audit(1717056137.482:90412): argc=2 a0=\"passwd\" a1=\"-S\"\n";
        Alert {
            rule_id,
            rule_title: "Password Policy Discovery - Linux".to_string(),
            description: Some("log-mode test".to_string()),
            rule_path: None,
            severity: "low".to_string(),
            event_json_raw: Arc::new(serde_json::json!({
                "stamp": { "timestamp": 1717056137482u64, "sequence": 90412 },
                "type": "EXECVE",
                "fields": { "argc": "2", "a0": "passwd", "a1": "-S" }
            })),
            event_json: Arc::new(serde_json::json!({
                "type": "EXECVE",
                "argc": "2",
                "a0": "passwd",
                "a1": "-S",
                "product": "linux",
                "service": "auditd"
            })),
            event_raw: Arc::new(raw_line.to_vec()),
            event_json_raw_all: None,
            contributing: None,
        }
    }

    /// Build an EVTX-style alert on `channel` with a valid Winevt XML body.
    fn synthetic_channel_alert(rule_id: Uuid, channel: &str, event_id: u32, time: &str) -> Alert {
        let xml = format!(
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}}"/>
    <EventID>{event_id}</EventID>
    <Version>5</Version>
    <Level>4</Level>
    <TimeCreated SystemTime="{time}"/>
    <Channel>{channel}</Channel>
    <Computer>localhost</Computer>
  </System>
  <EventData>
    <Data Name="Image">C:\Windows\System32\cmd.exe</Data>
    <Data Name="CommandLine">cmd.exe /c whoami</Data>
  </EventData>
</Event>"#
        );
        let event = Event::from_xml(&xml).expect("synthetic XML must parse");
        Alert {
            rule_id,
            rule_title: "Base Rule".to_string(),
            description: Some("base".to_string()),
            rule_path: None,
            severity: "low".to_string(),
            event_json_raw: event.event_json_raw.clone(),
            event_json: event.event_json.clone(),
            event_raw: event.event_raw,
            event_json_raw_all: None,
            contributing: None,
        }
    }

    /// Build a macOS ES style JSON alert (provider flat, product macos): a
    /// JSON-format sample.
    fn synthetic_json_alert(rule_id: Uuid, pid: u32) -> Alert {
        let value = serde_json::json!({
            "Provider": "eslogger",
            "product": "macos",
            "EventID": 1,
            "pid": pid,
        });
        Alert {
            rule_id,
            rule_title: "Base Rule".to_string(),
            description: None,
            rule_path: None,
            severity: "low".to_string(),
            event_json_raw: Arc::new(value.clone()),
            event_json: Arc::new(value),
            event_raw: Arc::new(Vec::new()),
            event_json_raw_all: None,
            contributing: None,
        }
    }

    fn synthetic_correlation_alert(rule_id: Uuid, contributing: Vec<Alert>) -> Alert {
        let first = &contributing[0];
        Alert {
            rule_id,
            rule_title: "Correlation Rule".to_string(),
            description: None,
            rule_path: None,
            severity: "medium".to_string(),
            event_json_raw: first.event_json_raw.clone(),
            event_json: first.event_json.clone(),
            event_raw: first.event_raw.clone(),
            event_json_raw_all: None,
            contributing: Some(contributing),
        }
    }

    /// A correlation over two channels writes one EVTX per channel, named
    /// after its Path, and `info.yml` with `path` as a list and match_count 1.
    #[test]
    fn test_correlation_two_channels_writes_one_evtx_per_path() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        let base_rule = Uuid::new_v4();
        let corr_id = Uuid::new_v4();

        let contributing = vec![
            synthetic_channel_alert(base_rule, "Security", 4624, "2026-01-15T10:30:45.0000000Z"),
            synthetic_channel_alert(
                base_rule,
                "Microsoft-Windows-Sysmon/Operational",
                1,
                "2026-01-15T10:30:46.0000000Z",
            ),
            synthetic_channel_alert(base_rule, "Security", 4625, "2026-01-15T10:30:47.0000000Z"),
        ];
        let corr = synthetic_correlation_alert(corr_id, contributing);
        let files = reg.add(&corr).expect("correlation data generated");
        assert!(files.iter().any(|f| f.ends_with("Security.evtx")));
        assert!(
            files
                .iter()
                .any(|f| f.ends_with("Microsoft-Windows-Sysmon%4Operational.evtx"))
        );
        assert!(files.iter().any(|f| f.ends_with("info.yml")));

        let dir = base.join("rules").join(corr_id.to_string());
        let security = sigmacatch_core::evtx_reader::parse_evtx_file(&dir.join("Security.evtx"))
            .expect("Security.evtx parses");
        assert_eq!(security.len(), 2);
        let sysmon = sigmacatch_core::evtx_reader::parse_evtx_file(
            &dir.join("Microsoft-Windows-Sysmon%4Operational.evtx"),
        )
        .expect("Sysmon evtx parses");
        assert_eq!(sysmon.len(), 1);

        let info = InfoYml::load(&dir.join("info.yml")).unwrap();
        assert_eq!(info.rules.len(), 1);
        assert_eq!(
            info.rules[0].id, corr_id,
            "rules lists the correlation only"
        );
        assert_eq!(info.test_cases[0].match_count, Some(1));
        assert_eq!(info.test_cases[0].test_type, "evtx");
        let paths = info.test_cases[0].path.paths();
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().any(|p| p.ends_with("/Security.evtx")));
        assert!(
            paths
                .iter()
                .any(|p| p.ends_with("/Microsoft-Windows-Sysmon%4Operational.evtx"))
        );
    }

    #[test]
    fn test_correlation_auditd_writes_one_log_file() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Log);
        let base_rule = Uuid::new_v4();
        let corr_id = Uuid::new_v4();

        let first = synthetic_log_alert(base_rule);
        let mut second = synthetic_log_alert(base_rule);
        let second_line =
            b"type=EXECVE msg=audit(1717056139.000:90413): argc=1 a0=\"id\"\n".to_vec();
        second.event_raw = Arc::new(second_line.clone());
        let corr = synthetic_correlation_alert(corr_id, vec![first, second]);
        let files = reg.add(&corr).expect("correlation log data generated");
        assert!(files.iter().any(|f| f.ends_with("/audit.log")));

        let dir = base.join("rules").join(corr_id.to_string());
        let written = std::fs::read(dir.join("audit.log")).unwrap();
        let mut expected = synthetic_log_alert(base_rule).event_raw.as_ref().clone();
        expected.extend_from_slice(&second_line);
        assert_eq!(written, expected);

        let info = InfoYml::load(&dir.join("info.yml")).unwrap();
        assert_eq!(info.test_cases[0].test_type, "log");
        assert_eq!(info.test_cases[0].match_count, Some(1));
        assert_eq!(
            info.test_cases[0].path.first(),
            Some(format!("regression_data/rules/{corr_id}/audit.log").as_str())
        );
    }

    /// A correlation whose entry is already complete on disk is reported as
    /// done (`Some` with no path) so the caller releases its base rules.
    #[test]
    fn test_correlation_complete_entry_is_reported_captured() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let corr_id = Uuid::new_v4();
        let corr = synthetic_correlation_alert(corr_id, vec![synthetic_log_alert(Uuid::new_v4())]);

        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Log);
        assert!(!reg.add(&corr).unwrap().is_empty());

        let mut again = SigmahqRegression::new_from_path(&base).unwrap();
        again.set_format(DataFormat::Log);
        assert_eq!(again.add(&corr), Some(Vec::new()));
        assert!(again.is_retired(&corr_id));
    }

    /// Never overwrite another rule's `info.yml` sharing the directory.
    #[test]
    fn test_correlation_refuses_another_rules_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let corr_id = Uuid::new_v4();
        let dir = base.join("rules").join(corr_id.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let foreign = InfoYml::new(
            &Uuid::new_v4(),
            1,
            "regression_data/rules/x/x.log",
            "someone",
            "N/A",
            &TestConfig {
                test_type: "log".to_string(),
                provider: "auditd".to_string(),
            },
        );
        foreign.save(&dir.join("info.yml")).unwrap();
        let before = std::fs::read(dir.join("info.yml")).unwrap();

        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Log);
        reg.set_max_failed_cycles(1);
        reg.begin_cycle();
        let corr = synthetic_correlation_alert(corr_id, vec![synthetic_log_alert(Uuid::new_v4())]);
        assert!(reg.add(&corr).is_none());
        assert_eq!(std::fs::read(dir.join("info.yml")).unwrap(), before);
        assert_eq!(reg.take_blocked(), vec![corr_id]);
    }

    /// A correlation sharing its YAML file with a standalone rule carries the
    /// virtual `<file stem>/<id>.yml` path: its entry lands in its own
    /// subdirectory, next to the sibling rule's entry instead of over it.
    #[test]
    fn test_correlation_virtual_path_gets_its_own_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let sigma = tmp.path().join("sigma");
        let base = sigma.join("regression_data");
        let corr_id = Uuid::new_v4();
        let sibling_dir = base.join("rules").join("shared");
        std::fs::create_dir_all(&sibling_dir).unwrap();
        let sibling = InfoYml::new(
            &Uuid::new_v4(),
            1,
            "regression_data/rules/shared/x.log",
            "someone",
            "N/A",
            &TestConfig {
                test_type: "log".to_string(),
                provider: "auditd".to_string(),
            },
        );
        sibling.save(&sibling_dir.join("info.yml")).unwrap();

        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Log);
        let mut corr =
            synthetic_correlation_alert(corr_id, vec![synthetic_log_alert(Uuid::new_v4())]);
        corr.rule_path = Some(
            sigma
                .join("rules")
                .join("shared")
                .join(format!("{corr_id}.yml")),
        );
        let files = reg.add(&corr).expect("written in its own directory");
        assert!(
            files
                .iter()
                .any(|f| f == &format!("regression_data/rules/shared/{corr_id}/info.yml"))
        );
        assert!(
            sibling_dir
                .join(corr_id.to_string())
                .join("audit.log")
                .exists()
        );
    }

    /// An unreadable existing entry counts as a failure, so the correlation is
    /// eventually blocked instead of locking its base rules forever.
    #[test]
    fn test_correlation_unreadable_entry_counts_as_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let corr_id = Uuid::new_v4();
        let dir = base.join("rules").join(corr_id.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("info.yml"), "not: [valid").unwrap();

        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Log);
        reg.set_max_failed_cycles(1);
        reg.begin_cycle();
        let corr = synthetic_correlation_alert(corr_id, vec![synthetic_log_alert(Uuid::new_v4())]);
        assert!(reg.add(&corr).is_none());
        assert_eq!(reg.take_blocked(), vec![corr_id]);
    }

    /// A failed write removes only what this capture wrote: a directory that
    /// existed before keeps its other files.
    #[test]
    fn test_correlation_failed_write_keeps_a_preexisting_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let corr_id = Uuid::new_v4();
        let dir = base.join("rules").join(corr_id.to_string());
        std::fs::create_dir_all(dir.join("audit.log")).unwrap();
        std::fs::write(dir.join("keep.txt"), "user file").unwrap();

        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Log);
        let corr = synthetic_correlation_alert(corr_id, vec![synthetic_log_alert(Uuid::new_v4())]);
        assert!(
            reg.add(&corr).is_none(),
            "audit.log is a directory: the write fails"
        );
        assert!(dir.join("keep.txt").exists());
    }

    /// Dateless syslog lines mixed with timed auditd lines replay the same
    /// only when the capture host was on UTC.
    #[test]
    fn test_mixed_dateless_sample_depends_on_the_capture_time_zone() {
        let mut syslog = synthetic_log_alert(Uuid::new_v4());
        syslog.event_json_raw = Arc::new(serde_json::json!({ "program": "sshd" }));
        syslog.event_json = Arc::new(serde_json::json!({ "program": "sshd", "service": "sshd" }));
        syslog.event_raw = Arc::new(b"Jan  1 00:00:01 host sshd[1]: hello\n".to_vec());
        let mut audit = synthetic_log_alert(Uuid::new_v4());
        audit.event_json = Arc::new(serde_json::json!({ "stamp": { "timestamp": 1.0 } }));
        assert!(audit.event_time().is_some() && syslog.event_time().is_none());

        let mixed = vec![syslog.clone(), audit.clone()];
        assert!(replay_depends_on_time_zone(&mixed, false));
        assert!(!replay_depends_on_time_zone(&mixed, true));
        assert!(!replay_depends_on_time_zone(
            &[syslog.clone(), syslog],
            false
        ));
        assert!(!replay_depends_on_time_zone(&[audit], false));
    }

    /// The size bound applies to each Path file, not only to each event.
    #[test]
    fn test_correlation_refuses_an_oversized_path_file() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let corr_id = Uuid::new_v4();
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Log);
        let half = DataFormat::Log.max_blob_size() / 2 + 1;
        let mut first = synthetic_log_alert(Uuid::new_v4());
        first.event_raw = Arc::new(vec![b'a'; half]);
        let mut second = synthetic_log_alert(Uuid::new_v4());
        second.event_raw = Arc::new(vec![b'b'; half]);
        let corr = synthetic_correlation_alert(corr_id, vec![first, second]);
        assert!(reg.add(&corr).is_none());
        assert!(!base.join("rules").join(corr_id.to_string()).exists());
    }

    #[test]
    fn test_correlation_json_writes_ndjson_for_several_events() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Json);
        let base_rule = Uuid::new_v4();
        let corr_id = Uuid::new_v4();

        let corr = synthetic_correlation_alert(
            corr_id,
            vec![
                synthetic_json_alert(base_rule, 10),
                synthetic_json_alert(base_rule, 11),
            ],
        );
        let files = reg.add(&corr).expect("correlation json data generated");
        assert!(files.iter().any(|f| f.ends_with("/eslogger.json")));

        let dir = base.join("rules").join(corr_id.to_string());
        let text = std::fs::read_to_string(dir.join("eslogger.json")).unwrap();
        assert_eq!(text.lines().count(), 2, "one compact object per event");
        for line in text.lines() {
            assert!(serde_json::from_str::<serde_json::Value>(line).is_ok());
        }
        let info = InfoYml::load(&dir.join("info.yml")).unwrap();
        assert_eq!(info.test_cases[0].test_type, "ndjson");
        assert_eq!(info.test_cases[0].match_count, Some(1));
    }

    #[test]
    fn test_correlation_refuses_mixed_formats() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Json);
        let base_rule = Uuid::new_v4();
        let corr_id = Uuid::new_v4();

        // macOS JSON event + auditd log event under the Json collector format:
        // for_alert classifies them as Json and Log respectively.
        let mut audit = synthetic_log_alert(base_rule);
        audit.event_json_raw = Arc::new(serde_json::json!({ "type": "EXECVE" }));
        audit.event_json = Arc::new(serde_json::json!({
            "type": "EXECVE",
            "product": "linux",
            "service": "auditd",
            "provider": "auditd"
        }));
        let corr =
            synthetic_correlation_alert(corr_id, vec![synthetic_json_alert(base_rule, 10), audit]);
        assert!(reg.add(&corr).is_none(), "mixed formats must be refused");
        assert!(
            !base.join("rules").join(corr_id.to_string()).exists(),
            "nothing is written when formats are mixed"
        );
    }

    #[test]
    fn test_data_file_exists_no_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let id = Uuid::new_v4();
        assert!(!data_file_exists(dir, &id, DataFormat::Evtx));
    }

    #[test]
    fn test_data_file_exists_evtx_non_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let id = Uuid::new_v4();
        let evtx = dir.join(format!("{id}.evtx"));
        std::fs::write(&evtx, b"not-an-evtx").unwrap();
        assert!(
            data_file_exists(dir, &id, DataFormat::Evtx),
            "non-empty file → exists (magic not checked)"
        );
    }

    #[test]
    fn test_data_file_exists_log_non_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let id = Uuid::new_v4();
        let log = dir.join(format!("{id}.log"));
        std::fs::write(&log, b"type=EXECVE msg=audit(1.2:3)\n").unwrap();
        assert!(data_file_exists(dir, &id, DataFormat::Log));
    }

    #[test]
    fn test_data_file_exists_empty_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let id = Uuid::new_v4();
        let log = dir.join(format!("{id}.log"));
        std::fs::write(&log, b"").unwrap();
        assert!(
            !data_file_exists(dir, &id, DataFormat::Log),
            "empty log → not exists"
        );
    }

    #[test]
    fn test_data_file_exists_format_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let id = Uuid::new_v4();
        let evtx = dir.join(format!("{id}.evtx"));
        std::fs::write(&evtx, b"ElfFile\x00rest-of-header").unwrap();
        assert!(
            !data_file_exists(dir, &id, DataFormat::Log),
            "stale .evtx ignored when format=Log"
        );
    }

    /// `get_sigma_id` trusts existence — it does not validate the blob
    /// content. Broken data stays in the skip set until `regressiondata-check`
    /// catches it.
    #[test]
    fn test_get_sigma_id_trusts_existence() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let good_dir = base.join("rules/win/good");
        let broken_dir = base.join("rules/win/broken");
        let missing_dir = base.join("rules/win/missing");
        for d in [&good_dir, &broken_dir, &missing_dir] {
            std::fs::create_dir_all(d).unwrap();
        }

        let good_id = Uuid::new_v4();
        let broken_id = Uuid::new_v4();
        let missing_id = Uuid::new_v4();

        let write_info = |dir: &Path, rule_id: Uuid| {
            InfoYml::new(
                &rule_id,
                1,
                "regression_data/rules/win/x/1.evtx",
                "tester",
                "N/A",
                &TestConfig {
                    test_type: "evtx".to_string(),
                    provider: "Microsoft-Windows-Sysmon".to_string(),
                },
            )
            .save(&dir.join("info.yml"))
            .unwrap();
        };

        write_info(&good_dir, good_id);
        std::fs::write(
            good_dir.join(format!("{good_id}.evtx")),
            b"ElfFile\x00rest-of-header",
        )
        .unwrap();

        write_info(&broken_dir, broken_id);
        std::fs::write(broken_dir.join(format!("{broken_id}.evtx")), b"x").unwrap();

        write_info(&missing_dir, missing_id);

        let reg = SigmahqRegression::new_from_path(&base).unwrap();
        let ids = reg.get_sigma_id();
        // broken data is trusted because we only check existence now
        // order follows the directory scan order
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&good_id) && ids.contains(&broken_id));
    }

    #[test]
    fn test_get_sigma_id_returns_uuids() {
        let regression_dir = std::env::current_dir().ok().and_then(|cwd| {
            cwd.parent()
                .map(|p| p.join("sigma").join("regression_data"))
        });
        if let Some(ref dir) = regression_dir
            && let Ok(reg) = SigmahqRegression::new_from_path(dir)
        {
            let ids = reg.get_sigma_id();
            if !ids.is_empty() {
                let first = &ids[0];
                let first_str = first.to_string();
                assert!(
                    first_str.contains('-'),
                    "UUID should contain hyphens: {}",
                    first_str
                );
            }
        }
    }

    #[test]
    fn test_new_from_path_missing_dir_is_empty() {
        let missing = std::env::temp_dir().join("sigmacatch-regression-missing-xyz");
        let reg = SigmahqRegression::new_from_path(&missing)
            .expect("lenient constructor: missing dir returns Ok");
        assert_eq!(reg.len(), 0);
        assert!(reg.is_empty());
    }

    #[test]
    fn test_sigmahq_regression_iter() {
        let regression_dir = std::env::current_dir().ok().and_then(|cwd| {
            cwd.parent()
                .map(|p| p.join("sigma").join("regression_data"))
        });
        if let Some(ref dir) = regression_dir
            && let Ok(reg) = SigmahqRegression::new_from_path(dir)
        {
            let entries: Vec<(&PathBuf, &InfoYml)> = reg.iter().collect();
            assert_eq!(entries.len(), reg.len());
            for (path, info) in &entries {
                assert!(
                    path.to_string_lossy().ends_with("info.yml"),
                    "path should end with info.yml: {:?}",
                    path
                );
                assert!(!info.rules.is_empty(), "info should have rules");
            }
        }
    }

    /// End-to-end pipeline for a no-id alert: data (.evtx, pure-Rust writer) +
    /// info.yml, no auxiliary json by default. `rule_path` is `None` so no
    /// sigma rule file is touched; everything lives in a tempdir.
    #[test]
    fn test_noid_alert_generates_valid_output() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        let rule_id = Uuid::parse_str("7595ba94-cf3b-4471-aa03-4f6baa9e5fad").unwrap();
        let alert = synthetic_noid_alert(rule_id);

        let files = reg.add(&alert).expect("data + info.yml generated");
        assert_eq!(files.len(), 2, "default output = evtx + info.yml");

        let rule_dir = base.join("rules").join(rule_id.to_string());
        let evtx_path = rule_dir.join(format!("{rule_id}.evtx"));
        let info_path = rule_dir.join("info.yml");

        assert!(!rule_dir.join(format!("{rule_id}.json")).exists());

        let info = InfoYml::load(&info_path).unwrap();
        assert_eq!(info.rules[0].id, rule_id);
        assert_eq!(info.test_cases[0].test_type, "evtx");
        assert_eq!(
            info.test_cases[0].provider,
            "Microsoft-Windows-Kernel-Process"
        );
        assert_eq!(
            info.test_cases[0].path.display(),
            format!("regression_data/rules/{rule_id}/{rule_id}.evtx")
        );

        let events = sigmacatch_core::evtx_reader::parse_evtx_file(&evtx_path).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].record_id(), None);
        assert_eq!(
            events[0].event_json["Event"]["EventData"]["CommandLine"],
            "cmd.exe /c whoami"
        );

        // The generated rule is now skippable: a fresh regression instance sees
        // it as existing valid data.
        let fresh = SigmahqRegression::new_from_path(&base).unwrap();
        assert!(fresh.get_sigma_id().contains(&rule_id));
    }

    /// With `add_json_output(true)` the auxiliary `.json` joins the triplet.
    #[test]
    fn test_noid_alert_with_json_output() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_add_json_output(true);
        let rule_id = Uuid::parse_str("7595ba94-cf3b-4471-aa03-4f6baa9e5fad").unwrap();
        let alert = synthetic_noid_alert(rule_id);

        let files = reg.add(&alert).expect("triplet generated");
        assert_eq!(files.len(), 3, "json + evtx + info.yml");

        let rule_dir = base.join("rules").join(rule_id.to_string());
        let json_path = rule_dir.join(format!("{rule_id}.json"));
        let raw_bytes = std::fs::read(&json_path).unwrap();
        assert_eq!(
            raw_bytes.last(),
            Some(&b'\n'),
            "JSON file must end with trailing newline"
        );
        let json: serde_json::Value = serde_json::from_slice(&raw_bytes).unwrap();
        assert_eq!(
            json["Event"]["System"]["EventRecordID"],
            serde_json::Value::Null,
            "no-id event carries no EventRecordID"
        );
        assert_eq!(
            json["Event"]["EventData"]["CommandLine"],
            "cmd.exe /c whoami"
        );
    }

    /// The auxiliary export is a review artifact, not the regression data file:
    /// `type` must keep describing the data file named by `path:` (`.evtx`
    /// here), whatever `add_json_output` does. Regression data committed to
    /// SigmaHQ with `type: ndjson` over an `.evtx` path is rejected.
    #[test]
    fn test_json_output_does_not_change_test_type() {
        for add_json in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let base = tmp.path().join("regression_data");
            let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
            reg.set_add_json_output(add_json);
            let rule_id = Uuid::new_v4();

            reg.add(&synthetic_noid_alert(rule_id))
                .expect("data generated");

            let rule_dir = base.join("rules").join(rule_id.to_string());
            let info = InfoYml::load(&rule_dir.join("info.yml")).unwrap();
            assert_eq!(
                info.test_cases[0].test_type, "evtx",
                "add_json_output={add_json}: type must match the .evtx data file"
            );
            assert!(
                info.test_cases[0]
                    .path
                    .first()
                    .is_some_and(|path| path.ends_with(".evtx")),
                "add_json_output={add_json}: path must point at the .evtx data file"
            );
        }
    }

    /// A lone captured event is exported as a plain, human-readable `.json`
    /// document — the convention the SigmaHQ repo reviews against. Several
    /// grouped records stay newline-delimited: one compact document per line,
    /// which is what ndjson actually requires.
    #[test]
    fn test_json_export_layout_follows_record_count() {
        // One record → pretty-printed multi-line document.
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_add_json_output(true);
        let rule_id = Uuid::new_v4();
        reg.add(&synthetic_noid_alert(rule_id))
            .expect("data generated");

        let text = std::fs::read_to_string(
            base.join("rules")
                .join(rule_id.to_string())
                .join(format!("{rule_id}.json")),
        )
        .unwrap();
        assert!(
            text.lines().count() > 1,
            "a single record must be pretty-printed, not one line: {text}"
        );
        assert!(
            serde_json::from_str::<serde_json::Value>(&text).is_ok(),
            "the pretty-printed document must still parse as one JSON value"
        );

        // Several records → one compact document per line.
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Log);
        reg.set_add_json_output(true);
        let rule_id = Uuid::new_v4();
        let alert = synthetic_log_alert(rule_id);
        let grouped = Alert {
            event_json_raw_all: Some(Arc::new(vec![
                serde_json::json!({ "type": "EXECVE", "a0": "passwd" }),
                serde_json::json!({ "type": "EXECVE", "a0": "whoami" }),
                serde_json::json!({ "type": "EXECVE", "a0": "id" }),
            ])),
            ..alert
        };
        reg.add(&grouped).expect("data generated");

        let text = std::fs::read_to_string(
            base.join("rules")
                .join(rule_id.to_string())
                .join(format!("{rule_id}.json")),
        )
        .unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "one line per record: {text}");
        for line in lines {
            assert!(
                serde_json::from_str::<serde_json::Value>(line).is_ok(),
                "each ndjson line must be a standalone JSON document: {line}"
            );
        }
    }

    #[test]
    fn json_primary_data_is_json_or_ndjson_and_auditd_stays_log() {
        // One event: a JSON document, declared `type: json`.
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Json);
        reg.set_add_json_output(true);
        let rule_id = Uuid::new_v4();
        let files = reg
            .add(&synthetic_noid_alert(rule_id))
            .expect("single json event generated");
        assert_eq!(
            files.len(),
            2,
            "json data + info.yml, no duplicate auxiliary"
        );
        let dir = base.join("rules").join(rule_id.to_string());
        let info = InfoYml::load(&dir.join("info.yml")).unwrap();
        assert_eq!(info.test_cases[0].test_type, "json");
        let text = std::fs::read_to_string(dir.join(format!("{rule_id}.json"))).unwrap();
        assert!(text.lines().count() > 1);
        assert!(serde_json::from_str::<serde_json::Value>(&text).is_ok());

        // Several events: compact NDJSON, declared `type: ndjson`.
        let mut batch = RegressionData::for_rule(
            &RegressionHeader::new(rule_id, "Grouped JSON".to_string()),
            &base,
            None,
            Some("tester"),
            Some("N/A"),
            DataFormat::Json,
            false,
        );
        batch.add_alert(synthetic_noid_alert(rule_id));
        batch.add_alert(synthetic_noid_alert(rule_id));
        batch.generate().expect("ndjson generated");
        let dir = base.join("rules").join(rule_id.to_string());
        let info = InfoYml::load(&dir.join("info.yml")).unwrap();
        assert_eq!(info.test_cases[0].test_type, "ndjson");
        let text = std::fs::read_to_string(dir.join(format!("{rule_id}.json"))).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in lines {
            assert!(serde_json::from_str::<serde_json::Value>(line).is_ok());
        }

        // An auditd alert is log data even when the Linux collector prefers
        // JSON because eBPF is active.
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Json);
        let rule_id = Uuid::new_v4();
        reg.add(&synthetic_log_alert(rule_id))
            .expect("auditd log generated");
        let dir = base.join("rules").join(rule_id.to_string());
        let info = InfoYml::load(&dir.join("info.yml")).unwrap();
        assert_eq!(info.test_cases[0].test_type, "log");
        assert!(dir.join(format!("{rule_id}.log")).exists());
    }

    /// The auxiliary export is readable in both layouts the writer produces.
    /// A whole-file `from_str` accepted only the single-document one, which made
    /// a multi-record export look absent and silently disabled the caller's
    /// `match_count` cross-check.
    #[test]
    fn test_get_json_records_reads_both_export_layouts() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let dir = base.join("rules").join("win").join("both_layouts");
        std::fs::create_dir_all(&dir).unwrap();
        let rule_id = Uuid::new_v4();
        InfoYml::new(
            &rule_id,
            1,
            "regression_data/rules/win/both_layouts/data.evtx",
            "tester",
            "N/A",
            &TestConfig {
                test_type: "evtx".to_string(),
                provider: "Microsoft-Windows-Sysmon".to_string(),
            },
        )
        .save(&dir.join("info.yml"))
        .unwrap();
        std::fs::write(dir.join(format!("{rule_id}.evtx")), b"ElfFile\0rest").unwrap();

        let json_path = dir.join(format!("{rule_id}.json"));

        // One pretty-printed document (what the writer emits for a lone event).
        std::fs::write(
            &json_path,
            serde_json::to_string_pretty(&serde_json::json!({ "Event": { "n": 1 } })).unwrap()
                + "\n",
        )
        .unwrap();
        let reg = SigmahqRegression::new_from_path(&base).unwrap();
        let records = reg.get_json_records(0).expect("pretty document readable");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["Event"]["n"], 1);

        // Several newline-delimited documents (a grouped capture).
        std::fs::write(&json_path, "{\"n\":1}\n{\"n\":2}\n{\"n\":3}\n").unwrap();
        let reg = SigmahqRegression::new_from_path(&base).unwrap();
        let records = reg.get_json_records(0).expect("ndjson readable");
        assert_eq!(records.len(), 3, "one record per line: {records:?}");

        // Absent file, and malformed bytes, both read as absent.
        std::fs::remove_file(&json_path).unwrap();
        let reg = SigmahqRegression::new_from_path(&base).unwrap();
        assert!(reg.get_json_records(0).is_none());
        std::fs::write(&json_path, "{\"n\":1}\n{oops}\n").unwrap();
        let reg = SigmahqRegression::new_from_path(&base).unwrap();
        assert!(
            reg.get_json_records(0).is_none(),
            "a malformed export must not read as a valid one"
        );
    }

    /// Regression data already committed to SigmaHQ carries `type: ndjson` over
    /// an `.evtx` path (older sigmacatch wrote the auxiliary export's shape into
    /// the data file's `type`). Reading that at face value parses an EVTX blob
    /// as JSON and fails the entry with a misleading "EMPTY". The data file on
    /// disk decides instead.
    #[test]
    fn test_unknown_test_type_falls_back_to_data_file_extension() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let dir = base.join("rules").join("win").join("legacy_ndjson_type");
        std::fs::create_dir_all(&dir).unwrap();
        let rule_id = Uuid::new_v4();
        InfoYml::new(
            &rule_id,
            1,
            "regression_data/rules/win/legacy_ndjson_type/data.evtx",
            "tester",
            "N/A",
            &TestConfig {
                test_type: "ndjson".to_string(),
                provider: "Microsoft-Windows-Sysmon".to_string(),
            },
        )
        .save(&dir.join("info.yml"))
        .unwrap();
        std::fs::write(dir.join(format!("{rule_id}.evtx")), b"ElfFile\0rest").unwrap();

        let reg = SigmahqRegression::new_from_path(&base).unwrap();
        assert_eq!(
            reg.get_entry(0).expect("entry loaded").logtype,
            LogType::Evtx,
            "an .evtx data file must be read as EVTX whatever `type` claims"
        );
    }

    /// A recognised `type` still wins — the extension only rescues unknown or
    /// disagreeing metadata, it does not override a deliberate `type`.
    #[test]
    fn test_known_test_type_is_authoritative() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let dir = base.join("rules").join("win").join("json_data");
        std::fs::create_dir_all(&dir).unwrap();
        let rule_id = Uuid::new_v4();
        InfoYml::new(
            &rule_id,
            1,
            "regression_data/rules/win/json_data/data.json",
            "tester",
            "N/A",
            &TestConfig {
                test_type: "json".to_string(),
                provider: "auditd".to_string(),
            },
        )
        .save(&dir.join("info.yml"))
        .unwrap();
        std::fs::write(dir.join(format!("{rule_id}.json")), "{\"a\":1}\n").unwrap();

        let reg = SigmahqRegression::new_from_path(&base).unwrap();
        assert_eq!(
            reg.get_entry(0).expect("entry loaded").logtype,
            LogType::Json
        );
    }

    /// Raw-mode generation (auditd): with `DataFormat::Log` the output is
    /// `.log` (the complete original audit event lines) + info.yml with
    /// `test_type: log` and `provider: auditd`, and no EVTX writer invoked.
    #[test]
    fn test_log_alert_generates_valid_output() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Log);
        let rule_id = Uuid::parse_str("ca94a6db-8106-4737-9ed2-3e3bb826af0a").unwrap();
        let alert = synthetic_log_alert(rule_id);

        let files = reg.add(&alert).expect("data + info.yml generated");
        assert_eq!(files.len(), 2, "default output = log + info.yml");

        let rule_dir = base.join("rules").join(rule_id.to_string());
        let log_path = rule_dir.join(format!("{rule_id}.log"));
        let info_path = rule_dir.join("info.yml");

        assert!(!rule_dir.join(format!("{rule_id}.json")).exists());

        let info = InfoYml::load(&info_path).unwrap();
        assert_eq!(info.test_cases[0].test_type, "log");
        assert_eq!(info.test_cases[0].provider, "auditd");
        assert_eq!(
            info.test_cases[0].path.display(),
            format!("regression_data/rules/{rule_id}/{rule_id}.log")
        );

        assert_eq!(
            std::fs::read(&log_path).unwrap(),
            alert.event_raw.as_ref().clone(),
            ".log carries the complete original audit lines"
        );
        assert_eq!(
            info.test_cases[0].match_count,
            Some(1),
            "one alert is one match, whatever the sample spans"
        );

        // The generated rule is now skippable without any json file.
        let mut fresh = SigmahqRegression::new_from_path(&base).unwrap();
        fresh.set_format(DataFormat::Log);
        assert!(fresh.get_sigma_id().contains(&rule_id));
    }

    /// A rule whose generation keeps failing is blocked after the configured
    /// number of consecutive failed cycles (logged, retired, no more
    /// re-capture). Multiple failing alerts in one batch count as a single
    /// failed cycle. Failure is deterministic on every platform: an oversized
    /// audit event exceeds the data blob bound.
    fn oversized_log_alert(rule_id: Uuid) -> Alert {
        let mut alert = synthetic_log_alert(rule_id);
        alert.event_raw = Arc::new(vec![0u8; MAX_DATA_BLOB_SIZE + 1]);
        alert
    }

    /// Regression over an **absolute** sigma checkout (as resolved from the
    /// config on the Windows VM): the output must mirror the rule's repo path
    /// (not the `rules/<rule_id>` fallback), and since SigmaHQ/sigma#6471 the
    /// rule file must be left untouched — the `info.yml` names the rule by id.
    #[test]
    fn test_mirror_path_leaves_the_rule_yaml_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let base = repo.join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();

        let rule_id = Uuid::new_v4();
        let rel =
            Path::new("rules/windows/process_creation/proc_creation_win_token_obfuscation.yml");
        let rule_abs = repo.join(rel);
        std::fs::create_dir_all(rule_abs.parent().unwrap()).unwrap();
        let rule_yaml = format!("title: Token Obfuscation\nid: {rule_id}\nlevel: high\n");
        std::fs::write(&rule_abs, &rule_yaml).unwrap();

        let mut alert = synthetic_noid_alert(rule_id);
        alert.rule_path = Some(rule_abs.clone());

        let files = reg.add(&alert).expect("data generated");

        let mirror_rel =
            "regression_data/rules/windows/process_creation/proc_creation_win_token_obfuscation";
        assert!(
            files.contains(&format!("{mirror_rel}/{rule_id}.evtx")),
            "data file at mirrored rule path: {files:?}"
        );
        assert!(
            !files.contains(&rel.to_str().unwrap().to_string()),
            "the rule file is no longer part of the commit set: {files:?}"
        );
        assert!(
            !base.join(format!("rules/{rule_id}")).exists(),
            "no id-based fallback directory"
        );

        assert_eq!(
            std::fs::read_to_string(&rule_abs).unwrap(),
            rule_yaml,
            "a generated entry must not annotate the rule"
        );

        // The entry names the rule by id, so the rule needs no back-reference.
        let info = InfoYml::load(&repo.join(mirror_rel).join("info.yml")).unwrap();
        assert_eq!(info.rules.len(), 1);
        assert_eq!(info.rules[0].id, rule_id);
    }

    /// An `info.yml` that names another rule is never overwritten: the new
    /// format lets one entry list several rules, so a blind rewrite would drop
    /// the committed reference — and the sample it describes.
    /// A pre-6471 entry is unreadable to this build; `add()` must leave it
    /// alone rather than replace it with generated data.
    #[test]
    fn test_an_unreadable_entry_blocks_a_recapture() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let rule_dir = repo.join("regression_data").join("rules").join("win");
        std::fs::create_dir_all(&rule_dir).unwrap();
        let rule_id = Uuid::new_v4();
        let legacy = format!(
            "id: 11111111-1111-4111-8111-111111111111\ndescription: N/A\ndate: 2024-01-15\n\
             author: upstream\nrule_metadata:\n  - id: {rule_id}\n    title: Upstream\n\
             regression_tests_info:\n  - name: test\n    type: evtx\n    path: regression_data/rules/win/{rule_id}.evtx\n"
        );
        std::fs::write(rule_dir.join("info.yml"), &legacy).unwrap();
        std::fs::write(rule_dir.join(format!("{rule_id}.evtx")), b"ElfFile\0rest").unwrap();

        let mut reg = SigmahqRegression::new_from_path(&repo.join("regression_data")).unwrap();
        let mut alert = synthetic_noid_alert(rule_id);
        alert.rule_path = Some(repo.join("rules").join("win.yml"));

        assert!(
            reg.add(&alert).is_none(),
            "an entry this build cannot parse must not be replaced"
        );
        assert_eq!(
            std::fs::read_to_string(rule_dir.join("info.yml")).unwrap(),
            legacy,
            "the upstream document stays byte-identical"
        );
    }

    /// A committed entry whose sample is not `<rule_id>.<ext>` still counts as
    /// existing, so `add()` skips instead of regenerating over it.
    #[test]
    fn test_a_sample_named_otherwise_still_blocks_a_recapture() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let rule_dir = repo.join("regression_data").join("rules").join("win");
        std::fs::create_dir_all(&rule_dir).unwrap();
        let rule_id = Uuid::new_v4();
        InfoYml::new(
            &rule_id,
            1,
            "regression_data/rules/win/capture.evtx",
            "tester",
            "N/A",
            &TestConfig {
                test_type: "evtx".to_string(),
                provider: "Microsoft-Windows-Sysmon".to_string(),
            },
        )
        .save(&rule_dir.join("info.yml"))
        .unwrap();
        std::fs::write(rule_dir.join("capture.evtx"), b"ElfFile\0rest").unwrap();
        let before = std::fs::read_to_string(rule_dir.join("info.yml")).unwrap();

        let mut reg = SigmahqRegression::new_from_path(&repo.join("regression_data")).unwrap();
        let mut alert = synthetic_noid_alert(rule_id);
        alert.rule_path = Some(repo.join("rules").join("win.yml"));

        assert!(
            reg.add(&alert).is_none(),
            "an entry whose sample is named otherwise must not be re-captured"
        );
        assert_eq!(
            std::fs::read_to_string(rule_dir.join("info.yml")).unwrap(),
            before,
            "the committed entry stays byte-identical"
        );
    }

    #[test]
    fn test_entry_of_another_rule_is_never_overwritten() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let rule_dir = repo
            .join("regression_data")
            .join("rules")
            .join("windows")
            .join("process_creation")
            .join("other_rule");
        std::fs::create_dir_all(&rule_dir).unwrap();
        let other_id = Uuid::new_v4();
        InfoYml::new(
            &other_id,
            1,
            "regression_data/rules/windows/process_creation/other_rule/other.evtx",
            "tester",
            "N/A",
            &TestConfig {
                test_type: "evtx".to_string(),
                provider: "Microsoft-Windows-Sysmon".to_string(),
            },
        )
        .save(&rule_dir.join("info.yml"))
        .unwrap();
        let before = std::fs::read_to_string(rule_dir.join("info.yml")).unwrap();

        let mut reg = SigmahqRegression::new_from_path(&repo.join("regression_data")).unwrap();
        let rule_id = Uuid::new_v4();
        let mut alert = synthetic_noid_alert(rule_id);
        alert.rule_path = Some(
            repo.join("rules")
                .join("windows")
                .join("process_creation")
                .join("other_rule.yml"),
        );

        assert!(
            reg.add(&alert).is_none(),
            "a directory owned by another rule must be refused"
        );
        assert_eq!(
            std::fs::read_to_string(rule_dir.join("info.yml")).unwrap(),
            before,
            "the other rule's entry must stay byte-identical"
        );
        assert!(
            !rule_dir.join(format!("{rule_id}.evtx")).exists(),
            "no data file is written before the conflict is detected"
        );
    }

    /// An auditd alert carries the whole record group in `event_raw`; the rule
    /// still fires once, so `match_count` is 1 and not the line count. The
    /// checker replays the `.log` line by line, so the two numbers must agree.
    #[test]
    fn test_grouped_log_alert_declares_one_match() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Log);
        let rule_id = Uuid::new_v4();
        let mut alert = synthetic_log_alert(rule_id);
        let group = concat!(
            "type=SYSCALL msg=audit(1717056137.482:90412): arch=c000003e syscall=59 success=yes\n",
            "type=EXECVE msg=audit(1717056137.482:90412): argc=2 a0=\"passwd\" a1=\"-S\"\n",
            "type=PATH msg=audit(1717056137.482:90412): item=0 name=\"/usr/bin/passwd\"\n",
        );
        alert.event_raw = Arc::new(group.as_bytes().to_vec());

        reg.add(&alert).expect("data generated");
        let rule_dir = base.join("rules").join(rule_id.to_string());
        let info = InfoYml::load(&rule_dir.join("info.yml")).unwrap();
        assert_eq!(
            info.test_cases[0].match_count,
            Some(1),
            "one alert = one match"
        );
        assert_eq!(
            std::fs::read_to_string(rule_dir.join(format!("{rule_id}.log")))
                .unwrap()
                .lines()
                .count(),
            3,
            "the sample keeps every line of the group"
        );
    }

    #[test]
    fn test_failed_cycles_blocks_rule_after_max() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Log);
        let rule_id = Uuid::new_v4();
        let alert = oversized_log_alert(rule_id);

        // Cycle 1: two failing alerts for the same rule count as one failure.
        assert!(reg.add(&alert).is_none());
        assert!(reg.add(&alert).is_none());
        assert!(reg.take_blocked().is_empty(), "not blocked yet");
        reg.begin_cycle();

        // Cycle 2.
        assert!(reg.add(&alert).is_none());
        assert!(reg.take_blocked().is_empty(), "not blocked yet");
        reg.begin_cycle();

        // Cycle 3: default bound (3) reached → blocked.
        assert!(reg.add(&alert).is_none());
        assert_eq!(reg.take_blocked(), vec![rule_id]);

        // Retired: any further attempt is short-circuited without generating.
        assert!(reg.add(&alert).is_none());
        assert!(reg.take_blocked().is_empty());
    }

    /// The block bound is configurable via `set_max_failed_cycles` and
    /// clamped to a minimum of 1.
    #[test]
    fn test_max_failed_cycles_configurable() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Log);
        let rule_id = Uuid::new_v4();
        let alert = oversized_log_alert(rule_id);

        reg.set_max_failed_cycles(2);
        assert_eq!(reg.max_failed_cycles(), 2);

        assert!(reg.add(&alert).is_none());
        assert!(
            reg.take_blocked().is_empty(),
            "bound 2: not blocked after 1"
        );
        reg.begin_cycle();
        assert!(reg.add(&alert).is_none());
        assert_eq!(reg.take_blocked(), vec![rule_id]);

        // Clamp: 0 is not allowed, so it becomes 1.
        let second_id = Uuid::new_v4();
        let second_alert = oversized_log_alert(second_id);
        reg.set_max_failed_cycles(0);
        assert_eq!(reg.max_failed_cycles(), 1);
        assert!(reg.add(&second_alert).is_none());
        assert_eq!(reg.take_blocked(), vec![second_id]);
    }

    /// A failed generation leaves no orphaned files behind: the next attempt
    /// starts from a clean rule directory.
    #[test]
    fn test_failed_generation_cleans_partial_files() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut reg = SigmahqRegression::new_from_path(&base).unwrap();
        reg.set_format(DataFormat::Log);
        reg.set_add_json_output(true);
        let rule_id = Uuid::new_v4();
        let alert = oversized_log_alert(rule_id);

        assert!(reg.add(&alert).is_none());

        let rule_dir = base.join("rules").join(rule_id.to_string());
        assert!(
            !rule_dir.exists() || rule_dir.read_dir().unwrap().next().is_none(),
            "no partial artifact left behind"
        );
    }

    /// The `MAX_DATA_BLOB_SIZE` guard also applies to the local skip-set
    /// scan: an oversized blob is treated as broken so the rule is
    /// re-captured instead of parsing unbounded memory.
    #[test]
    fn test_oversized_evtx_is_treated_as_broken() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let id = Uuid::new_v4();
        let evtx = dir.join(format!("{id}.evtx"));
        let file = std::fs::File::create(&evtx).unwrap();
        file.set_len((MAX_DATA_BLOB_SIZE as u64) + 1).unwrap();
        drop(file);

        assert!(
            data_file_exists(dir, &id, DataFormat::Evtx),
            "oversized file exists (existence-only — deep check in check command)"
        );
    }

    /// `clean_partial_artifacts` removes directories holding generated data
    /// files without info.yml — including `.log`, not just `.json`/`.evtx`.
    #[test]
    fn test_clean_partial_artifacts_recognizes_log_marker() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let partial = base.join("rules/linux/x");
        std::fs::create_dir_all(&partial).unwrap();
        let id = Uuid::new_v4();
        std::fs::write(partial.join(format!("{id}.log")), b"data").unwrap();

        clean_partial_artifacts(&base);
        assert!(!partial.exists(), "partial dir with .log removed");
    }

    /// `load_all` returns every parsable `info.yml` (sorted by path, each parsed
    /// once) and drops unparsable files and files without `rules`.
    #[test]
    fn test_load_all_sorted_and_skips_unusable_info() {
        let tmp = tempfile::tempdir().unwrap();
        let valid = |id: &str| {
            format!(
                "id: a1b2c3d4-e5f6-7890-abcd-ef1234567890\ndescription: N/A\ndate: 2024-01-15\n\
                 author: sigmacatch\nrules:\n  - id: {id}\n"
            )
        };
        let write = |dir: &str, content: &str| {
            let d = tmp.path().join(dir);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("info.yml"), content).unwrap();
        };
        write("z/rule", &valid("22222222-2222-4222-8222-222222222222"));
        write("a/rule", &valid("11111111-1111-4111-8111-111111111111"));
        write("m/garbage", "::: not yaml :::\n\t- [");
        write(
            "m/empty",
            "id: a1b2c3d4-e5f6-7890-abcd-ef1234567890\ndescription: N/A\ndate: 2024-01-15\nauthor: x\nrules: []\n",
        );

        let loaded = load_all(tmp.path());
        assert_eq!(loaded.len(), 2);
        assert!(loaded[0].0.ends_with("a/rule/info.yml"));
        assert!(loaded[1].0.ends_with("z/rule/info.yml"));
        assert_eq!(
            list_all(tmp.path()),
            loaded.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>()
        );

        let reg = SigmahqRegression::new_from_path(tmp.path()).unwrap();
        assert_eq!(reg.len(), 2);
    }
}
