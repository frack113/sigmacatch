// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Per-rule regression data of one cycle and the files it writes.

use sigma_regression::info::{InfoYml, TestConfig};
use sigmacatch_core::regression::{
    DataFormat, RegressionError, Result, data_file_present, resolve_entry_data_files,
};
use sigmacatch_core::types::{Alert, RegressionHeader};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Make a channel/provider name safe as a file name, encoding path separators
/// the way SigmaHQ regression paths spell them (`%4` for `/`, `%5C` for `\`).
pub(crate) fn sanitize_path_component(name: &str) -> String {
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
pub(crate) enum Occupancy {
    /// No entry, or an entry for another rule.
    Absent,
    /// An entry this rule owns and whose sample is on disk.
    Owned,
    /// An `info.yml` this build cannot parse: never replace it.
    Unreadable,
}

pub(crate) struct RegressionData {
    header: RegressionHeader,
    alerts: Vec<Alert>,
    output_path: PathBuf,
    rule_rel_path: Option<PathBuf>,
    author: Option<String>,
    description: Option<String>,
    pub(crate) format: DataFormat,
    add_json_output: bool,
}

impl RegressionData {
    pub(crate) fn for_rule(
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

    pub(crate) fn add_alert(&mut self, alert: Alert) {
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

    pub(crate) fn sigma_rel_dir(&self) -> Option<String> {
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
    /// An `info.yml` this build cannot parse is **occupied**: replacing it
    /// would destroy committed data the writer never understood. Measured on a
    /// stock SigmaHQ clone before this guard: 60 upstream entries overwritten
    /// in one pass. A pre-6471 entry is read through its legacy keys (see
    /// [`InfoYml::load`]) and owned like any other when its rule and sample
    /// resolve.
    pub(crate) fn occupancy(&self) -> Occupancy {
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
    pub(crate) fn generate(&self) -> Result<()> {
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
