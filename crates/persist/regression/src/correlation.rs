// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Correlation firings: one data file per contributing Path plus an
//! `info.yml` naming the correlation rule.

use crate::SigmahqRegression;
use crate::writer::sanitize_path_component;
use sigma_regression::info::{InfoYml, SamplePath, TestConfig};
use sigmacatch_core::regression::{
    DataFormat, Result, clean_path, data_file_present, resolve_entry_data_files,
};
use sigmacatch_core::types::Alert;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use tracing::{error, info, info_span, warn};
use uuid::Uuid;

/// A capture step refused the correlation; the reason is already logged and
/// the caller counts the failure.
struct Refused;

/// What [`SigmahqRegression::capture_correlation`] did.
enum Capture {
    /// The entry was written; these files go into the commit.
    Written(Vec<String>),
    /// The rule already owns a complete entry: nothing to write.
    AlreadyCaptured,
}

/// Where a correlation's entry lives.
struct EntryDir {
    /// The rule's path relative to the sigma root, without its extension,
    /// when the rule file lives under it.
    rel_path: Option<PathBuf>,
    /// The entry directory on disk.
    dir: PathBuf,
}

impl EntryDir {
    fn new(alert: &Alert, output_path: &Path) -> Self {
        let sigma_repo_path = output_path.parent().unwrap_or_else(|| Path::new("sigma"));
        let rel_path = alert.rule_path.as_ref().and_then(|p| {
            clean_path(p)
                .strip_prefix(clean_path(sigma_repo_path))
                .ok()
                .map(|rel| rel.with_extension(""))
        });
        let dir = match &rel_path {
            Some(rel_path) => output_path.join(rel_path),
            None => output_path.join("rules").join(alert.rule_id.to_string()),
        };
        Self {
            rel_path,
            dir: sigma_regression::long_path(&dir),
        }
    }

    /// The entry directory as `info.yml` and the commit name it.
    fn sigma_dir(&self, rule_id: &Uuid) -> String {
        self.rel_path
            .as_ref()
            .map(|rel_path| {
                format!(
                    "regression_data/{}",
                    rel_path.display().to_string().replace('\\', "/")
                )
            })
            .unwrap_or_else(|| format!("regression_data/rules/{rule_id}"))
    }
}

/// The contributing events, checked and grouped into one data file per Path.
struct Sample<'a> {
    fmt: DataFormat,
    provider: String,
    groups: Vec<(String, Vec<&'a Alert>)>,
}

impl SigmahqRegression {
    /// Record a correlation firing: write one data file per Path (channel,
    /// log source or provider) plus an `info.yml` that names only the
    /// correlation rule with `path` as a list when there are several files (a
    /// scalar string for a single one) and `match_count: 1`.
    pub(crate) fn add_correlation(&mut self, alert: &Alert) -> Option<Vec<String>> {
        let output_path = self.output_path.clone()?;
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
        match self.capture_correlation(alert, &output_path) {
            Ok(Capture::Written(files)) => Some(files),
            // Already captured: the caller must still mark it captured and
            // release its base rules.
            Ok(Capture::AlreadyCaptured) => {
                self.retired.insert(*rule_id);
                Some(Vec::new())
            }
            Err(Refused) => {
                self.note_generation_failure(rule_id);
                None
            }
        }
    }

    fn capture_correlation(
        &mut self,
        alert: &Alert,
        output_path: &Path,
    ) -> std::result::Result<Capture, Refused> {
        let rule_id = &alert.rule_id;
        let Some(contributing) = alert.contributing.as_deref().filter(|e| !e.is_empty()) else {
            warn!(
                "Correlation {:?} has no contributing events — refusing to write an empty sample",
                alert.rule_title
            );
            return Err(Refused);
        };
        let entry = EntryDir::new(alert, output_path);
        if self.entry_already_captured(rule_id, &entry.dir)? {
            return Ok(Capture::AlreadyCaptured);
        }
        let sample = self.prepare_sample(alert, contributing)?;

        let _gen_span = info_span!("generate", rule_id = %rule_id).entered();
        let dir_existed = entry.dir.exists();
        if let Err(e) = std::fs::create_dir_all(&entry.dir) {
            error!("Failed to create rule directory {:?}: {e}", entry.dir);
            return Err(Refused);
        }
        let json_ndjson = sample.fmt == DataFormat::Json
            && sample.groups.iter().any(|(_, group_alerts)| {
                group_alerts
                    .iter()
                    .map(|alert| alert.event_json_raw_all.as_ref().map_or(1, |all| all.len()))
                    .sum::<usize>()
                    > 1
            });
        let mut written: Vec<PathBuf> = Vec::new();
        if let Err(e) = write_sample_files(&sample, &entry.dir, json_ndjson, &mut written) {
            cleanup_correlation_files(&written, &entry.dir, dir_existed);
            error!("Failed to generate correlation regression for {rule_id}: {e}");
            return Err(Refused);
        }

        let rel_dir = entry.sigma_dir(rule_id);
        let sigma_paths: Vec<String> = sample
            .groups
            .iter()
            .map(|(file_name, _)| format!("{rel_dir}/{file_name}"))
            .collect();
        let ext = sample.fmt.ext();
        let test_type = if sample.fmt == DataFormat::Json && json_ndjson {
            "ndjson"
        } else {
            ext
        };
        let info = self.correlation_info(alert, &sigma_paths, test_type, sample.provider);
        let info_path = sigma_regression::long_path(&entry.dir.join("info.yml"));
        if let Err(e) = info.save(&info_path) {
            cleanup_correlation_files(&written, &entry.dir, dir_existed);
            error!("Failed to generate correlation regression info.yml for {rule_id}: {e}");
            return Err(Refused);
        }

        self.retired.insert(*rule_id);
        info!("Correlation {rule_id} retired from the correlation engine");
        tracing::info!(
            "Generated regression data ({ext}) for correlation {:?} ({} events, {} files)",
            rule_id,
            contributing.len(),
            sample.groups.len()
        );
        let mut files = sigma_paths;
        files.push(format!("{rel_dir}/info.yml"));
        Ok(Capture::Written(files))
    }

    /// Existing entry guard: never overwrite another rule's `info.yml`, and
    /// never replace a complete entry this rule already owns (`Ok(true)`).
    fn entry_already_captured(
        &mut self,
        rule_id: &Uuid,
        rule_dir: &Path,
    ) -> std::result::Result<bool, Refused> {
        let existing_info = rule_dir.join("info.yml");
        if !existing_info.exists() {
            return Ok(false);
        }
        let Ok(existing) = InfoYml::load(&existing_info) else {
            if self.unreadable_entries.insert(*rule_id) {
                warn!(
                    "Correlation {rule_id}: the committed entry cannot be read by this build — left untouched"
                );
            }
            // Counted as a failure so the correlation is eventually blocked
            // and its base rules released.
            return Err(Refused);
        };
        let ours = existing.rules.iter().any(|r| r.id == *rule_id);
        let complete = resolve_entry_data_files(&existing_info, &existing).is_some_and(|samples| {
            !samples.is_empty() && samples.iter().all(|sample| data_file_present(sample))
        });
        if ours && complete {
            return Ok(true);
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
            return Err(Refused);
        }
        Ok(false)
    }

    /// Check the contributing events (one format, a time-zone-independent
    /// replay, a provider, bounded Evtx/Log sizes) and group them by Path.
    fn prepare_sample<'a>(
        &self,
        alert: &Alert,
        contributing: &'a [Alert],
    ) -> std::result::Result<Sample<'a>, Refused> {
        let rule_id = &alert.rule_id;
        let first = &contributing[0];
        let fmt = self.format.for_alert(first);
        if contributing.iter().any(|a| self.format.for_alert(a) != fmt) {
            error!(
                "Correlation {:?} spans several formats ({:?} and others) — formats are never mixed; capture refused",
                alert.rule_title, fmt
            );
            return Err(Refused);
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
            return Err(Refused);
        }
        let provider = fmt.resolve_provider(first).map_err(|e| {
            error!("Failed to generate correlation regression for {rule_id}: {e}");
            Refused
        })?;
        let bounded = matches!(fmt, DataFormat::Evtx | DataFormat::Log);
        if bounded
            && contributing
                .iter()
                .any(|event| event.event_raw.len() > fmt.max_blob_size())
        {
            error!(
                "Correlation {:?} event exceeds {} MiB — refusing to write",
                alert.rule_title,
                fmt.max_blob_size() / 1024 / 1024
            );
            return Err(Refused);
        }
        let groups = group_contributing(fmt, contributing).map_err(|reason| {
            error!("Correlation {:?}: {reason}", alert.rule_title);
            Refused
        })?;
        // Each Path file is bounded like a single-event blob for Evtx and Log
        // formats: the checker rejects a larger sample. JSON events are sized
        // per event by the engine instead.
        if bounded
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
            return Err(Refused);
        }
        Ok(Sample {
            fmt,
            provider,
            groups,
        })
    }

    /// The `info.yml` naming only the correlation rule, with `path` as a list
    /// when the sample spans several files and `match_count: 1`.
    fn correlation_info(
        &self,
        alert: &Alert,
        sigma_paths: &[String],
        test_type: &str,
        provider: String,
    ) -> InfoYml {
        let author = if self.author.is_empty() {
            "Sigma Regression Generator"
        } else {
            self.author.as_str()
        };
        let mut info = InfoYml::new(
            &alert.rule_id,
            1,
            &sigma_paths[0],
            author,
            alert.description.as_deref().unwrap_or("N/A"),
            &TestConfig {
                test_type: test_type.to_string(),
                provider,
            },
        );
        if sigma_paths.len() > 1 {
            info.test_cases[0].path = SamplePath::from(sigma_paths.to_vec());
        }
        info
    }
}

/// Write one data file per Path group into `rule_dir`, recording each file in
/// `written` as soon as it exists so a failure can remove them.
fn write_sample_files(
    sample: &Sample<'_>,
    rule_dir: &Path,
    json_ndjson: bool,
    written: &mut Vec<PathBuf>,
) -> Result<()> {
    for (file_name, group_alerts) in &sample.groups {
        let path = sigma_regression::long_path(&rule_dir.join(file_name));
        match sample.fmt {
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
}

/// True when a sample mixes dateless lines with timed events and the capture
/// host is not on UTC: the replay reads dateless lines in UTC, so it would not
/// reproduce the capture.
pub(crate) fn replay_depends_on_time_zone(contributing: &[Alert], host_is_utc: bool) -> bool {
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
