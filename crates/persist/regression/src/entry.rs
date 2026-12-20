// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! One loaded regression entry: an `info.yml` and what its data files hold.

use sigma_regression::info::InfoYml;
use sigma_regression::logtype::LogType;
use sigmacatch_core::regression::resolve_entry_data_file;
use std::path::Path;
use tracing::warn;
use uuid::Uuid;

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
    pub(crate) fn from_info(info: &InfoYml, info_path: &Path) -> Self {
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
