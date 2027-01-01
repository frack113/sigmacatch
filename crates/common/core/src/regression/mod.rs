// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Shared regression-data vocabulary, discovery and output seams.
//!
//! The state machine and the file writers live in `sigmacatch-output-regression`
//! and `sigmacatch-output-evtx`; this module keeps only what the runner, the
//! diagnostics and the output crates need: [`DataFormat`], the output seams,
//! cheap on-disk discovery and cleanup.

mod format;
mod sink;

pub use format::{DATA_EXTENSIONS, DataFormat, MAX_DATA_BLOB_SIZE};
pub use sink::{RegressionSink, RegressionSinkFactory};

// The schema, its canonical layout and the log-type vocabulary belong to
// `sigma-regression`; re-exported so existing paths keep working.
pub use sigma_regression::{info, logtype, long_path};

use rayon::prelude::*;
use sigma_regression::InfoYml;
use std::path::{Path, PathBuf};
use tracing::{info, warn};
use uuid::Uuid;

/// Errors produced while generating, reading or writing regression data.
#[derive(Debug, thiserror::Error)]
pub enum RegressionError {
    /// Filesystem failure.
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization/deserialization failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// YAML could not be parsed or serialized.
    #[error("yaml error: {0}")]
    Yaml(String),
    /// Structural contract violated by the data itself.
    #[error("{0}")]
    Invalid(String),
    /// EVTX export could not produce usable data for a rule this cycle;
    /// the rule is skipped and re-captured on a later cycle.
    #[error("{0}")]
    Export(String),
}

/// Crate-local result alias over [`RegressionError`].
pub type Result<T> = std::result::Result<T, RegressionError>;

impl From<sigma_regression::Error> for RegressionError {
    fn from(error: sigma_regression::Error) -> Self {
        match error {
            sigma_regression::Error::Io(error) => Self::Io(error),
            sigma_regression::Error::Yaml(message) => Self::Yaml(message),
            sigma_regression::Error::Invalid(message) => Self::Invalid(message),
        }
    }
}

/// True when the rule's committed data file exists and is non-empty.
pub fn data_file_exists(dir: &Path, rule_id: &Uuid, format: DataFormat) -> bool {
    let candidate = long_path(&dir.join(format!("{rule_id}.{ext}", ext = format.ext())));
    data_file_present(&candidate)
}

/// True when `path` exists and holds at least one byte.
pub fn data_file_present(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.len() > 0)
}

/// Whether the entry described by `info` at `info_path` holds usable data.
///
/// Every sample the entry declares must be present and non-empty: a
/// half-written entry is not data. `format` also requires each sample to be
/// in that format; `None` accepts any format sigmacatch recognises. The sample
/// is resolved through `test_cases[].path`; an older entry that names its
/// data only by rule id has the file of the format next to `info.yml`.
///
/// The coverage report and the runner's skip set both ask this question:
/// the report with any format, the runner with the format of its host.
pub fn entry_has_usable_data(info_path: &Path, info: &InfoYml, format: Option<DataFormat>) -> bool {
    let Some(samples) = entry_samples(info_path, info, format) else {
        return false;
    };
    !samples.is_empty()
        && samples.iter().all(|sample| {
            let in_format = match format {
                None => is_data_file(sample),
                Some(format) => sample
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case(format.ext())),
            };
            in_format && data_file_present(sample)
        })
}

/// The rule ids with usable regression data under `dir`: every rule an entry
/// names when the entry has usable data in `format` (`None`: any format).
pub fn covered_rule_ids(dir: &Path, format: Option<DataFormat>) -> Vec<Uuid> {
    load_all(dir)
        .into_iter()
        .filter(|(path, info)| entry_has_usable_data(path, info, format))
        .flat_map(|(_, info)| info.rules.iter().map(|rule| rule.id).collect::<Vec<Uuid>>())
        .collect()
}

/// Rule ids with committed, non-empty regression data under `dir`, whatever
/// the sample format (`.evtx`, `.log`, `.raw`, `.json`/NDJSON): what the
/// coverage report counts. See [`entry_has_usable_data`].
pub fn committed_rule_ids(dir: &Path) -> Vec<Uuid> {
    covered_rule_ids(dir, None)
}

/// True when `path` carries one of the recognised data-file extensions.
fn is_data_file(path: &Path) -> bool {
    path.extension().is_some_and(|ext| {
        DATA_EXTENSIONS
            .iter()
            .any(|known| ext.eq_ignore_ascii_case(known))
    })
}

/// Drop `.` and `..` components from a path before it is joined or written.
pub fn clean_path(p: &Path) -> PathBuf {
    p.components()
        .filter(|c| {
            !matches!(
                c,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
        .collect()
}

/// First existing data file for `rule_id`, in validation-precedence order.
pub fn resolve_data_file(dir: &Path, rule_id: &Uuid) -> Option<PathBuf> {
    DATA_EXTENSIONS
        .iter()
        .map(|ext| dir.join(format!("{rule_id}.{ext}")))
        .find(|candidate| candidate.exists())
}

/// Parse a JSON export that is either a single document or newline-delimited
/// JSON. Returns `None` if the bytes hold no value or any value is malformed.
pub fn parse_json_stream(bytes: &[u8]) -> Option<Vec<serde_json::Value>> {
    let values: Vec<serde_json::Value> = serde_json::Deserializer::from_slice(bytes)
        .into_iter()
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()?;
    (!values.is_empty()).then_some(values)
}

/// Resolve a `test_cases[].path` the way the upstream runner's
/// `get_absolute_path` does: an absolute path is taken as-is, a relative one is
/// looked up from `base` and then from each of its ancestors. The walk-up is
/// what makes `regression_data/pipelines/x.yml` resolve whether it is joined to
/// a rule directory or to the sigma root.
pub fn resolve_declared_path(base: &Path, declared: &str) -> Option<PathBuf> {
    let candidate = Path::new(declared);
    if candidate.is_absolute() {
        return candidate.exists().then(|| candidate.to_path_buf());
    }
    let mut dir = Some(base);
    while let Some(current) = dir {
        let joined = current.join(candidate);
        if joined.exists() {
            return Some(joined);
        }
        dir = current.parent();
    }
    None
}

/// Every data file of one `info.yml`: the paths declared by its first test case
/// that resolves all of them, else `<rule_id>.<ext>` next to `info.yml` for a
/// pre-6471 entry that names its data file only by rule id — the file of
/// `format` when one is asked for, else the first one found.
///
/// A test case with a `path` list yields one entry per declared path; the entry
/// only counts as present when every file of the list is there.
pub fn resolve_entry_data_files(info_path: &Path, info: &InfoYml) -> Option<Vec<PathBuf>> {
    entry_samples(info_path, info, None)
}

/// The samples of an entry for [`entry_has_usable_data`]; see
/// [`resolve_entry_data_files`] for how they are resolved.
fn entry_samples(
    info_path: &Path,
    info: &InfoYml,
    format: Option<DataFormat>,
) -> Option<Vec<PathBuf>> {
    let dir = info_path.parent()?;
    if let Some(declared) = info.test_cases.iter().find_map(|case| {
        case.path
            .paths()
            .iter()
            .map(|declared| resolve_declared_path(dir, declared))
            .collect::<Option<Vec<PathBuf>>>()
    }) {
        return Some(declared);
    }
    let rule_id = info.rules.first()?.id;
    match format {
        Some(format) => Some(vec![
            dir.join(format!("{rule_id}.{ext}", ext = format.ext())),
        ]),
        None => resolve_data_file(dir, &rule_id).map(|path| vec![path]),
    }
}

/// First data file of one `info.yml` (see [`resolve_entry_data_files`]).
pub fn resolve_entry_data_file(info_path: &Path, info: &InfoYml) -> Option<PathBuf> {
    resolve_entry_data_files(info_path, info)?
        .into_iter()
        .next()
}

/// Recursively list every parsable `info.yml` under `dir`, sorted.
pub fn list_all(dir: &Path) -> Vec<PathBuf> {
    load_all(dir).into_iter().map(|(path, _)| path).collect()
}

/// One `info.yml` read and parsed from disk: the model and the text it was
/// parsed from, so a validator that also checks the file layout does not read
/// it a second time.
#[derive(Debug, Clone)]
pub struct LoadedInfo {
    /// The parsed entry model.
    pub info: InfoYml,
    /// The file text the model was parsed from (BOM included).
    pub raw: String,
}

/// Read and parse one `info.yml` candidate once.
///
/// `Err` carries the reason the file is not a usable entry, phrased as the
/// checker reports it (`invalid info.yml — …`).
pub fn load_candidate(path: &Path) -> std::result::Result<LoadedInfo, String> {
    let raw = std::fs::read_to_string(long_path(path))
        .map_err(|e| format!("invalid info.yml — Failed to read info.yml: {e}"))?;
    let info = InfoYml::parse(&raw).map_err(|e| format!("invalid info.yml — {e}"))?;
    Ok(LoadedInfo { info, raw })
}

/// Read and parse every candidate `info.yml` once, in parallel, in candidate
/// order: each entry carries the loaded model or the reason it is not a usable
/// entry, so a validator walking the tree once can report both.
pub fn load_candidates(
    candidates: &[PathBuf],
) -> Vec<(PathBuf, std::result::Result<LoadedInfo, String>)> {
    candidates
        .par_iter()
        .map(|path| (path.clone(), load_candidate(path)))
        .collect()
}

/// Recursively load every parsable `info.yml` under `dir` (one that declares at
/// least one `rules` entry), sorted by path. Each file is read and parsed once,
/// in parallel.
pub fn load_all(dir: &Path) -> Vec<(PathBuf, InfoYml)> {
    if !dir.exists() {
        warn!("list_all: directory does not exist: {}", dir.display());
        return Vec::new();
    }
    let mut loaded: Vec<(PathBuf, InfoYml)> = load_candidates(&list_candidates(dir))
        .into_iter()
        .filter_map(|(path, loaded)| match loaded {
            Ok(loaded) => Some((path, loaded.info)),
            Err(reason) => {
                warn!("{}: {reason} — ignored", path.display());
                None
            }
        })
        .collect();
    loaded.sort_by(|a, b| a.0.cmp(&b.0));
    loaded
}

/// Collect every `info.yml` candidate under `dir`, sorted (symlinks are not
/// followed). Unlike `load_all`, this includes files that fail to parse or
/// declare no `rules`, so a validator can put them in its denominator instead
/// of silently dropping them.
pub fn list_candidates(dir: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    walk(dir, &mut paths, 0);
    paths.sort();
    paths
}

fn walk(dir: &Path, paths: &mut Vec<PathBuf>, depth: u32) {
    if depth > 64 {
        warn!("walk: depth limit at {:?}", dir);
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        if let Ok(metadata) = path.symlink_metadata()
            && metadata.file_type().is_symlink()
        {
            continue;
        }
        if path.is_dir() {
            walk(&path, paths, depth + 1);
        } else if path.file_name().is_some_and(|n| n == "info.yml") {
            paths.push(path);
        }
    }
}

/// Remove partially written regression artifacts left by an interrupted run:
/// a rule directory that holds a regression data file but no `info.yml` is
/// deleted; directories with an `info.yml` are walked for nested ones.
pub fn clean_partial_artifacts(base: &Path) {
    if !base.exists() {
        return;
    }
    clean_recursive(base, 0);
}

const MAX_CLEAN_DEPTH: u32 = 64;

/// True when the directory holds any regression data file (`*.evtx`, `*.log`,
/// `*.raw`, `*.json`) regardless of its stem.
fn contains_data_file(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.filter_map(|e| e.ok()).any(|e| {
        let name = e.file_name();
        let name = name.to_string_lossy();
        DATA_EXTENSIONS
            .iter()
            .any(|ext| name.ends_with(&format!(".{ext}")))
    })
}

fn clean_recursive(dir: &Path, depth: u32) {
    if depth > MAX_CLEAN_DEPTH {
        warn!("clean_recursive: depth limit reached at {:?}", dir);
        return;
    }

    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            warn!("Failed to read {:?}: {}", dir, e);
            return;
        }
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        if let Ok(metadata) = path.symlink_metadata()
            && metadata.file_type().is_symlink()
        {
            warn!("Skipping symlink at {:?}", path);
            continue;
        }
        if path.is_dir() {
            let has_info = path.join("info.yml").exists();
            if !has_info {
                if !contains_data_file(&path) {
                    clean_recursive(&path, depth + 1);
                    continue;
                }
                match std::fs::remove_dir_all(&path) {
                    Ok(()) => info!("Cleaned partial regression dir {:?}", path),
                    Err(e) => warn!("Failed to clean partial regression dir {:?}: {}", path, e),
                }
            } else {
                clean_recursive(&path, depth + 1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Coverage follows the declared sample: an entry whose `path` names files
    /// other than `<rule_id>.<ext>` counts only once every file of the list is
    /// there.
    #[test]
    fn committed_ids_need_every_file_of_a_path_list() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let dir = base.join("rules").join("corr");
        std::fs::create_dir_all(&dir).unwrap();
        let id = Uuid::new_v4();
        let mut info = InfoYml::new(
            &id,
            1,
            "regression_data/rules/corr/Security.evtx",
            "tester",
            "N/A",
            &sigma_regression::info::TestConfig {
                test_type: "evtx".to_string(),
                provider: "Microsoft-Windows-Security-Auditing".to_string(),
            },
        );
        info.test_cases[0].path = sigma_regression::info::SamplePath::from(vec![
            "regression_data/rules/corr/Security.evtx".to_string(),
            "regression_data/rules/corr/System.evtx".to_string(),
        ]);
        info.save(&dir.join("info.yml")).unwrap();
        std::fs::write(dir.join("Security.evtx"), b"ElfFile\0rest").unwrap();

        assert!(
            committed_rule_ids(&base).is_empty(),
            "a half-written correlation entry is not covered"
        );
        let info_path = dir.join("info.yml");
        let loaded = InfoYml::load(&info_path).unwrap();
        assert!(resolve_entry_data_files(&info_path, &loaded).is_none());

        std::fs::write(dir.join("System.evtx"), b"ElfFile\0rest").unwrap();
        assert_eq!(committed_rule_ids(&base), vec![id]);
        assert_eq!(
            resolve_entry_data_files(&info_path, &loaded).map(|f| f.len()),
            Some(2)
        );
    }

    #[test]
    fn committed_ids_resolve_the_declared_sample() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let dir = base.join("rules").join("win");
        std::fs::create_dir_all(&dir).unwrap();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let mut info = InfoYml::new(
            &first,
            1,
            "regression_data/rules/win/capture.evtx",
            "tester",
            "N/A",
            &sigma_regression::info::TestConfig {
                test_type: "evtx".to_string(),
                provider: "Microsoft-Windows-Sysmon".to_string(),
            },
        );
        info.rules.push(sigma_regression::info::RuleRef {
            id: second,
            title: None,
        });
        info.save(&dir.join("info.yml")).unwrap();
        std::fs::write(dir.join("capture.evtx"), b"ElfFile\0rest").unwrap();

        assert_eq!(
            committed_rule_ids(&base),
            vec![first, second],
            "both rules of the entry count, from the declared sample"
        );
    }

    /// Coverage counts every data-file format sigmacatch recognises, and only
    /// those: a sample with an unknown extension is not regression data.
    #[test]
    fn committed_ids_count_every_data_format() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        for (ext, test_type) in [("log", "log"), ("json", "json"), ("raw", "raw")] {
            let dir = base.join("rules").join(ext);
            std::fs::create_dir_all(&dir).unwrap();
            let id = Uuid::new_v4();
            let data_path = format!("regression_data/rules/{ext}/capture.{ext}");
            let info = InfoYml::new(
                &id,
                1,
                &data_path,
                "tester",
                "N/A",
                &sigma_regression::info::TestConfig {
                    test_type: test_type.to_string(),
                    provider: "linux-auditd".to_string(),
                },
            );
            info.save(&dir.join("info.yml")).unwrap();
            std::fs::write(dir.join(format!("capture.{ext}")), b"{}").unwrap();
        }
        let unknown = base.join("rules").join("txt");
        std::fs::create_dir_all(&unknown).unwrap();
        let ignored = Uuid::new_v4();
        let info = InfoYml::new(
            &ignored,
            1,
            "regression_data/rules/txt/capture.txt",
            "tester",
            "N/A",
            &sigma_regression::info::TestConfig {
                test_type: "log".to_string(),
                provider: "linux-auditd".to_string(),
            },
        );
        info.save(&unknown.join("info.yml")).unwrap();
        std::fs::write(unknown.join("capture.txt"), b"not regression data").unwrap();

        let mut ids = committed_rule_ids(&base);
        ids.sort();
        assert_eq!(ids.len(), 3, "one id per recognised format: {ids:?}");
        assert!(!ids.contains(&ignored), "a .txt sample is not data");
    }

    /// One answer per entry for the coverage report (any format) and for the
    /// runner's skip set (the format of its host): a `.log`-only entry is
    /// usable data on a Linux host, an `.evtx`-only one on a Windows host, and
    /// the coverage report counts both.
    #[test]
    fn usable_data_follows_the_format_asked_for() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("regression_data");
        let mut ids = Vec::new();
        for (ext, test_type, provider) in [
            ("log", "log", "linux-auditd"),
            ("evtx", "evtx", "Microsoft-Windows-Sysmon"),
        ] {
            let dir = base.join("rules").join(ext);
            std::fs::create_dir_all(&dir).unwrap();
            let id = Uuid::new_v4();
            ids.push(id);
            let info = InfoYml::new(
                &id,
                1,
                &format!("regression_data/rules/{ext}/capture.{ext}"),
                "tester",
                "N/A",
                &sigma_regression::info::TestConfig {
                    test_type: test_type.to_string(),
                    provider: provider.to_string(),
                },
            );
            info.save(&dir.join("info.yml")).unwrap();
            std::fs::write(dir.join(format!("capture.{ext}")), b"data").unwrap();
        }
        let [log, evtx] = [ids[0], ids[1]];
        // Entries are walked in path order: `rules/evtx` before `rules/log`.
        assert_eq!(committed_rule_ids(&base), vec![evtx, log]);
        assert_eq!(covered_rule_ids(&base, Some(DataFormat::Log)), vec![log]);
        assert_eq!(covered_rule_ids(&base, Some(DataFormat::Evtx)), vec![evtx]);
        assert!(covered_rule_ids(&base, Some(DataFormat::Json)).is_empty());

        // A sample of another format is no data for the host, even present.
        let dir = base.join("rules").join("evtx");
        std::fs::copy(dir.join("capture.evtx"), dir.join(format!("{log}.evtx"))).unwrap();
        let log_dir = base.join("rules").join("log");
        let log_info = InfoYml::load(&log_dir.join("info.yml")).unwrap();
        assert!(
            !entry_has_usable_data(&log_dir.join("info.yml"), &log_info, Some(DataFormat::Evtx)),
            "a pre-6471 entry is asked for the file of its host format"
        );
        assert!(entry_has_usable_data(
            &log_dir.join("info.yml"),
            &log_info,
            None
        ));
    }
}
