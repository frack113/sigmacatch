// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Results and their renderings: console table, GitHub annotations, step summary.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use uuid::Uuid;

use crate::args::VERSION;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CheckFail {
    pub(crate) rule_name: String,
    pub(crate) error: String,
}

/// Hit count of one (test case, rule) check. Carried in the JSON payload so a
/// count mismatch can be diagnosed from the numbers without rewriting the
/// entry's `match_count`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct CaseCount {
    pub(crate) test: String,
    pub(crate) rule_id: Uuid,
    pub(crate) hits: usize,
    pub(crate) expected: Option<usize>,
    pub(crate) passed: bool,
}

/// Counters and output of one regression entry, so entries can be evaluated in
/// parallel and still be reported in index order.
#[derive(Default)]
pub(crate) struct EntryResult {
    pub(crate) total: usize,
    pub(crate) passed: usize,
    pub(crate) skipped: usize,
    pub(crate) failed: Vec<CheckFail>,
    pub(crate) cases: Vec<CaseCount>,
}

/// One `info.yml` on disk and every failure found in it.
pub(crate) struct ReportFile {
    pub(crate) path: String,
    pub(crate) status: &'static str,
    pub(crate) errors: Vec<String>,
}

/// Group the flat check-level failures by `info.yml` path, over every
/// `info.yml` candidate found on disk (including ones that failed to parse).
/// `skipped_counts` holds the number of skipped checks per file path.
pub(crate) fn report_files(
    candidates: &[String],
    failed: &[CheckFail],
    failed_files: &[Option<String>],
    skipped_counts: &BTreeMap<String, usize>,
) -> Vec<ReportFile> {
    let mut errors: BTreeMap<String, Vec<String>> =
        candidates.iter().map(|p| (p.clone(), Vec::new())).collect();
    for (fail, file) in failed.iter().zip(failed_files) {
        errors
            .entry(
                file.clone()
                    .unwrap_or_else(|| "<unknown info.yml>".to_string()),
            )
            .or_default()
            .push(fail.error.clone());
    }
    // Keep the failures attached to paths outside the candidate list too:
    // they must never vanish from the failure table.
    let mut paths: Vec<String> = errors.keys().cloned().collect();
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let file_errors = errors.remove(&path).unwrap_or_default();
            let status = if !file_errors.is_empty() {
                "FAIL"
            } else if skipped_counts.get(&path).copied().unwrap_or(0) > 0 {
                "SKIP"
            } else {
                "VALID"
            };
            ReportFile {
                path,
                status,
                errors: file_errors,
            }
        })
        .collect()
}

/// The console report: a table of failures (or every file with `--full-report`)
/// and one `Y/X Pass` line that is the exact CI criterion.
pub(crate) fn console_report(files: &[ReportFile], full_report: bool, warnings: usize) -> String {
    let total = files.len();
    let failed = files.iter().filter(|f| f.status == "FAIL").count();
    let skipped = files.iter().filter(|f| f.status == "SKIP").count();
    let valid = total - failed;
    let pass_rate = if total > 0 {
        (valid as f64 / total as f64) * 100.0
    } else {
        0.0
    };
    let cell = |v: &str| v.replace('|', "\\|").replace(['\r', '\n'], " ");
    let mut out = format!("regressiondata-check {VERSION}\n");
    out.push_str(&format!(
        "{valid}/{total} Pass ({pass_rate:.1}%) — {failed} failed, {skipped} skipped"
    ));
    if warnings > 0 {
        let label = if warnings == 1 { "warning" } else { "warnings" };
        out.push_str(&format!(", {warnings} {label}"));
    }
    out.push_str("\n\n| Path (info.yml) | Status | Error |\n|---|---|---|\n");
    for file in files {
        if file.status != "FAIL" && !full_report {
            continue;
        }
        if file.errors.is_empty() {
            out.push_str(&format!("| {} | {} |  |\n", cell(&file.path), file.status));
        } else {
            for error in &file.errors {
                out.push_str(&format!(
                    "| {} | {} | {} |\n",
                    cell(&file.path),
                    file.status,
                    cell(error)
                ));
            }
        }
    }
    out
}

/// A path as a GitHub annotation expects it: relative to the working
/// directory, without the leading `./`.
pub(crate) fn display_path(path: &Path) -> String {
    path.strip_prefix(".").unwrap_or(path).display().to_string()
}

/// Escape the message of a GitHub Actions workflow command.
pub(crate) fn escape_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// Escape a property (`file=`, `title=`) of a GitHub Actions workflow command.
pub(crate) fn escape_property(s: &str) -> String {
    escape_data(s).replace(':', "%3A").replace(',', "%2C")
}

/// One `::error` workflow command; GitHub shows it on the `info.yml` when the
/// file is known.
pub(crate) fn github_annotation(fail: &CheckFail, file: Option<&str>) -> String {
    let title = escape_property(&fail.rule_name);
    let message = escape_data(&fail.error);
    match file {
        Some(file) => format!(
            "::error file={},title={title}::{message}",
            escape_property(file)
        ),
        None => format!("::error title={title}::{message}"),
    }
}

/// What the step summary reports.
pub(crate) struct RunSummary<'a> {
    pub(crate) valid: usize,
    pub(crate) total_files: usize,
    pub(crate) failed: &'a [CheckFail],
    pub(crate) failed_files: &'a [Option<String>],
    /// Number of `info.yml` files whose status is `SKIP`: at least one skipped
    /// check and no failure (file-level, like `valid` and `total_files`).
    pub(crate) skipped_files: usize,
    pub(crate) warnings: usize,
}

/// Failures listed in the step summary; the rest is counted. GitHub caps a
/// summary at 1 MiB.
pub(crate) const SUMMARY_MAX_FAILURES: usize = 200;

/// The Markdown appended to `$GITHUB_STEP_SUMMARY`.
pub(crate) fn step_summary(s: &RunSummary<'_>) -> String {
    let cell = |v: &str| v.replace('|', "\\|").replace(['\r', '\n'], " ");
    let pass_rate = if s.total_files > 0 {
        (s.valid as f64 / s.total_files as f64) * 100.0
    } else {
        0.0
    };
    let failed_count = s.total_files - s.valid;
    let warning_label = if s.warnings == 1 {
        "warning"
    } else {
        "warnings"
    };
    let mut out = format!(
        "## regressiondata-check {VERSION}\n\n\
         {}/{} Pass ({:.1}%) — {} failed, {} skipped, {} {}\n\n\
         | Valid | Total (info.yml) | Skipped | Warnings |\n\
         |---|---|---|---|\n\
         | {} | {} | {} | {} |\n",
        s.valid,
        s.total_files,
        pass_rate,
        failed_count,
        s.skipped_files,
        s.warnings,
        warning_label,
        s.valid,
        s.total_files,
        s.skipped_files,
        s.warnings
    );
    if !s.failed.is_empty() {
        out.push_str("\n### Failures\n\n| Rule | File | Error |\n|---|---|---|\n");
        for (f, file) in s
            .failed
            .iter()
            .zip(s.failed_files)
            .take(SUMMARY_MAX_FAILURES)
        {
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                cell(&f.rule_name),
                file.as_deref().map(cell).unwrap_or_default(),
                cell(&f.error)
            ));
        }
        if s.failed.len() > SUMMARY_MAX_FAILURES {
            out.push_str(&format!(
                "\n…and {} more, see the step log.\n",
                s.failed.len() - SUMMARY_MAX_FAILURES
            ));
        }
    }
    out.push('\n');
    out
}
