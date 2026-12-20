// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Results and their renderings: console tags, GitHub annotations, step summary.

use std::path::Path;

use serde::Serialize;

use crate::args::VERSION;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CheckFail {
    pub(crate) rule_name: String,
    pub(crate) error: String,
}

/// Counters and output of one regression entry, so entries can be evaluated in
/// parallel and still be reported in index order.
#[derive(Default)]
pub(crate) struct EntryResult {
    pub(crate) total: usize,
    pub(crate) passed: usize,
    pub(crate) skipped: usize,
    pub(crate) ignored: usize,
    pub(crate) failed: Vec<CheckFail>,
}

/// The tag one entry's result carries: a failure outranks everything, then a
/// real pass, then an ignored entry, then a fully skipped one.
pub(crate) fn entry_status(r: &EntryResult) -> &'static str {
    if !r.failed.is_empty() {
        "FAIL"
    } else if r.passed > 0 {
        "PASS"
    } else if r.ignored > 0 {
        "IGNORE"
    } else {
        "SKIP"
    }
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
    pub(crate) passed: usize,
    pub(crate) failed: &'a [CheckFail],
    pub(crate) failed_files: &'a [Option<String>],
    pub(crate) ignored: usize,
    pub(crate) skipped: usize,
    pub(crate) warnings: usize,
    pub(crate) pass_rate: f64,
}

/// Failures listed in the step summary; the rest is counted. GitHub caps a
/// summary at 1 MiB.
pub(crate) const SUMMARY_MAX_FAILURES: usize = 200;

/// The Markdown appended to `$GITHUB_STEP_SUMMARY`.
pub(crate) fn step_summary(s: &RunSummary<'_>) -> String {
    let cell = |v: &str| v.replace('|', "\\|").replace(['\r', '\n'], " ");
    let mut out = format!(
        "## regressiondata-check {VERSION}\n\n\
         | Passed | Failed | Ignored | Skipped | Warnings | Pass rate |\n\
         |---|---|---|---|---|---|\n\
         | {} | {} | {} | {} | {} | {:.1}% |\n",
        s.passed,
        s.failed.len(),
        s.ignored,
        s.skipped,
        s.warnings,
        s.pass_rate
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
