// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Report model and its two renderings: Markdown and JSON.

use std::fmt::Write as _;
use std::path::Path;

use serde::Serialize;
use uuid::Uuid;

use crate::explain::Evidence;

/// Logsource triple of a reported rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct LogsourceSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) service: Option<String>,
}

impl LogsourceSummary {
    fn display(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if let Some(category) = &self.category {
            parts.push(category);
        }
        if let Some(product) = &self.product {
            parts.push(product);
        }
        if let Some(service) = &self.service {
            parts.push(service);
        }
        if parts.is_empty() {
            "-".to_string()
        } else {
            parts.join(" / ")
        }
    }
}

/// Metadata of one rule named in the report.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct RuleInfo {
    pub(crate) id: Uuid,
    pub(crate) title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) level: Option<String>,
    pub(crate) logsource: LogsourceSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) path: Option<String>,
}

/// One rule hit by a sample, with its evidence.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Hit {
    pub(crate) rule: RuleInfo,
    /// `under_test`, `overlap` or `match` (a corpus rule matched by its own
    /// entry in `--all-entries` mode).
    pub(crate) role: &'static str,
    pub(crate) hits: usize,
    pub(crate) events: usize,
    pub(crate) coverage: String,
    #[serde(flatten)]
    pub(crate) evidence: Evidence,
}

/// One regression entry and the rules the replay hits on it.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct EntryReport {
    /// `pr_sample` (the proposed rule's sample replayed against the corpus),
    /// `corpus_sample` (the proposed rule replayed against a corpus sample) or
    /// `corpus_entry` (a corpus sample replayed against the corpus in
    /// `--all-entries` mode).
    pub(crate) direction: &'static str,
    pub(crate) regression_data: String,
    pub(crate) total_events: usize,
    pub(crate) replayed_events: usize,
    pub(crate) hits: Vec<Hit>,
}

/// The whole run's payload: JSON is its serialization, Markdown its rendering.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Report {
    pub(crate) tool: &'static str,
    pub(crate) version: &'static str,
    /// `overlap` (one proposed rule) or `all_entries` (every corpus entry
    /// against the corpus).
    pub(crate) mode: &'static str,
    pub(crate) under_test: Vec<RuleInfo>,
    pub(crate) corpus: String,
    pub(crate) corpus_rules: usize,
    pub(crate) max_events: usize,
    pub(crate) entries: Vec<EntryReport>,
    pub(crate) warnings: Vec<String>,
}

/// A path as the report shows it: without a leading `./`.
pub(crate) fn display_path(path: &Path) -> String {
    path.strip_prefix(".").unwrap_or(path).display().to_string()
}

/// The Markdown rendering: one section per regression entry and a table of
/// the rules hit on it, followed by the matched fields that prove each hit
/// when the replay recorded them (raw-JSON replays show `none recorded`).
pub(crate) fn markdown(report: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# overlapdata-check {}\n", report.version);
    if report.under_test.is_empty() {
        out.push_str("Target: every regression_data entry against the corpus\n");
    } else {
        out.push_str("Rule under test:\n");
        for rule in &report.under_test {
            let level = rule.level.as_deref().unwrap_or("no level");
            let _ = writeln!(
                out,
                "- `{}` — {} ({level}, {})",
                rule.id,
                rule.title,
                rule.logsource.display()
            );
        }
    }
    let _ = writeln!(
        out,
        "\nCorpus: `{}` — {} rule(s), max {} event(s) per entry\n",
        report.corpus, report.corpus_rules, report.max_events
    );

    if report.entries.is_empty() {
        out.push_str("No overlap found: no rule matched the replayed samples.\n");
    }

    for entry in &report.entries {
        let direction = match entry.direction {
            "pr_sample" => "rule sample against corpus",
            "corpus_entry" => "corpus sample against corpus",
            _ => "rule against corpus sample",
        };
        let _ = writeln!(
            out,
            "## `{}` — {direction} ({}/{} event(s) replayed)\n",
            entry.regression_data, entry.replayed_events, entry.total_events
        );
        if entry.hits.is_empty() {
            out.push_str("No rule matched this sample.\n\n");
            continue;
        }
        out.push_str("| Rule | Level | Logsource | Coverage | Role | Title |\n");
        out.push_str("|---|---|---|---|---|---|\n");
        for hit in &entry.hits {
            let level = hit.rule.level.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | {} | {} |",
                hit.rule.id,
                cell(level),
                cell(&hit.rule.logsource.display()),
                cell(&hit.coverage),
                hit.role,
                cell(&hit.rule.title)
            );
        }
        out.push('\n');
        for hit in &entry.hits {
            let selections = if hit.evidence.selections.is_empty() {
                "none".to_string()
            } else {
                hit.evidence
                    .selections
                    .iter()
                    .map(|s| format!("`{s}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let fields = if hit.evidence.matched_fields.is_empty() {
                "none recorded".to_string()
            } else {
                hit.evidence
                    .matched_fields
                    .iter()
                    .map(|field| {
                        let mut text = format!("`{}`", field.field);
                        if let Some(actual) = &field.actual {
                            let _ = write!(text, " = `{}`", actual.replace('`', "'"));
                        }
                        if let Some(pattern) = &field.pattern {
                            let _ = write!(text, " (pattern `{}`)", pattern.replace('`', "'"));
                        }
                        text
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let _ = writeln!(
                out,
                "- `{}` — selections: {selections}; matched fields: {fields}",
                hit.rule.id
            );
        }
        out.push('\n');
    }

    if !report.warnings.is_empty() {
        out.push('\n');
        out.push_str("## Warnings\n\n");
        for warning in &report.warnings {
            let _ = writeln!(out, "- {}", cell(warning));
        }
    }
    out
}

/// Escape a value used in a Markdown table cell.
fn cell(value: &str) -> String {
    value.replace('|', "\\|").replace(['\r', '\n'], " ")
}
