// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Canonical SigmaHQ `info.yml` indentation.
//!
//! `serde_yaml` does not indent block sequences the way SigmaHQ's committed
//! regression data does. These helpers compare an on-disk document with the
//! canonical form produced by [`crate::InfoYml::canonical_yaml`] and rewrite
//! only its indentation, leaving comments and values verbatim.

/// Compact structural key of a YAML line, ignoring indent and value:
/// `(key, is_list_item)` from e.g. `    - id: x` → `("id", true)`.
///
/// A non-list line is structural only when its first colon is followed by a
/// space or ends the line — YAML's own rule for a mapping key. Anything else
/// (no colon, or a colon glued to its value as in `https://…`) is a
/// continuation of a folded multi-line plain scalar: it carries no structure
/// and is skipped, so its content never has to match the canonical wrapping.
pub fn yaml_template(line: &str) -> Option<(String, bool)> {
    let t = line.trim_start();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let is_list = t.starts_with('-') && (t.starts_with("- ") || t.len() == 1);
    let body = if is_list {
        t.trim_start_matches('-').trim_start()
    } else {
        t
    };
    if !is_list {
        // YAML's own rule for a mapping key: its colon must be followed by a
        // space or end the line. A colon glued to its value (`https://…`) is a
        // plain scalar — the continuation of a folded multi-line value — and
        // carries no structure.
        let colon = body.find(':')?;
        // A colon glued to the next character (an `https://` URL) is not a
        // key separator; a colon at end of line still is.
        if body[colon + 1..]
            .chars()
            .next()
            .is_some_and(|next| !next.is_whitespace())
        {
            return None;
        }
    }
    let key = body.split(':').next().unwrap_or("").trim();
    if key.is_empty() {
        return None;
    }
    Some((key.to_string(), is_list))
}

/// `(template, indent)` pairs of a YAML document (comments/blank lines excluded).
pub fn yaml_lines(content: &str) -> Vec<((String, bool), usize)> {
    content
        .lines()
        .filter_map(|l| {
            let indent = l.len() - l.trim_start().len();
            yaml_template(l).map(|t| (t, indent))
        })
        .collect()
}

/// Canonical indent for a template in the canonical document.
pub fn canonical_indent(canonical: &str, template: &(String, bool)) -> Option<usize> {
    yaml_lines(canonical)
        .into_iter()
        .find(|(t, _)| t == template)
        .map(|(_, i)| i)
}

/// Whether every significant line of `raw` has a canonical counterpart.
///
/// A line whose structural template is absent from the canonical document — an
/// unknown key, a pre-6471 field — cannot be judged: its target column is not
/// defined. Such a document is not fixable, and the caller must leave it
/// untouched rather than move its content somewhere plausible.
pub fn is_fixable(raw: &str, canonical: &str) -> bool {
    let canonical_lines = yaml_lines(canonical);
    yaml_lines(raw)
        .into_iter()
        .all(|(template, _)| canonical_lines.iter().any(|(t, _)| *t == template))
}

/// Whether any significant line's indent differs from canonical, requiring a fix.
pub fn needs_reindent(raw: &str, canonical: &str) -> bool {
    let canonical_lines = yaml_lines(canonical);
    yaml_lines(raw).into_iter().any(|(template, indent)| {
        canonical_lines
            .iter()
            .find(|(t, _)| *t == template)
            .map(|(_, i)| i != &indent)
            .unwrap_or(true)
    })
}

/// Re-indent a YAML document to canonical 4-space SigmaHQ style while
/// preserving `#` comment lines, blank lines, and values verbatim.
pub fn reindent_yaml(raw: &str, canonical: &str) -> String {
    let canonical_lines = yaml_lines(canonical);
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim_start();
        if t.is_empty() || t.starts_with('#') {
            out.push(line.to_string());
            continue;
        }
        let Some((key, is_list)) = yaml_template(line) else {
            out.push(line.to_string());
            continue;
        };
        // An unknown key has no canonical column. Leave the line exactly as it
        // is: guessing a column is how a rewrite corrupts a document it did not
        // understand (`write_canonical_indent` refuses such files anyway).
        let Some(indent) = canonical_lines
            .iter()
            .find(|(t2, _)| *t2 == (key.clone(), is_list))
            .map(|(_, i)| *i)
        else {
            out.push(line.to_string());
            continue;
        };
        if is_list {
            // Dash at the canonical indent, content aligned two columns after.
            out.push(format!(
                "{}- {}",
                " ".repeat(indent),
                t.trim_start_matches('-').trim_start()
            ));
        } else {
            out.push(format!("{}{}", " ".repeat(indent), t));
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reindent_yaml_preserves_comments() {
        let raw = "# top comment\nid: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nrules:\n- id: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb\ntest_cases:\n- type: json\n  path: a.json\n";
        let canonical = "id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa\nrules:\n    - id: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb\ntest_cases:\n    - type: json\n      path: a.json\n";
        let out = reindent_yaml(raw, canonical);
        assert!(
            out.starts_with("# top comment\n"),
            "comment preserved, got: {out}"
        );
        assert!(
            out.contains("    - id: bbbbbbbb-"),
            "list re-indented, got: {out}"
        );
        assert!(
            out.contains("      path: a.json"),
            "content re-indented, got: {out}"
        );
    }

    #[test]
    fn needs_reindent_detects_a_shifted_list_item() {
        let raw = "rules:\n- id: x\n";
        let canonical = "rules:\n    - id: x\n";
        assert!(needs_reindent(raw, canonical));
        assert!(!needs_reindent(canonical, canonical));
    }

    #[test]
    fn yaml_template_ignores_comments_and_blank_lines() {
        assert_eq!(yaml_template("# note"), None);
        assert_eq!(yaml_template("   "), None);
        assert_eq!(yaml_template("    - id: x"), Some(("id".to_string(), true)));
        assert_eq!(
            yaml_template("  path: a.json"),
            Some(("path".to_string(), false))
        );
    }

    /// A folded `description:` spans several lines; the continuation carries no
    /// `key:` structure and must not be compared against the canonical wrapping.
    #[test]
    fn yaml_template_skips_plain_scalar_continuations() {
        assert_eq!(yaml_template("  rule for both conditions"), None);
        assert_eq!(yaml_template("  was Ann[U+202E]gepj.exe."), None);
        // A scalar list item stays structural even without a colon.
        assert_eq!(
            yaml_template("      - regression_data/pipelines/other.yml"),
            Some(("regression_data/pipelines/other.yml".to_string(), true))
        );
    }

    /// A folded scalar mentioning a URL is still a continuation: its colon is
    /// glued to the value (`https://`), which YAML never reads as a key.
    #[test]
    fn yaml_template_skips_continuations_whose_colon_is_not_a_key_separator() {
        assert_eq!(
            yaml_template("  see https://example.com for the report"),
            None
        );
        // A colon followed by a space still opens a key, even when the value
        // carries further colons.
        assert_eq!(
            yaml_template("  description: match process: foo"),
            Some(("description".to_string(), false))
        );
    }

    /// A document with a key the canonical form does not know (a pre-6471
    /// `rule_metadata:`, a future field) is never "fixed": its lines stay where
    /// they are, and the caller refuses the write.
    #[test]
    fn unknown_keys_make_a_document_unfixable() {
        let legacy = "rule_metadata:\n- id: x\n  title: T\n";
        let canonical = "rules:\n    - id: x\n";
        assert!(!is_fixable(legacy, canonical));

        // The line the canonical form cannot place keeps its own column, and the
        // rewrite path refuses the file outright, so nothing is written.
        let out = reindent_yaml(legacy, canonical);
        assert!(out.contains("\n  title: T"), "got: {out}");
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        std::fs::write(&path, legacy).unwrap();
        assert!(!super::super::info::write_canonical_indent(&path, legacy, canonical).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), legacy);

        let current = "rules:\n- id: x\n";
        assert!(is_fixable(current, canonical));
        assert!(super::super::info::write_canonical_indent(&path, current, canonical).unwrap());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "rules:\n    - id: x\n"
        );
    }
}
