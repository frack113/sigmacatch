// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Canonical SigmaHQ `info.yml` indentation.
//!
//! `serde_yaml` does not indent block sequences the way SigmaHQ's committed
//! regression data does. These helpers compare an on-disk document with the
//! canonical form produced by [`crate::InfoYml::canonical_yaml`] and report
//! where its indentation departs — the validator reports, it never rewrites.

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
