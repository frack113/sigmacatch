// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Parsed representation of a SigmaHQ `info.yml` file.
//!
//! The canonical schema follows SigmaHQ/sigma#6471: an `info.yml` names the
//! rule(s) it tests by `id` under `rules`, and describes its samples under
//! `test_cases`.
//!
//! The pre-6471 key names (`rule_metadata`, `regression_tests_info`) are
//! **read**, never written: [`InfoYml::load`] maps them onto `rules` and
//! `test_cases` so the entries upstream still ships on its default branch are
//! validated instead of losing the corpus, and records that provenance in
//! [`InfoYml::legacy_shape`]. The model and every document this crate writes
//! stay in the 6471 shape; a document declaring both the modern and the legacy
//! key for the same section is refused rather than half-read (the two
//! sections may each use the modern or the legacy key). Two keys are accepted
//! as informational because upstream
//! ships them and its runner ignores them: `rules[].title` (kept during the
//! migration) and the top-level `modified` date.

use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;
use uuid::Uuid;

/// Today's date as `YYYY-MM-DD` in UTC — the `InfoYml.date` field.
fn utc_today() -> String {
    let today = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}",
        today.year(),
        today.month() as u8,
        today.day()
    )
}

/// Deserialize a rule id. Hard-fails on unparsable values only; warns but
/// accepts ids that are not UUID v4 or not in lowercase canonical 8-4-4-4-12
/// form — upstream SigmaHQ ships such ids and the regression workflow must
/// not drop their entries.
fn deserialize_rule_id<'de, D>(d: D) -> Result<Uuid, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(d)?;
    let u = Uuid::parse_str(&s)
        .map_err(|e| serde::de::Error::custom(format!("rules[].id is not a valid UUID: {e}")))?;
    if u.get_version_num() != 4 {
        tracing::warn!(
            "rules[].id '{s}' is not a UUID v4 (got version {}), accepted",
            u.get_version_num()
        );
    }
    if s != u.hyphenated().to_string() {
        tracing::warn!("rules[].id '{s}' is not in lowercase canonical 8-4-4-4-12 form, accepted");
    }
    Ok(u)
}

/// Reference to a Sigma rule under test, resolved by `id` against the loaded
/// rule set. The optional `title` is kept for readability during the 6471
/// migration (upstream's runner ignores it and binds by `id` only); it is
/// never trusted to override the rule's own title.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleRef {
    /// Rule UUID (v4 lowercase canonical expected; other forms warn).
    #[serde(deserialize_with = "deserialize_rule_id")]
    pub id: Uuid,
    /// Display title, optional and informational only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// Data sample declaration of one test case: a single repository-relative path,
/// or a list of them for a correlation test (one file per Path).
///
/// The plain string form is unchanged, and a single path always serializes as
/// a plain string, so every single-sample entry stays byte-identical to what
/// SigmaHQ expects. Only two or more paths are written as a YAML sequence; a
/// one-element sequence is normalised to the plain string on load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SamplePath {
    /// One sample file.
    Single(String),
    /// Two or more sample files, all of the same format.
    Many(Vec<String>),
}

impl SamplePath {
    /// Every declared path, in order.
    pub fn paths(&self) -> &[String] {
        match self {
            Self::Single(path) => std::slice::from_ref(path),
            Self::Many(paths) => paths,
        }
    }

    /// The first declared path, when there is one.
    pub fn first(&self) -> Option<&str> {
        self.paths().first().map(String::as_str)
    }

    /// True when the test case declares more than one file.
    pub fn is_multi(&self) -> bool {
        matches!(self, Self::Many(paths) if paths.len() > 1)
    }

    /// Human-readable form for error messages.
    pub fn display(&self) -> String {
        match self {
            Self::Single(path) => path.clone(),
            Self::Many(paths) => paths.join(", "),
        }
    }
}

impl From<String> for SamplePath {
    fn from(path: String) -> Self {
        Self::Single(path)
    }
}

impl From<&str> for SamplePath {
    fn from(path: &str) -> Self {
        Self::Single(path.to_string())
    }
}

impl From<Vec<String>> for SamplePath {
    fn from(mut paths: Vec<String>) -> Self {
        if paths.len() == 1 {
            Self::Single(paths.remove(0))
        } else {
            Self::Many(paths)
        }
    }
}

impl Serialize for SamplePath {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Single(path) => serializer.serialize_str(path),
            Self::Many(paths) => paths.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for SamplePath {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = SamplePath;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a path string or a non-empty list of path strings")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<SamplePath, E> {
                Ok(SamplePath::Single(value.to_string()))
            }

            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<SamplePath, E> {
                Ok(SamplePath::Single(value))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<SamplePath, A::Error> {
                let mut paths: Vec<String> = Vec::new();
                while let Some(path) = seq.next_element::<String>()? {
                    paths.push(path);
                }
                if paths.is_empty() {
                    return Err(serde::de::Error::custom("path must not be an empty list"));
                }
                Ok(SamplePath::from(paths))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// A single regression test entry declared in `info.yml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestCase {
    /// Test display name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// Data format (`evtx`, `json`, `ndjson`, `jsonl`; sigmacatch also writes
    /// `log` and reads legacy `raw` entries without generating them).
    #[serde(rename = "type")]
    pub test_type: String,
    /// Event provider (e.g. `Microsoft-Windows-Sysmon`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    /// Expected number of matching events. `None` means "at least one"; when
    /// declared, any divergence — fewer or more — fails the test.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_count: Option<usize>,
    /// Optional pipeline field-mapping files (JSON entries only). Overrides
    /// the root-level `pipelines` when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipelines: Option<Vec<String>>,
    /// Optional Sigma filter files applied during conversion (JSON entries
    /// only). Modelled so a `filters:` key is not silently dropped on load.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filters: Option<Vec<String>>,
    /// Relative path(s) to the data file(s); the file name itself is arbitrary.
    /// A plain string, or a list for a correlation over several Paths.
    pub path: SamplePath,
}

/// Configuration of the positive-detection test entry written to `info.yml`.
#[derive(Debug, Clone)]
pub struct TestConfig {
    /// Data format (`evtx`, `log`, `json`, `ndjson`).
    pub test_type: String,
    /// Event provider name.
    pub provider: String,
}

/// Top-level `info.yml` document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InfoYml {
    /// Unique ID of this test-info file.
    pub id: Uuid,
    /// Free-form description.
    pub description: String,
    /// ISO date string (`YYYY-MM-DD`).
    pub date: String,
    /// Last-modified date (`YYYY-MM-DD`), accepted as informational: upstream
    /// ships it in some `info.yml` files and its runner ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
    /// Author name.
    pub author: String,
    /// Pipelines applied to every test case that declares none (JSON tests).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pipelines: Vec<String>,
    /// The Sigma rule(s) under test.
    #[serde(default)]
    pub rules: Vec<RuleRef>,
    /// Declared regression test entries.
    #[serde(default)]
    pub test_cases: Vec<TestCase>,
    /// True when the document was loaded through the pre-6471 key names
    /// (`rule_metadata`, `regression_tests_info`). Never serialized: the model
    /// is always the 6471 shape.
    #[serde(skip)]
    pub legacy_shape: bool,
}

/// The document as it sits on disk: the 6471 keys and the pre-6471 ones, both
/// optional so [`InfoYml::load`] can tell which shape a file uses.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInfoYml {
    id: Uuid,
    description: String,
    date: String,
    #[serde(default)]
    modified: Option<String>,
    author: String,
    #[serde(default)]
    pipelines: Vec<String>,
    #[serde(default)]
    rules: Option<Vec<RuleRef>>,
    #[serde(default)]
    test_cases: Option<Vec<TestCase>>,
    #[serde(default)]
    rule_metadata: Option<Vec<RuleRef>>,
    #[serde(default)]
    regression_tests_info: Option<Vec<TestCase>>,
}

/// Pick the sequence a document declares under its 6471 key or its pre-6471
/// one, and say whether the legacy key was the one read. Both at once is an
/// ambiguous document, refused rather than resolved in either direction.
fn resolve_key<T>(
    modern: Option<Vec<T>>,
    legacy: Option<Vec<T>>,
    modern_key: &str,
    legacy_key: &str,
) -> crate::Result<(Vec<T>, bool)> {
    match (modern, legacy) {
        (Some(_), Some(_)) => Err(crate::Error::Invalid(format!(
            "info.yml mixes `{modern_key}` with the pre-6471 `{legacy_key}`"
        ))),
        (Some(values), None) => Ok((values, false)),
        (None, Some(values)) => Ok((values, true)),
        (None, None) => Ok((Vec::new(), false)),
    }
}

impl InfoYml {
    /// Resolve a parsed document into the canonical model.
    fn from_raw(raw: RawInfoYml) -> crate::Result<Self> {
        let (rules, legacy_rules) =
            resolve_key(raw.rules, raw.rule_metadata, "rules", "rule_metadata")?;
        let (test_cases, legacy_tests) = resolve_key(
            raw.test_cases,
            raw.regression_tests_info,
            "test_cases",
            "regression_tests_info",
        )?;
        Ok(Self {
            id: raw.id,
            description: raw.description,
            date: raw.date,
            modified: raw.modified,
            author: raw.author,
            pipelines: raw.pipelines,
            rules,
            test_cases,
            legacy_shape: legacy_rules || legacy_tests,
        })
    }

    /// Create a new `InfoYml` with a single rule and test entry.
    pub fn new(
        rule_id: &Uuid,
        event_count: usize,
        sigma_data_path: &str,
        author: &str,
        description: &str,
        test_config: &TestConfig,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            description: description.to_string(),
            date: utc_today(),
            modified: None,
            author: author.to_string(),
            pipelines: Vec::new(),
            rules: vec![RuleRef {
                id: *rule_id,
                title: None,
            }],
            test_cases: vec![TestCase {
                name: "Positive Detection Test".to_string(),
                test_type: test_config.test_type.clone(),
                provider: test_config.provider.clone(),
                match_count: Some(event_count),
                pipelines: None,
                filters: None,
                path: SamplePath::Single(sigma_data_path.to_string()),
            }],
            legacy_shape: false,
        }
    }

    /// Write to `path` in SigmaHQ 4-space indentation style.
    pub fn save(&self, path: &Path) -> crate::Result<()> {
        let path = crate::long_path(path);
        let mut yaml = self.canonical_yaml()?;
        if !yaml.ends_with('\n') {
            yaml.push('\n');
        }
        let mut file = std::fs::File::create(&path)?;
        file.write_all(yaml.as_bytes())
            .map_err(|e| crate::Error::Yaml(e.to_string()))?;
        Ok(())
    }

    /// Convert `serde_yaml` output (which never indents block sequences) to
    /// SigmaHQ's canonical 4-space layout: a sequence item sits 4 columns under
    /// the key that owns it, and the item's own keys 2 columns further in.
    ///
    /// `serde_yaml` emits a `pipelines:` key and its `- item` lines at the *same*
    /// column. A flat per-line lookup cannot tell that pair from an ordinary
    /// key/value pair, so it collapses the sequence onto its key — the +0 form
    /// seen in some committed SigmaHQ files. Tracking the open key is what
    /// produces the +4 form the SigmaHQ README documents.
    pub fn to_sigma_indent(yaml: &str) -> String {
        let mut out: Vec<String> = Vec::with_capacity(yaml.lines().count());
        // Source and canonical column of the innermost open bare key.
        let mut open_key: Option<(usize, usize)> = None;

        for line in yaml.lines() {
            let trimmed = line.trim_start();
            let spaces = line.len() - trimmed.len();

            if trimmed.is_empty() || trimmed.starts_with('#') {
                out.push(line.to_string());
                continue;
            }

            let is_item = trimmed == "-" || trimmed.starts_with("- ");
            let new_spaces = if is_item {
                // A sequence under an open key is indented one level (4
                // columns) below that key. The key stays open across the whole
                // sequence, so every item lands on the same column.
                match open_key {
                    Some((key_src, key_col)) if key_src == spaces => key_col + 4,
                    _ if spaces == 0 => 4,
                    _ => match spaces {
                        2 => 6,
                        n => n + 4,
                    },
                }
            } else {
                match spaces {
                    0 => 0,
                    2 => 6,
                    n if n >= 4 => n + 4,
                    n => n,
                }
            };

            out.push(format!("{}{}", " ".repeat(new_spaces), trimmed));

            if is_item {
                continue;
            }
            open_key = if Self::is_bare_key(trimmed) {
                Some((spaces, new_spaces))
            } else if open_key.is_some_and(|(key_src, _)| spaces <= key_src) {
                // Sibling of the open key: its value block is over.
                None
            } else {
                // Deeper than the key, so the value is a mapping and the key's
                // block is still open. No open key stays `None`.
                open_key
            };
        }

        out.join("\n")
    }

    /// True when a line opens a block: `key:` with no inline value.
    fn is_bare_key(trimmed: &str) -> bool {
        let head = trimmed.split_once(" #").map_or(trimmed, |(h, _)| h);
        head.trim_end().ends_with(':')
    }

    /// Return the canonical 4-space-indented YAML representation.
    pub fn canonical_yaml(&self) -> crate::Result<String> {
        let yaml = serde_yaml::to_string(self).map_err(|e| crate::Error::Yaml(e.to_string()))?;
        Ok(Self::to_sigma_indent(&yaml))
    }

    /// Parse an `info.yml` document from its text, stripping a BOM if present.
    ///
    /// A caller that has already read the file — a validator that also checks
    /// its layout — parses it here instead of letting [`InfoYml::load`] read it
    /// a second time.
    pub fn parse(content: &str) -> crate::Result<Self> {
        let content = content.strip_prefix('\u{feff}').unwrap_or(content);
        let raw: RawInfoYml =
            serde_yaml::from_str(content).map_err(|e| crate::Error::Yaml(e.to_string()))?;
        let info = Self::from_raw(raw)?;
        if info.rules.is_empty() {
            return Err(crate::Error::Invalid(
                "info.yml: 'rules' must be a non-empty sequence".to_string(),
            ));
        }
        // A committed sample lives in the repository: a path that is absolute or
        // climbs out with `..` names a file the checkout cannot vouch for, and
        // the resolver's walk-up would happily follow it.
        for (i, case) in info.test_cases.iter().enumerate() {
            for declared in case.path.paths() {
                if escapes_repository(declared) {
                    return Err(crate::Error::Invalid(format!(
                        "info.yml: test_cases[{i}].path must be repository-relative, got {:?}",
                        declared
                    )));
                }
            }
        }
        Ok(info)
    }

    /// Parse an `info.yml` file, stripping BOM if present.
    pub fn load(path: &Path) -> crate::Result<Self> {
        let path = crate::long_path(path);
        let content = std::fs::read_to_string(&path)
            .map_err(|e| crate::Error::Invalid(format!("Failed to read info.yml: {}", e)))?;
        Self::parse(&content)
    }
}

/// Whether a declared sample path leaves the repository: absolute or rooted,
/// drive-qualified, or climbing with `..`. The rule is the same on every host,
/// so `/etc/passwd` and `..\\x.evtx` are refused on Windows and Linux alike.
fn escapes_repository(declared: &str) -> bool {
    use std::path::Component;
    let host_escape = Path::new(declared).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    });
    let drive =
        declared.as_bytes().get(1) == Some(&b':') && declared.as_bytes()[0].is_ascii_alphabetic();
    host_escape
        || drive
        || declared.starts_with(['/', '\\'])
        || declared.split(['/', '\\']).any(|segment| segment == "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// serde_yaml never indents block sequences: a key and its `- item` lines
    /// share a column. This is the exact shape `to_sigma_indent` receives.
    const SERDE_YAML_PIPELINES: &str = "test_cases:\n- name: Positive Detection Test\n  type: json\n  match_count: 1\n  pipelines:\n  - regression_data/pipelines/process_creation_fieldmapping.yml\n  - regression_data/pipelines/other.yml\n  path: a.json\n";

    #[test]
    fn to_sigma_indent_nests_a_sequence_four_columns_under_its_key() {
        let out = InfoYml::to_sigma_indent(SERDE_YAML_PIPELINES);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "test_cases:");
        assert_eq!(lines[1], "    - name: Positive Detection Test");
        assert_eq!(lines[2], "      type: json");
        assert_eq!(lines[3], "      match_count: 1");
        assert_eq!(lines[4], "      pipelines:");
        // +4 under `pipelines:` (6) — the README form, not the +0 form.
        assert_eq!(
            lines[5],
            "          - regression_data/pipelines/process_creation_fieldmapping.yml"
        );
        // A second item stays on the same column: the key is still open.
        assert_eq!(lines[6], "          - regression_data/pipelines/other.yml");
        // The key's block closes on the next sibling.
        assert_eq!(lines[7], "      path: a.json");
    }

    #[test]
    fn to_sigma_indent_keeps_the_plain_four_six_layout() {
        let serde = "rules:\n- id: 7595ba94-cf3b-4471-aa03-4f6baa9e5fad\ntest_cases:\n- name: T\n  type: evtx\n  path: a.evtx\n";
        let out = InfoYml::to_sigma_indent(serde);
        assert_eq!(
            out,
            "rules:\n    - id: 7595ba94-cf3b-4471-aa03-4f6baa9e5fad\ntest_cases:\n    - name: T\n      type: evtx\n      path: a.evtx"
        );
    }

    /// `serde_yaml` output carries no comments, so key tracking only ever sees
    /// contiguous lines; comments and blanks are still copied verbatim.
    #[test]
    fn to_sigma_indent_passes_comments_and_blanks_through() {
        let serde = "# info.yml\npipelines:\n- a.yml\n\n- b.yml\npath: x\n";
        let out = InfoYml::to_sigma_indent(serde);
        assert_eq!(
            out,
            "# info.yml\npipelines:\n    - a.yml\n\n    - b.yml\npath: x"
        );
    }

    /// A mapping value is not a sequence: a deeper child line keeps the 2→6
    /// mapping and must not be read as an item of the open key.
    #[test]
    fn to_sigma_indent_does_not_treat_a_mapping_value_as_a_sequence() {
        let serde = "meta:\n  owner: a\nnext: b\n";
        let out = InfoYml::to_sigma_indent(serde);
        assert_eq!(out, "meta:\n      owner: a\nnext: b");
    }

    #[test]
    fn is_bare_key_ignores_an_inline_comment() {
        assert!(InfoYml::is_bare_key("pipelines:"));
        assert!(InfoYml::is_bare_key("pipelines:   # which mapping"));
        assert!(!InfoYml::is_bare_key("path: a.json"));
        assert!(!InfoYml::is_bare_key("time: 12:30"));
    }

    #[test]
    fn info_yml_serializes_correctly() {
        let rule_id = Uuid::parse_str("7595ba94-cf3b-4471-aa03-4f6baa9e5fad").unwrap();
        let info = InfoYml::new(
            &rule_id,
            1,
            "regression_data/rules/windows/builtin/security/win_security_susp_scheduled_task_delete_or_disable/7595ba94-cf3b-4471-aa03-4f6baa9e5fad.evtx",
            "Swachchhanda Shrawan Poudel (Nextron Systems)",
            "N/A",
            &TestConfig {
                test_type: "evtx".to_string(),
                provider: "Microsoft-Windows-Sysmon".to_string(),
            },
        );
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        info.save(&path).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        let parsed: InfoYml = serde_yaml::from_str(&content).unwrap();
        assert_eq!(parsed.id, info.id);
        assert_eq!(parsed.description, "N/A");
        assert_eq!(
            parsed.author,
            "Swachchhanda Shrawan Poudel (Nextron Systems)"
        );
        assert!(parsed.pipelines.is_empty());
        assert_eq!(parsed.rules.len(), 1);
        assert_eq!(parsed.rules[0].id, rule_id);
        assert_eq!(parsed.test_cases.len(), 1);
        assert_eq!(parsed.test_cases[0].name, "Positive Detection Test");
        assert_eq!(parsed.test_cases[0].test_type, "evtx");
        assert_eq!(parsed.test_cases[0].provider, "Microsoft-Windows-Sysmon");
        assert_eq!(parsed.test_cases[0].match_count, Some(1));
        assert_eq!(
            parsed.test_cases[0].path,
            SamplePath::Single(
                "regression_data/rules/windows/builtin/security/win_security_susp_scheduled_task_delete_or_disable/7595ba94-cf3b-4471-aa03-4f6baa9e5fad.evtx".to_string()
            )
        );
    }

    /// The 6471 key names are what sigmacatch writes — no `rule_metadata`, no
    /// `regression_tests_info`, no `regression_tests_path`. A written document
    /// carries no `title` either: sigmacatch cannot know the rule's title, and
    /// the upstream runner binds by `id` only.
    #[test]
    fn saved_document_uses_the_6471_key_names() {
        let info = InfoYml::new(
            &Uuid::new_v4(),
            1,
            "regression_data/rules/x/data.evtx",
            "tester",
            "N/A",
            &TestConfig {
                test_type: "evtx".to_string(),
                provider: "Microsoft-Windows-Sysmon".to_string(),
            },
        );
        let yaml = info.canonical_yaml().unwrap();
        assert!(yaml.contains("\nrules:\n    - id: "), "got: {yaml}");
        assert!(yaml.contains("\ntest_cases:\n"), "got: {yaml}");
        assert!(yaml.contains("      match_count: 1\n"), "got: {yaml}");
        for legacy in ["rule_metadata", "regression_tests_info", "title:"] {
            assert!(
                !yaml.contains(legacy),
                "{legacy} must not be written: {yaml}"
            );
        }
    }

    /// A pre-6471 document is read through its own key names and lands in the
    /// 6471 model: `rule_metadata` becomes `rules`, `regression_tests_info`
    /// becomes `test_cases`, and the provenance is recorded so a caller can
    /// say the file still needs its rewrite.
    #[test]
    fn load_reads_the_pre_6471_key_names() {
        let content = "id: a1b2c3d4-e5f6-7890-abcd-ef1234567890\ndescription: N/A\ndate: 2024-01-15\nauthor: sigmacatch\nrule_metadata:\n    - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede\n      title: Legacy Rule\nregression_tests_info:\n    - name: Positive Detection Test\n      type: evtx\n      match_count: 1\n      path: regression_data/rules/x/data.evtx\n";
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        std::fs::write(&path, content).unwrap();

        let info = InfoYml::load(&path).unwrap();
        assert!(info.legacy_shape);
        assert_eq!(info.rules.len(), 1);
        assert_eq!(
            info.rules[0].title.as_deref(),
            Some("Legacy Rule"),
            "the carried-over title must survive the key mapping"
        );
        assert_eq!(info.test_cases.len(), 1);
        assert_eq!(info.test_cases[0].match_count, Some(1));
        assert_eq!(
            info.test_cases[0].path.first(),
            Some("regression_data/rules/x/data.evtx")
        );

        // The model is the 6471 shape: the canonical document writes the new
        // key names, never the legacy ones, and does not serialize the flag.
        let yaml = info.canonical_yaml().unwrap();
        assert!(yaml.contains("\nrules:\n    - id: "), "got: {yaml}");
        assert!(yaml.contains("\ntest_cases:\n"), "got: {yaml}");
        assert!(!yaml.contains("legacy_shape"), "got: {yaml}");
        let reparsed: InfoYml = serde_yaml::from_str(&yaml).unwrap();
        assert!(!reparsed.legacy_shape);
    }

    /// A document mixing the two key sets is ambiguous: refused, not read in
    /// either direction.
    #[test]
    fn load_rejects_a_document_mixing_both_key_sets() {
        for (blocks, key) in [
            (
                "rule_metadata:\n  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede\nrules:\n  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede\n",
                "rule_metadata",
            ),
            (
                "rules:\n  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede\ntest_cases:\n  - type: json\n    path: x.json\nregression_tests_info:\n  - type: json\n    path: y.json\n",
                "regression_tests_info",
            ),
        ] {
            let content = format!(
                "id: a1b2c3d4-e5f6-7890-abcd-ef1234567890\ndescription: N/A\ndate: 2024-01-15\nauthor: sigmacatch\n{blocks}"
            );
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("info.yml");
            std::fs::write(&path, content).unwrap();

            let err = InfoYml::load(&path).unwrap_err().to_string();
            assert!(
                err.contains("mixes") && err.contains(key),
                "the mixed document must be refused naming {key}, got: {err}"
            );
        }
    }

    /// An unknown key is still refused: reading the pre-6471 names is a
    /// deliberate mapping, not a blanket acceptance of old documents.
    #[test]
    fn load_still_rejects_unknown_keys() {
        let content = "id: a1b2c3d4-e5f6-7890-abcd-ef1234567890\ndescription: N/A\ndate: 2024-01-15\nauthor: sigmacatch\nrule_metadata:\n  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede\nsomething_else: x\n";
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        std::fs::write(&path, content).unwrap();

        let err = InfoYml::load(&path).unwrap_err().to_string();
        assert!(
            err.contains("unknown field") && err.contains("something_else"),
            "got: {err}"
        );
    }

    /// The optional `rules[].title` is accepted and kept as informational:
    /// upstream keeps it during the migration and the runner binds by `id`.
    #[test]
    fn load_accepts_a_rule_title() {
        let content = r#"
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
description: N/A
date: 2024-01-15
author: sigmacatch
rules:
  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede
    title: Some Cisco Rule
"#;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        std::fs::write(&path, content).unwrap();

        let info = InfoYml::load(&path).unwrap();
        assert_eq!(
            info.rules[0].title.as_deref(),
            Some("Some Cisco Rule"),
            "the carried-over title must round-trip"
        );
    }

    /// Upstream ships a top-level `modified` date in some `info.yml` files
    /// (its runner ignores it); the model accepts it as informational instead
    /// of rejecting the whole entry over an unknown key.
    #[test]
    fn load_accepts_a_modified_date() {
        let content = r#"
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
description: N/A
date: 2024-01-15
modified: 2026-11-17
author: sigmacatch
rules:
  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede
"#;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        std::fs::write(&path, content).unwrap();

        let info = InfoYml::load(&path).unwrap();
        assert_eq!(info.modified.as_deref(), Some("2026-11-17"));
        // The key round-trips when present...
        assert!(
            info.canonical_yaml()
                .unwrap()
                .contains("modified: 2026-11-17")
        );
        // ...and is never invented when absent.
        let without = content.replace("modified: 2026-11-17\n", "");
        let other = tmp.path().join("other.yml");
        std::fs::write(&other, &without).unwrap();
        let info = InfoYml::load(&other).unwrap();
        assert_eq!(info.modified, None);
        assert!(!info.canonical_yaml().unwrap().contains("modified"));
    }

    #[test]
    fn load_accepts_missing_provider_and_tests() {
        // Upstream-style entries (ex. cisco) may omit provider and the whole
        // test_cases section.
        let content = r#"
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
description: N/A
date: 2024-01-15
author: sigmacatch
rules:
  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede
"#;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        std::fs::write(&path, content).unwrap();

        let info = InfoYml::load(&path).unwrap();
        assert!(info.test_cases.is_empty());
    }

    /// `match_count` and `name` are optional upstream; omitting the count means
    /// "at least one match", which the checker resolves — the model keeps the
    /// distinction instead of defaulting it to 0.
    #[test]
    fn load_keeps_an_absent_match_count_absent() {
        let content = r#"
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
description: N/A
date: 2024-01-15
author: sigmacatch
rules:
  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede
test_cases:
  - type: json
    path: regression_data/rules/cisco/x/data.json
"#;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        std::fs::write(&path, content).unwrap();

        let info = InfoYml::load(&path).unwrap();
        assert_eq!(info.test_cases[0].match_count, None);
        assert_eq!(info.test_cases[0].name, "");
        assert!(info.test_cases[0].provider.is_empty());
    }

    #[test]
    fn load_accepts_uppercase_rule_id() {
        let content = r#"
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
description: N/A
date: 2024-01-15
author: sigmacatch
rules:
  - id: D059842B-6B9D-4ED1-B5C3-5B89143C6EDE
"#;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        std::fs::write(&path, content).unwrap();

        let info = InfoYml::load(&path).unwrap();
        assert_eq!(
            info.rules[0].id.hyphenated().to_string(),
            "d059842b-6b9d-4ed1-b5c3-5b89143c6ede"
        );
    }

    #[test]
    fn load_accepts_non_v4_rule_id() {
        let content = r#"
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
description: N/A
date: 2024-01-15
author: sigmacatch
rules:
  - id: 00000000-0000-0000-0000-000000000000
"#;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        std::fs::write(&path, content).unwrap();

        let info = InfoYml::load(&path).unwrap();
        assert!(info.rules[0].id.is_nil());
    }

    #[test]
    fn load_rejects_unparsable_rule_id() {
        let content = r#"
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
description: N/A
date: 2024-01-15
author: sigmacatch
rules:
  - id: not-a-uuid
"#;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        std::fs::write(&path, content).unwrap();

        let err = InfoYml::load(&path).unwrap_err().to_string();
        assert!(err.contains("not a valid UUID"), "got: {err}");
    }

    /// A sample is a repository file: an absolute path, or one that climbs out
    /// with `..`, is refused at load rather than resolved by the walk-up.
    #[test]
    fn load_rejects_a_sample_path_outside_the_repository() {
        for path in [
            "/etc/passwd",
            "../../secrets/x.evtx",
            "rules/../../x.evtx",
            "'\\\\server\\share\\x.evtx'",
            "'C:\\Windows\\x.evtx'",
            "'C:x.evtx'",
            "'..\\x.evtx'",
            "'regression_data\\..\\..\\x.evtx'",
        ] {
            let content = format!(
                "id: a1b2c3d4-e5f6-7890-abcd-ef1234567890\ndescription: N/A\ndate: 2024-01-15\nauthor: sigmacatch\nrules:\n  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede\ntest_cases:\n  - type: evtx\n    path: {path}\n"
            );
            let tmp = tempfile::tempdir().unwrap();
            let file = tmp.path().join("info.yml");
            std::fs::write(&file, content).unwrap();

            let err = InfoYml::load(&file).unwrap_err().to_string();
            assert!(
                err.contains("repository-relative"),
                "{path} must be rejected, got: {err}"
            );
        }

        let ok = "id: a1b2c3d4-e5f6-7890-abcd-ef1234567890\ndescription: N/A\ndate: 2024-01-15\nauthor: sigmacatch\nrules:\n  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede\ntest_cases:\n  - type: evtx\n    path: regression_data/rules/x/sample.evtx\n";
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("info.yml");
        std::fs::write(&file, ok).unwrap();
        assert!(InfoYml::load(&file).is_ok());
    }

    /// A correlation test lists one file per Path under the existing `path`
    /// key. Two or more paths serialize as a YAML sequence in SigmaHQ's
    /// 4-space layout; a single path stays a plain string.
    #[test]
    fn path_accepts_a_list_and_serializes_the_sigma_layout() {
        let content = r#"
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
description: N/A
date: 2024-01-15
author: sigmacatch
rules:
  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede
test_cases:
  - name: Positive Detection Test
    type: evtx
    match_count: 1
    path:
      - regression_data/rules/x/Security.evtx
      - regression_data/rules/x/System.evtx
"#;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        std::fs::write(&path, content).unwrap();

        let info = InfoYml::load(&path).unwrap();
        assert_eq!(
            info.test_cases[0].path,
            SamplePath::Many(vec![
                "regression_data/rules/x/Security.evtx".to_string(),
                "regression_data/rules/x/System.evtx".to_string(),
            ])
        );
        assert!(info.test_cases[0].path.is_multi());
        assert_eq!(
            info.test_cases[0].path.first(),
            Some("regression_data/rules/x/Security.evtx")
        );

        let yaml = info.canonical_yaml().unwrap();
        assert!(
            yaml.contains(
                "      path:\n          - regression_data/rules/x/Security.evtx\n          - regression_data/rules/x/System.evtx"
            ),
            "got: {yaml}"
        );
        assert!(!yaml.contains("paths:"), "got: {yaml}");
        let reparsed: InfoYml = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(reparsed.test_cases[0].path, info.test_cases[0].path);
    }

    /// A single path is written as a plain string — never as a one-element
    /// sequence — so existing entries stay byte-identical.
    #[test]
    fn single_path_stays_a_plain_string() {
        let content = "id: a1b2c3d4-e5f6-7890-abcd-ef1234567890\ndescription: N/A\ndate: 2024-01-15\nauthor: sigmacatch\nrules:\n  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede\ntest_cases:\n  - type: evtx\n    path:\n      - regression_data/rules/x/sample.evtx\n";
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        std::fs::write(&path, content).unwrap();

        let info = InfoYml::load(&path).unwrap();
        assert_eq!(
            info.test_cases[0].path,
            SamplePath::Single("regression_data/rules/x/sample.evtx".to_string())
        );
        let yaml = info.canonical_yaml().unwrap();
        assert!(
            yaml.contains("      path: regression_data/rules/x/sample.evtx"),
            "got: {yaml}"
        );
    }

    #[test]
    fn load_rejects_an_empty_or_escaping_path_list() {
        for (path_yaml, expected) in [
            ("[]", "must not be an empty list"),
            (
                "[regression_data/rules/x/a.evtx, /etc/passwd]",
                "repository-relative",
            ),
            (
                "[regression_data/rules/x/a.evtx, ../x.evtx]",
                "repository-relative",
            ),
        ] {
            let content = format!(
                "id: a1b2c3d4-e5f6-7890-abcd-ef1234567890\ndescription: N/A\ndate: 2024-01-15\nauthor: sigmacatch\nrules:\n  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede\ntest_cases:\n  - type: evtx\n    path: {path_yaml}\n"
            );
            let tmp = tempfile::tempdir().unwrap();
            let file = tmp.path().join("info.yml");
            std::fs::write(&file, content).unwrap();

            let err = InfoYml::load(&file).unwrap_err().to_string();
            assert!(
                err.contains(expected),
                "{path_yaml} must be rejected with {expected:?}, got: {err}"
            );
        }
    }

    /// There is no `paths` key: the existing `path` field carries the list.
    #[test]
    fn load_rejects_an_unknown_paths_key() {
        let content = "id: a1b2c3d4-e5f6-7890-abcd-ef1234567890\ndescription: N/A\ndate: 2024-01-15\nauthor: sigmacatch\nrules:\n  - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede\ntest_cases:\n  - type: evtx\n    paths:\n      - regression_data/rules/x/a.evtx\n";
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("info.yml");
        std::fs::write(&file, content).unwrap();

        let err = InfoYml::load(&file).unwrap_err().to_string();
        assert!(
            err.contains("unknown field") && err.contains("paths"),
            "got: {err}"
        );
    }

    #[test]
    fn load_rejects_empty_rules() {
        let content = r#"
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
description: N/A
date: 2024-01-15
author: sigmacatch
rules: []
"#;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("info.yml");
        std::fs::write(&path, content).unwrap();

        let err = InfoYml::load(&path).unwrap_err().to_string();
        assert!(err.contains("non-empty"), "got: {err}");
    }
}
