// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Replay of a regression test case the way the upstream JSON test runs it:
//! the documents as they are on disk, the rule compiled with only the test
//! case's pipelines and filters.
//!
//! The SigmaHQ runner converts the rule with `sigma convert -p <pipeline>
//! --filter <filter>` (`--without-pipeline` when none is declared) and matches
//! the expression against the raw JSON. None of sigmacatch's embedded platform
//! pipelines and none of its event normalisation take part here: a pipeline a
//! test case declares is the whole field mapping, so a broken mapping fails
//! the test instead of being papered over by the native resolution.

use rsigma_eval::Engine;
use rsigma_eval::event::JsonEvent;
use rsigma_eval::pipeline::{Pipeline, parse_pipeline};
use rsigma_parser::{SigmaCollection, SigmaRule, parse_sigma_yaml};
use std::collections::HashMap;
use thiserror::Error;
use uuid::Uuid;

/// A YAML document handed to [`count_raw_json_matches`], with the label its
/// errors name (usually the declared path).
#[derive(Debug, Clone, Copy)]
pub struct NamedYaml<'a> {
    /// What the error names: the declared path of the file.
    pub label: &'a str,
    /// The file's content.
    pub yaml: &'a str,
}

/// Why a raw JSON replay could not run.
#[derive(Debug, Error)]
pub enum RawJsonError {
    /// A declared pipeline does not parse as a processing pipeline.
    #[error("pipeline {label}: {source}")]
    Pipeline {
        /// Declared path of the pipeline.
        label: String,
        /// The underlying parse error.
        source: rsigma_eval::EvalError,
    },
    /// A declared filter does not parse as Sigma, or holds no filter document.
    #[error("filter {label}: {reason}")]
    Filter {
        /// Declared path of the filter.
        label: String,
        /// What is wrong with it.
        reason: String,
    },
    /// The rules, once transformed, do not compile.
    #[error("rule compilation with the declared pipelines/filters failed: {0}")]
    Compile(#[source] rsigma_eval::EvalError),
}

/// Count, per rule id, the documents of `documents` that `rules` match once
/// compiled with exactly `pipelines` and `filters`.
///
/// Every rule of `rules` whose `id` is a UUID is present in the result, with
/// 0 when nothing matched. Ids are compared as UUIDs, so their spelling (case)
/// in the rule file does not matter.
pub fn count_raw_json_matches(
    rules: Vec<SigmaRule>,
    pipelines: &[NamedYaml<'_>],
    filters: &[NamedYaml<'_>],
    documents: &[serde_json::Value],
) -> Result<HashMap<Uuid, usize>, RawJsonError> {
    let pipelines: Vec<Pipeline> = pipelines
        .iter()
        .map(|p| {
            parse_pipeline(p.yaml).map_err(|source| RawJsonError::Pipeline {
                label: p.label.to_string(),
                source,
            })
        })
        .collect::<Result<_, _>>()?;

    let mut counts: HashMap<Uuid, usize> = rules
        .iter()
        .filter_map(|rule| rule_uuid(rule.id.as_deref()))
        .map(|id| (id, 0))
        .collect();

    let mut collection = SigmaCollection::new();
    collection.rules = rules;
    for filter in filters {
        let parsed = parse_sigma_yaml(filter.yaml).map_err(|e| RawJsonError::Filter {
            label: filter.label.to_string(),
            reason: e.to_string(),
        })?;
        if parsed.filters.is_empty() {
            return Err(RawJsonError::Filter {
                label: filter.label.to_string(),
                reason: "no filter document".to_string(),
            });
        }
        collection.filters.extend(parsed.filters);
    }

    let mut engine = Engine::new();
    engine
        .add_collection_with_pipelines(&collection, &pipelines)
        .map_err(RawJsonError::Compile)?;

    for document in documents {
        for result in engine.evaluate(&JsonEvent::borrow(document)) {
            if let Some(id) = rule_uuid(result.header.rule_id.as_deref()) {
                *counts.entry(id).or_default() += 1;
            }
        }
    }
    Ok(counts)
}

/// A rule id as a UUID; `None` when absent or not a UUID.
fn rule_uuid(id: Option<&str>) -> Option<Uuid> {
    Uuid::parse_str(id?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str = "title: Cmd\nid: 7dbbcac2-57a0-45ac-b306-ff30a8bd2981\nstatus: test\nlevel: high\n\
        logsource:\n  category: process_creation\n  product: windows\n\
        detection:\n  selection:\n    CommandLine|contains: amsi\n  condition: selection\n";

    const MAPPING: &str = "name: fieldmapping\npriority: 100\ntransformations:\n\
        \x20 - id: map\n    type: field_name_mapping\n    mapping:\n\
        \x20     CommandLine: Event.EventData.CommandLine\n    rule_conditions:\n\
        \x20     - type: logsource\n        category: process_creation\n        product: windows\n";

    const FILTER: &str = "title: Not from svc\nid: 0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a\n\
        logsource:\n  category: process_creation\n  product: windows\n\
        filter:\n  rules:\n    - 7dbbcac2-57a0-45ac-b306-ff30a8bd2981\n\
        \x20 selection:\n    Event.EventData.User: svc\n  condition: not selection\n";

    fn rule() -> Vec<SigmaRule> {
        parse_sigma_yaml(RULE).unwrap().rules
    }

    fn id() -> Uuid {
        Uuid::parse_str(ID).unwrap()
    }

    fn documents() -> Vec<serde_json::Value> {
        vec![
            serde_json::json!({"Event": {"EventData": {"CommandLine": "reg add amsi", "User": "alice"}}}),
            serde_json::json!({"Event": {"EventData": {"CommandLine": "reg add amsi", "User": "svc"}}}),
            serde_json::json!({"Event": {"EventData": {"CommandLine": "whoami", "User": "alice"}}}),
        ]
    }

    const ID: &str = "7dbbcac2-57a0-45ac-b306-ff30a8bd2981";

    #[test]
    fn without_a_pipeline_the_raw_field_does_not_resolve() {
        let counts = count_raw_json_matches(rule(), &[], &[], &documents()).unwrap();
        assert_eq!(counts[&id()], 0);
    }

    #[test]
    fn the_declared_pipeline_is_the_field_mapping() {
        let pipelines = [NamedYaml {
            label: "map.yml",
            yaml: MAPPING,
        }];
        let counts = count_raw_json_matches(rule(), &pipelines, &[], &documents()).unwrap();
        assert_eq!(counts[&id()], 2);
    }

    #[test]
    fn a_declared_filter_removes_its_matches() {
        let pipelines = [NamedYaml {
            label: "map.yml",
            yaml: MAPPING,
        }];
        let filters = [NamedYaml {
            label: "filter.yml",
            yaml: FILTER,
        }];
        let counts = count_raw_json_matches(rule(), &pipelines, &filters, &documents()).unwrap();
        assert_eq!(counts[&id()], 1);
    }

    #[test]
    fn a_broken_pipeline_or_filter_names_its_file() {
        let bad = [NamedYaml {
            label: "bad.yml",
            yaml: "transformations: 12",
        }];
        let err = count_raw_json_matches(rule(), &bad, &[], &documents()).unwrap_err();
        assert!(err.to_string().contains("bad.yml"), "{err}");

        let not_a_filter = [NamedYaml {
            label: "rule.yml",
            yaml: RULE,
        }];
        let err = count_raw_json_matches(rule(), &[], &not_a_filter, &documents()).unwrap_err();
        assert!(err.to_string().contains("rule.yml"), "{err}");
        assert!(err.to_string().contains("no filter document"), "{err}");
    }

    /// The count is keyed by UUID: a rule whose id is written in uppercase is
    /// found under the same key as the lowercase spelling.
    #[test]
    fn an_uppercase_rule_id_is_counted_under_its_uuid() {
        let upper = parse_sigma_yaml(&RULE.replace(ID, &ID.to_uppercase()))
            .unwrap()
            .rules;
        let pipelines = [NamedYaml {
            label: "map.yml",
            yaml: MAPPING,
        }];
        let counts = count_raw_json_matches(upper, &pipelines, &[], &documents()).unwrap();
        assert_eq!(counts.len(), 1);
        assert_eq!(counts[&id()], 2);
    }
}
