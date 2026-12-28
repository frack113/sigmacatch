// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Extract fired selections and matched fields from the engine explanation.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

/// One field an event satisfied, with the rule's pattern and the event value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct MatchedField {
    pub(crate) field: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) actual: Option<String>,
}

/// The evidence behind one hit: which selections fired and what fields matched.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct Evidence {
    pub(crate) selections: Vec<String>,
    pub(crate) matched_fields: Vec<MatchedField>,
}

/// Turn `Engine::explain_rule` JSON into evidence.
///
/// The explanation tree records `matched` on every node and `field`/`pattern`/
/// `actual` on every leaf. A branch with `matched: false` is pruned: only the
/// selections and fields of a path that actually fired are evidence.
pub(crate) fn from_explanation(explanation: &Value) -> Evidence {
    let mut selections = BTreeSet::new();
    let mut fields = BTreeMap::new();
    walk(explanation, &mut selections, &mut fields);
    Evidence {
        selections: selections.into_iter().collect(),
        matched_fields: fields.into_values().collect(),
    }
}

fn walk(
    value: &Value,
    selections: &mut BTreeSet<String>,
    fields: &mut BTreeMap<String, MatchedField>,
) {
    match value {
        Value::Object(map) => {
            if map.get("matched").and_then(Value::as_bool) == Some(false) {
                return;
            }
            if let Some(name) = map.get("name").and_then(Value::as_str) {
                selections.insert(name.to_string());
            }
            if let Some(field) = map.get("field").and_then(Value::as_str) {
                let pattern = map
                    .get("pattern")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let actual = map.get("actual").map(render_actual);
                fields
                    .entry(field.to_string())
                    .or_insert_with(|| MatchedField {
                        field: field.to_string(),
                        pattern,
                        actual,
                    });
            }
            for child in map.values() {
                walk(child, selections, fields);
            }
        }
        Value::Array(items) => {
            for item in items {
                walk(item, selections, fields);
            }
        }
        _ => {}
    }
}

fn render_actual(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}
