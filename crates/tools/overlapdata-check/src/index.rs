// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Candidate prefilter: a `(logsource, field, value)` index over corpus rules.
//!
//! Building an engine over every corpus rule is the expensive part of a run,
//! so the index narrows the rules that can match a sample before anything is
//! compiled. It is deliberately conservative: a rule is left out only when
//! the index can prove none of its positive selections can fire on the event
//! (logsource conflict, or no indexed literal value present). Anything the
//! walker cannot reason about — keywords, regex/cidr/encoding modifiers, a
//! condition satisfiable by negation alone — marks the rule always-candidate.

use std::collections::{BTreeSet, HashMap};

use rsigma_parser::{
    ConditionExpr, Detection, DetectionItem, FieldSpec, LogSource, Modifier, SelectorPattern,
    SigmaRule, SigmaValue, StringPart,
};
use serde_json::Value as JsonValue;

/// Shortest literal token kept in the index; shorter strings match almost
/// every event and would only defeat the prefilter.
const MIN_TOKEN_LEN: usize = 3;

/// The logsource triple a rule declares, lowercased for comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct LogsourceKey {
    category: Option<String>,
    product: Option<String>,
    service: Option<String>,
}

/// One `(logsource, field, value)` posting list key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PostingKey {
    logsource: LogsourceKey,
    field: String,
    value: String,
}

/// Candidate index of a corpus rule set; indices refer to `rules: &[SigmaRule]`.
pub(crate) struct CandidateIndex {
    /// Rules the value index cannot filter: always candidates when their
    /// logsource does not conflict with the event.
    always: Vec<usize>,
    /// `(logsource, field, value)` → rule indices whose selection requires
    /// that literal token to appear in the event.
    postings: HashMap<PostingKey, Vec<usize>>,
    /// Logsource of each rule, index-aligned with `rules`.
    rule_logsource: Vec<LogsourceKey>,
}

impl CandidateIndex {
    /// Index `rules`, in the order the caller will compile them.
    pub(crate) fn new(rules: &[SigmaRule]) -> Self {
        let mut always = Vec::new();
        let mut postings: HashMap<PostingKey, Vec<usize>> = HashMap::new();
        let mut rule_logsource = Vec::with_capacity(rules.len());
        for (idx, rule) in rules.iter().enumerate() {
            let logsource = logsource_key(&rule.logsource);
            rule_logsource.push(logsource.clone());
            match rule_tokens(rule) {
                Some(tokens) if !tokens.is_empty() => {
                    for (field, value) in tokens {
                        postings
                            .entry(PostingKey {
                                logsource: logsource.clone(),
                                field,
                                value,
                            })
                            .or_default()
                            .push(idx);
                    }
                }
                _ => always.push(idx),
            }
        }
        Self {
            always,
            postings,
            rule_logsource,
        }
    }

    /// Rule indices that may match `event`, ascending and deduplicated.
    pub(crate) fn candidates(&self, event: &JsonValue) -> Vec<usize> {
        let text = event.to_string().to_lowercase();
        let mut hits: BTreeSet<usize> = BTreeSet::new();
        for &idx in &self.always {
            if logsource_compatible(&self.rule_logsource[idx], event) {
                hits.insert(idx);
            }
        }
        for (key, rule_indices) in &self.postings {
            if text.contains(key.value.as_str()) && logsource_compatible(&key.logsource, event) {
                hits.extend(rule_indices.iter().copied());
            }
        }
        hits.into_iter().collect()
    }
}

/// Canonical, lowercased view of a rule logsource.
fn logsource_key(logsource: &LogSource) -> LogsourceKey {
    LogsourceKey {
        category: logsource.category.as_deref().map(str::to_lowercase),
        product: logsource.product.as_deref().map(str::to_lowercase),
        service: logsource.service.as_deref().map(str::to_lowercase),
    }
}

/// A declared logsource field conflicts only when the event carries the
/// matching injected field with a different value. A missing injected field
/// never prunes: the event may fail-open on it, so the rule stays reachable.
fn logsource_compatible(logsource: &LogsourceKey, event: &JsonValue) -> bool {
    let pairs = [
        ("category", &logsource.category),
        ("product", &logsource.product),
        ("service", &logsource.service),
    ];
    for (field, rule_value) in pairs {
        let Some(rule_value) = rule_value else {
            continue;
        };
        if let Some(event_value) = event.get(field).and_then(JsonValue::as_str)
            && !event_value.eq_ignore_ascii_case(rule_value)
        {
            return false;
        }
    }
    true
}

/// `(field, value)` pairs a rule requires at least one of to appear in an
/// event it matches, or `None` when the rule cannot be filtered by value.
fn rule_tokens(rule: &SigmaRule) -> Option<Vec<(String, String)>> {
    let detections = &rule.detection;
    if detections.conditions.is_empty() {
        return None;
    }
    let mut positive: BTreeSet<String> = BTreeSet::new();
    for condition in &detections.conditions {
        if !requires_selection(condition, detections) {
            // The condition can hold through negations alone: the rule may
            // fire without any positive selection, so no literal is required.
            return None;
        }
        collect_positive(condition, detections, &mut positive);
    }
    if positive.is_empty() {
        return None;
    }
    let mut tokens = Vec::new();
    for name in positive {
        let selection = detections.named.get(&name)?;
        tokens.extend(selection_tokens(selection)?);
    }
    tokens.sort();
    tokens.dedup();
    Some(tokens)
}

/// True when satisfying `expr` requires at least one positive selection to
/// match (an `and` needs one operand that does; an `or` needs every branch to).
fn requires_selection(expr: &ConditionExpr, detections: &rsigma_parser::Detections) -> bool {
    match expr {
        ConditionExpr::Identifier(_) => true,
        ConditionExpr::Not(_) => false,
        ConditionExpr::And(args) => args.iter().any(|arg| requires_selection(arg, detections)),
        ConditionExpr::Or(args) => args.iter().all(|arg| requires_selection(arg, detections)),
        ConditionExpr::Selector { pattern, .. } => {
            let matching = matching_names(pattern, detections);
            !matching.is_empty()
        }
    }
}

/// Selection names referenced without an odd nesting of `not`.
fn collect_positive(
    expr: &ConditionExpr,
    detections: &rsigma_parser::Detections,
    out: &mut BTreeSet<String>,
) {
    match expr {
        ConditionExpr::Identifier(name) => {
            out.insert(name.clone());
        }
        ConditionExpr::And(args) | ConditionExpr::Or(args) => {
            for arg in args {
                collect_positive(arg, detections, out);
            }
        }
        ConditionExpr::Not(_) => {}
        ConditionExpr::Selector { pattern, .. } => {
            out.extend(matching_names(pattern, detections));
        }
    }
}

/// Names in `detections.named` a selector pattern matches.
fn matching_names(
    pattern: &SelectorPattern,
    detections: &rsigma_parser::Detections,
) -> Vec<String> {
    let mut names: Vec<String> = detections
        .named
        .keys()
        .filter(|name| pattern.matches_detection_name(name))
        .cloned()
        .collect();
    names.sort();
    names
}

/// Tokens a selection requires when it matches, or `None` when a matching
/// selection could avoid every indexed literal.
fn selection_tokens(detection: &Detection) -> Option<Vec<(String, String)>> {
    match detection {
        // Every item must match, so any literal from any item is required.
        Detection::AllOf(items) => {
            let mut tokens = Vec::new();
            for item in items {
                tokens.extend(item_tokens(item));
            }
            (!tokens.is_empty()).then_some(tokens)
        }
        // Any branch may match: every branch must yield a required literal.
        Detection::AnyOf(branches) => {
            let mut tokens = Vec::new();
            for branch in branches {
                tokens.extend(selection_tokens(branch)?);
            }
            (!tokens.is_empty()).then_some(tokens)
        }
        // A mixed mapping: branches that cannot be indexed do not weaken a
        // token another branch requires.
        Detection::And(branches) => {
            let mut tokens = Vec::new();
            for branch in branches {
                if let Some(branch_tokens) = selection_tokens(branch) {
                    tokens.extend(branch_tokens);
                }
            }
            (!tokens.is_empty()).then_some(tokens)
        }
        Detection::Keywords(_) | Detection::ArrayMatch { .. } | Detection::Conditional { .. } => {
            None
        }
    }
}

/// `(field, value)` tokens one detection item requires when it matches.
fn item_tokens(item: &DetectionItem) -> Vec<(String, String)> {
    let Some(field) = item.field.name.as_deref() else {
        return Vec::new();
    };
    if !is_tokenizable(&item.field) {
        return Vec::new();
    }
    let field = field.to_lowercase();
    item.values
        .iter()
        .filter_map(|value| value_token(value).map(|token| (field.clone(), token)))
        .collect()
}

/// Modifiers that leave the literal value in the event untouched. Anything
/// that rewrites the value (encoding, regex, expand, windash) or compares it
/// differently (cidr, fieldref, numeric comparison) is not tokenizable.
fn is_tokenizable(field: &FieldSpec) -> bool {
    field.modifiers.iter().all(|m| {
        matches!(
            m,
            Modifier::Contains
                | Modifier::StartsWith
                | Modifier::EndsWith
                | Modifier::All
                | Modifier::Cased
                | Modifier::IgnoreCase
        )
    })
}

/// The longest literal fragment of a value, when long enough to index.
fn value_token(value: &SigmaValue) -> Option<String> {
    match value {
        SigmaValue::String(sigma_string) => {
            let longest = sigma_string
                .parts
                .iter()
                .filter_map(|part| match part {
                    StringPart::Plain(text) => Some(text.as_str()),
                    StringPart::Special(_) => None,
                })
                .max_by_key(|text| text.len())?;
            let token = longest.trim().to_lowercase();
            (token.chars().count() >= MIN_TOKEN_LEN).then_some(token)
        }
        SigmaValue::Integer(n) => {
            let token = n.to_string();
            (token.len() >= MIN_TOKEN_LEN).then_some(token)
        }
        SigmaValue::Float(_) | SigmaValue::Bool(_) | SigmaValue::Null => None,
    }
}
