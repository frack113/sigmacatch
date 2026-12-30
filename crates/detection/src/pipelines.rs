// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! The six embedded processing pipelines, and the parallel rule compilation
//! that applies them.

use crate::DetectionError;
use rayon::prelude::*;
use rsigma_eval::pipeline::{Pipeline, PipelineState, parse_pipeline};
use rsigma_eval::{CompiledRule, Engine, EvalError, apply_pipelines, compile_rule};
use rsigma_parser::{FilterRule, SigmaCollection, SigmaRule};
use sigmacatch_core::rule::{generic_network_services, is_generic_network_rule};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

/// Rejection policy for rules carrying an `|expand` placeholder that no
/// configured variable resolves (see the pipeline's own comment).
pub const PLACEHOLDER_PIPELINE: &str = include_str!("./pipelines/0_placeholders.yml");

/// Windows logsource add_condition + change_logsource transformations.
pub const WIN_LOGSOURCE_PIPELINE: &str = include_str!("./pipelines/1_win_logsource.yml");

/// Windows field_name_mapping transformations.
pub const WIN_FIELD_PIPELINE: &str = include_str!("./pipelines/2_win_field_name.yml");

/// Linux logsource add_condition + change_logsource transformations.
pub const LNX_LOGSOURCE_PIPELINE: &str = include_str!("./pipelines/3_lnx_logsource.yml");

/// Linux field_name_mapping transformations.
pub const LNX_FIELD_PIPELINE: &str = include_str!("./pipelines/4_lnx_field_name.yml");

/// Generic `category: network` routing transformations (Sigma v2.1.0).
pub const GENERIC_NETWORK_PIPELINE: &str = include_str!("./pipelines/5_generic_network.yml");

/// The embedded pipelines, parsed once and cloned per engine rebuild.
pub(crate) struct Pipelines {
    /// Rules whose `|expand` placeholders are unresolved are rejected here.
    pub(crate) placeholders: Pipeline,
    win_logsource: Pipeline,
    win_field: Pipeline,
    /// Linux-specific pipelines for Sysmon-for-Linux events (product: linux).
    lnx_logsource: Pipeline,
    lnx_field: Pipeline,
    /// Generic `category: network` routing (Sigma v2.1.0, product-less).
    generic_network: Pipeline,
}

impl Pipelines {
    /// Parse the six embedded pipelines, in `priority` order, feeding the
    /// configured placeholder variables to the priority-0 placeholder policy.
    pub(crate) fn parse(
        placeholders: &BTreeMap<String, Vec<String>>,
    ) -> Result<Self, DetectionError> {
        let mut placeholder_pipeline =
            parse_embedded_pipeline("placeholders", PLACEHOLDER_PIPELINE)?;
        placeholder_pipeline.vars = placeholders
            .iter()
            .map(|(name, values)| (name.clone(), values.clone()))
            .collect();
        Ok(Self {
            placeholders: placeholder_pipeline,
            win_logsource: parse_embedded_pipeline("win_logsource", WIN_LOGSOURCE_PIPELINE)?,
            win_field: parse_embedded_pipeline("win_field", WIN_FIELD_PIPELINE)?,
            lnx_logsource: parse_embedded_pipeline("lnx_logsource", LNX_LOGSOURCE_PIPELINE)?,
            lnx_field: parse_embedded_pipeline("lnx_field", LNX_FIELD_PIPELINE)?,
            generic_network: parse_embedded_pipeline("generic_network", GENERIC_NETWORK_PIPELINE)?,
        })
    }

    /// The pipelines in the order [`apply_pipelines`] must see them.
    pub(crate) fn ordered(&self) -> [&Pipeline; 6] {
        [
            &self.placeholders,
            &self.win_logsource,
            &self.win_field,
            &self.lnx_logsource,
            &self.lnx_field,
            &self.generic_network,
        ]
    }

    /// Why the placeholder policy rejects `rule` — it carries an `|expand`
    /// placeholder that no pipeline variable resolves — or `None` when the
    /// policy accepts it.
    ///
    /// Replays the policy pipeline on a clone instead of matching the text of
    /// the error rsigma-eval returns, so the two cannot disagree.
    pub(crate) fn rejection(&self, rule: &SigmaRule) -> Option<EvalError> {
        // Seed the state with the pipeline's variables, as `apply_pipelines`
        // does when the engine compiles: a configured placeholder resolves and
        // must not be reported as a rejection.
        let mut state = PipelineState::new(self.placeholders.vars.clone());
        self.placeholders.apply(&mut rule.clone(), &mut state).err()
    }
}

/// Parse one embedded pipeline, naming it in the error.
fn parse_embedded_pipeline(name: &'static str, yaml: &str) -> Result<Pipeline, DetectionError> {
    parse_pipeline(yaml).map_err(|source| DetectionError::Pipeline { name, source })
}

/// The rule variants to compile: a product-less generic `category: network`
/// rule that names no service is split into one variant per taxonomy service
/// (`connection`, `dns`), with the service set so the generic-network pipeline
/// routes each variant onto its concrete category — a compiled rule carries
/// one concrete category and logsource pruning matches it exactly. Every other
/// rule compiles once.
pub(crate) fn routed_variants(rule: &SigmaRule) -> Vec<Cow<'_, SigmaRule>> {
    if is_generic_network_rule(rule) && rule.logsource.service.is_none() {
        return generic_network_services(rule)
            .iter()
            .map(|service| {
                let mut variant = rule.clone();
                variant.logsource.service = Some((*service).to_string());
                Cow::Owned(variant)
            })
            .collect();
    }
    vec![Cow::Borrowed(rule)]
}

/// Every rule with its compile variants, in input order: `(index in the
/// input slice, variant)`.
fn compile_inputs(rules: &[SigmaRule]) -> Vec<(usize, Cow<'_, SigmaRule>)> {
    rules
        .iter()
        .enumerate()
        .flat_map(|(idx, rule)| {
            routed_variants(rule)
                .into_iter()
                .map(move |variant| (idx, variant))
        })
        .collect()
}

/// Map errors reported against variant indices back to the input rule index,
/// keeping one error per input rule: the two variants of a service-less generic
/// network rule report a single failure.
fn remap_variant_errors(
    errors: Vec<(usize, EvalError)>,
    inputs: &[(usize, Cow<'_, SigmaRule>)],
) -> Vec<(usize, EvalError)> {
    let mut seen = HashSet::new();
    errors
        .into_iter()
        .filter_map(|(variant_idx, error)| {
            let input_idx = inputs[variant_idx].0;
            seen.insert(input_idx).then_some((input_idx, error))
        })
        .collect()
}

/// Compile `rules` into `engine`, expanding each rule to its routed variants.
///
/// With `retain_hir`, `engine` must already carry the embedded pipelines and
/// is fed through `Engine::add_rules` so its HIR is kept for `save_hir`;
/// otherwise lowering and compilation run here in parallel and the compiled
/// rules are handed over without HIR. Errors are returned as `(index in
/// `rules`, error)`.
pub(crate) fn add_rules(
    engine: &mut Engine,
    pipelines: &Pipelines,
    rules: &[SigmaRule],
    retain_hir: bool,
) -> Vec<(usize, EvalError)> {
    if retain_hir {
        let inputs = compile_inputs(rules);
        let errors = engine.add_rules(inputs.iter().map(|(_, variant)| variant.as_ref()));
        remap_variant_errors(errors, &inputs)
    } else {
        add_rules_parallel(engine, pipelines, rules)
    }
}

/// Load `rules` and the global `filters` into `engine` as one collection.
///
/// With global filters the engine must compile the rules itself
/// (`Engine::add_collection`): it rewrites each filter by the pipelines in the
/// context of every rule it targets, as it does for the rules. That path is
/// serial and stops at the first rule or filter that fails, so it is reserved
/// for rule sets that carry a filter.
pub(crate) fn add_collection_with_filters(
    engine: &mut Engine,
    rules: &[SigmaRule],
    filters: &[FilterRule],
) -> std::result::Result<(), EvalError> {
    let mut collection = SigmaCollection::new();
    collection.rules = rules.to_vec();
    collection.filters = filters.to_vec();
    engine.add_collection(&collection)
}

/// The rules the placeholder policy accepts: a rejected rule must not reach
/// [`add_collection_with_filters`], which stops at the first failure instead of
/// skipping it.
pub(crate) fn placeholder_accepted_rules(
    rules: &[SigmaRule],
    pipelines: &Pipelines,
) -> Vec<SigmaRule> {
    rules
        .iter()
        .filter(|rule| pipelines.rejection(rule).is_none())
        .cloned()
        .collect()
}

/// Add `rules` to `engine` like `Engine::add_rules`, but lower and compile the
/// rules (and their routed variants) in parallel.
///
/// Each variant is cloned, run through `pipelines` (in the order the engine
/// uses: stable by priority), lowered and compiled on a rayon worker; the
/// compiled rules are then handed to the engine in input order with a single
/// index rebuild. Errors are returned as `(index in input, error)`, like
/// `Engine::add_rules`.
///
/// The compiled rules are added through `extend_compiled_rules`, which does not
/// retain their HIR, so a caller that needs `save_hir` must use [`add_rules`]
/// with `retain_hir`.
pub(crate) fn add_rules_parallel(
    engine: &mut Engine,
    pipelines: &Pipelines,
    rules: &[SigmaRule],
) -> Vec<(usize, EvalError)> {
    let inputs = compile_inputs(rules);
    let mut ordered: Vec<Pipeline> = pipelines.ordered().into_iter().cloned().collect();
    ordered.sort_by_key(|p| p.priority);

    let results: Vec<Result<CompiledRule, EvalError>> = inputs
        .par_iter()
        .map(|(_, variant)| {
            let mut transformed = variant.as_ref().clone();
            apply_pipelines(&ordered, &mut transformed)?;
            compile_rule(&transformed)
        })
        .collect();

    let mut compiled = Vec::with_capacity(results.len());
    let mut variant_errors = Vec::new();
    for (idx, result) in results.into_iter().enumerate() {
        match result {
            Ok(rule) => compiled.push(rule),
            Err(e) => variant_errors.push((idx, e)),
        }
    }
    engine.extend_compiled_rules(compiled);
    remap_variant_errors(variant_errors, &inputs)
}
