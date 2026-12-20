// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! The six embedded processing pipelines, and the parallel rule compilation
//! that applies them.

use crate::DetectionError;
use rayon::prelude::*;
use rsigma_eval::pipeline::{Pipeline, PipelineState, parse_pipeline};
use rsigma_eval::{CompiledRule, Engine, EvalError, apply_pipelines, compile_rule};
use rsigma_parser::SigmaRule;
use std::collections::BTreeMap;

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

/// Add `rules` to `engine` like `Engine::add_rules`, but lower and compile the
/// rules in parallel.
///
/// Each rule is cloned, run through `pipelines` (in the order the engine uses:
/// stable by priority), lowered and compiled on a rayon worker; the compiled
/// rules are then handed to the engine in input order with a single index
/// rebuild. Errors are returned as `(index in input, error)`, like
/// `Engine::add_rules`.
///
/// The compiled rules are added through `extend_compiled_rules`, which does not
/// retain their HIR, so a caller that needs `save_hir` must use
/// `Engine::add_rules` instead.
pub(crate) fn add_rules_parallel(
    engine: &mut Engine,
    pipelines: &Pipelines,
    rules: &[SigmaRule],
) -> Vec<(usize, EvalError)> {
    let mut ordered: Vec<Pipeline> = pipelines.ordered().into_iter().cloned().collect();
    ordered.sort_by_key(|p| p.priority);

    let results: Vec<Result<CompiledRule, EvalError>> = rules
        .par_iter()
        .map(|rule| {
            let mut transformed = rule.clone();
            apply_pipelines(&ordered, &mut transformed)?;
            compile_rule(&transformed)
        })
        .collect();

    let mut compiled = Vec::with_capacity(results.len());
    let mut errors = Vec::new();
    for (idx, result) in results.into_iter().enumerate() {
        match result {
            Ok(rule) => compiled.push(rule),
            Err(e) => errors.push((idx, e)),
        }
    }
    engine.extend_compiled_rules(compiled);
    errors
}
