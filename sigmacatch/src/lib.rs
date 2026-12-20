// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Single `sigmacatch` package: one binary (`sigmacatch`) plus a second
//! artifact (`regressiondata-check`). Cargo features select which input crates
//! are linked in: `winevt`, `evtx`, `auditd`, `builtin`, `sysmon` and `macos`
//! are on by default where the platform supports them; `etw`/`driver` on
//! Windows and `ebpf` on Linux stay opt-in.
//!
//! The shared data model and configuration live in [`sigmacatch_core`], the
//! Sigma engine in `sigmacatch-detection`, and the collection → detection →
//! regression orchestration in `sigmacatch-runner`; core and the runner are
//! re-exported here. Only the input adapters are gated by features, inside
//! their own crates.

pub use sigmacatch_core::{RegressionSinkFactory, cli, config, evtx_reader, logging, rule, types};

/// The `sigmacatch-runner` orchestration crate (collector trait, fan-in and
/// the continuous / one-shot loop). The concrete detection engine lives in
/// `sigmacatch-detection`; the runner wires it into the collector.
pub use sigmacatch_runner as runner;

/// Regression-data output: shared vocabulary from core plus the concrete
/// SigmaHQ writer crate.
pub mod regression {
    pub use sigmacatch_core::regression::*;
    pub use sigmacatch_output_regression::{RegressionEntry, SigmahqRegression};
}

/// Output factory. The binary builds the sink and injects it into the runner,
/// mirroring how each input crate builds its event producer.
pub mod output_factory;

// Input orchestrators. Each real input crate owns its gates; this module only
// aliases them and hosts the OS-specific fan-in/fan-out glue.
pub mod orchestrators;
