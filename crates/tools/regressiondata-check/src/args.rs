// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Command-line help and version.

/// The version a run reports, so a remote CI log names the checker it ran.
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

pub(crate) const HELP: &str = "regressiondata-check — validate regression data against loaded rules\n\
    \n\
    Usage: regressiondata-check [OPTIONS]\n\
    \n\
    Options:\n\
      --json               Output one JSON payload instead of the [i/n] console stream\n\
      --github             Also emit GitHub Actions error annotations and append a\n\
                           summary to $GITHUB_STEP_SUMMARY (exclusive with --json)\n\
      --ignore             Skip invalid entries without counting them\n\
      --path <DIR>         Root of the sigma repository (default: ./sigma)\n\
      --version, -V        Print the version and exit\n\
      --help, -h           Print this help and exit\n\
    \n\
    Notes:\n\
      The default output is CI-shaped: one [i/n] line per entry, then a compact\n\
      summary and the failed-rules list.\n\
      The run is read-only: it reports findings, it never rewrites rules or data.\n\
      JSON/NDJSON data and auxiliary .json files accept one document or one object per line.";
