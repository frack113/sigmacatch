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
      --json               Output one JSON payload instead of the console report\n\
      --full-report        List every info.yml (VALID / SKIP / error) instead of\n\
                           only the failures\n\
      --path <DIR>         Root of the sigma repository (default: ./sigma)\n\
      --rules <DIR>        Load rules from DIR only (relative paths resolve\n\
                           against --path); repeatable. Default: every rules*\n\
                           directory under --path\n\
      --hir-cache <FILE>   Cache the compiled rule subset in FILE: a matching\n\
                           cache warm-starts the engine, a cold compile writes\n\
                           it\n\
      --version, -V        Print the version and exit\n\
      --help, -h           Print this help and exit\n\
    \n\
    Notes:\n\
      The default output is CI-shaped: a table of failed info.yml files, a\n\
      Y/X Pass line, GitHub Actions error annotations and a step summary when\n\
      $GITHUB_STEP_SUMMARY is set. Exit 0 iff at least one info.yml exists and\n\
      none failed, 1 otherwise.\n\
      The run is read-only: it reports findings, it never rewrites rules or data.\n\
      JSON/NDJSON data and auxiliary .json files accept one document or one object per line.";
