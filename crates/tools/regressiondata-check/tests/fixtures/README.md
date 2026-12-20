# Test fixtures

- `sigma/` — the single committed minimal Sigma root consumed by this crate's
  CLI tests and by the regression check steps of the `linux` CI job (see
  `sigma/README.md`). The `.gitignore` negations
  (`crates/tools/regressiondata-check/tests/fixtures/**/regression_data/`,
  `**/*.log`) keep it tracked despite the repo-wide ignore rules.

  The `linux` job derives the negative and malformed variants in
  `$RUNNER_TEMP` from this tree: it removes the Windows rule for the negative
  case, and strips the JSON trailing newline plus the canonical `info.yml`
  indentation for the malformed case — the run must fail and leave the tree
  byte-identical. No duplicate trees are committed.

The canonical binary EVTX fixtures live in `crates/common/core/tests/fixtures/`, whose
`README.md` documents their provenance, consumers and regeneration.
