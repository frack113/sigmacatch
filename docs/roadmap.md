# Roadmap

Planned evolutions for sigmacatch. Each item links its tracking issue and gives
the short version; the issue holds the detail. The project is WIP, so this
list is the current intent, not a commitment.

## Regression data

- [issue #191](https://github.com/frack113/sigmacatch/issues/191) — Upstream
  the `log` and `raw` test types into the SigmaHQ regression specification.
  Waits on SigmaHQ/sigma#6471 and the runner side (`type: log` dispatch,
  `type: raw` handling, `SIGMA_SPEC_TYPES`).
- [issue #192](https://github.com/frack113/sigmacatch/issues/192) — Reconcile
  the spec-side regression schema with the `rules`/`test_cases` rewrite. Until
  schema and #6471 agree, sigmacatch `info.yml` files fail the schema and
  `log`/`raw` cannot join the `type` enum.
- [issue #210](https://github.com/frack113/sigmacatch/issues/210) — Close the
  parity gaps with the SigmaHQ runner. One item left: the `Mimikatz Use`
  double count of evtx-sigma-checker, an upstream decision. Measured parity
  is in
  [regressiondata-check](user/regressiondata-check.md#parity-with-the-sigmahq-runner).
- [issue #260](https://github.com/frack113/sigmacatch/issues/260) — Replay
  macOS JSON samples in `regressiondata-check`: they currently fall back to the
  Windows logsource, and no macOS entry is replayed in CI.
- [issue #262](https://github.com/frack113/sigmacatch/issues/262) — Upstream
  the correlation regression-data format (`path` as a list) and include
  correlation entries in automatic PRs.
- [issue #261](https://github.com/frack113/sigmacatch/issues/261) — Report
  regression-data coverage across every sample format: `list-rules --coverage`
  counts `.evtx` only, and the "rule with no entry" audit has no tool.

## Sigma specification

- [issue #255](https://github.com/frack113/sigmacatch/issues/255) —
  Correlation follow-up: capture deadman and chained correlations, waiting on
  the upstream v2.2.0 correlation changes
  ([#196](https://github.com/SigmaHQ/sigma-specification/pull/196),
  [#205](https://github.com/SigmaHQ/sigma-specification/pull/205)).
- [issue #256](https://github.com/frack113/sigmacatch/issues/256) — Apply
  global filter rules: `filter:` documents are dropped, counted and warned
  about (zero in the corpus today), not applied. The regression-data side
  already honours a JSON test case's `filters`
  ([#193](https://github.com/frack113/sigmacatch/issues/193)).
- [issue #257](https://github.com/frack113/sigmacatch/issues/257) — Route
  service-less generic `category: network` rules across both taxonomy services
  (`connection` → Sysmon EID 3, `dns` → EID 22); they stay out of scope
  (counted and warned) until then.
- [issue #258](https://github.com/frack113/sigmacatch/issues/258) — Capture
  flow-level network fields (`event.duration`, byte/packet counters,
  `network.state`/`history`, DNS ids/flags/answers TTL) and macOS network
  telemetry (Network Extension or BPF).
- [issue #199](https://github.com/frack113/sigmacatch/issues/199) — Watch the
  v2.2.0 branch: `output_fields` replacing `fields`, the MITRE ATLAS tag
  namespace, macOS ESF categories/fields and the Unified Log logsource;
  rsigma 0.31.0 already matches the `re`/`fieldref`/`neq` clarifications.

## Distribution

- [issue #259](https://github.com/frack113/sigmacatch/issues/259) — Decide
  macOS release signing and notarization, or document the Gatekeeper prompt as
  SmartScreen is documented for Windows.

Decision on record
([issue #212](https://github.com/frack113/sigmacatch/issues/212), closed): the
Windows release executables stay unsigned — SignPath Foundation declined the
application for lack of public visibility and no paid certificate is used. The
download path documents the SmartScreen prompt
([Code signing](dev/build.md#code-signing)); a reapplication is a new issue
once adoption grows.

## CI and testing

- [issue #265](https://github.com/frack113/sigmacatch/issues/265) — Fuzz the
  untrusted-input parsers (EVTX, event XML, syslog, audit) that the security
  policy puts in scope.
- [issue #264](https://github.com/frack113/sigmacatch/issues/264) — Automate
  live collector smoke tests on the test VMs; the launch scripts live with the
  maintainer today.
- [issue #263](https://github.com/frack113/sigmacatch/issues/263) — Adopt an
  Archify code-analysis baseline in CI
  ([Code analysis](dev/code-analysis.md)).
