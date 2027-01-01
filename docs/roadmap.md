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
- [issue #262](https://github.com/frack113/sigmacatch/issues/262) — Upstream
  the correlation regression-data format (`path` as a list) and include
  correlation entries in automatic PRs.

## Sigma specification

- [issue #255](https://github.com/frack113/sigmacatch/issues/255) —
  Correlation follow-up: capture deadman and chained correlations, waiting on
  the upstream v2.2.0 correlation changes
  ([#196](https://github.com/SigmaHQ/sigma-specification/pull/196),
  [#205](https://github.com/SigmaHQ/sigma-specification/pull/205)).
- [issue #258](https://github.com/frack113/sigmacatch/issues/258) — Capture
  flow-level network fields (`event.duration`, byte/packet counters,
  `network.state`/`history`, DNS ids/flags/answers TTL) and macOS network
  telemetry (Network Extension or BPF).
- [issue #199](https://github.com/frack113/sigmacatch/issues/199) — Watch the
  v2.2.0 branch: `output_fields` replacing `fields`, the MITRE ATLAS tag
  namespace, macOS ESF categories/fields and the Unified Log logsource;
  rsigma 0.31.0 already matches the `re`/`fieldref`/`neq` clarifications.

## Distribution

No open issue.

Decisions on record:

- [Issue #212](https://github.com/frack113/sigmacatch/issues/212) (closed): the
  Windows release executables stay unsigned — SignPath Foundation declined the
  application for lack of public visibility and no paid certificate is used.
  The download path documents the SmartScreen prompt
  ([Code signing](dev/build.md#code-signing)); a reapplication is a new issue
  once adoption grows.
- [Issue #259](https://github.com/frack113/sigmacatch/issues/259) (closed): the
  macOS release executables are neither signed for distribution nor
  notarized — the project buys no Apple Developer ID, as it buys no
  certificate for Windows. What Gatekeeper does depends on how the file
  arrived: a file fetched with `curl` or copied with `scp` runs once it is
  made executable, a file downloaded with a browser is blocked on macOS 26
  until its quarantine attribute is removed
  ([Code signing](dev/build.md#code-signing)).

## CI and testing

- [issue #264](https://github.com/frack113/sigmacatch/issues/264) — Automate
  live collector smoke tests on the test VMs. The command lines of a round,
  per VM and mode, are in `diags/README.md`; starting the VMs, reaching them
  and running elevated on Windows stay with the maintainer's tooling, and
  nothing in CI runs a live capture.
- [issue #299](https://github.com/frack113/sigmacatch/issues/299) — Score an
  off-precondition run as invalid (`score.sh` reads the preconditions from the
  files of the run, exit code 3) and add the missing metrics to the cycle
  record: current resident set, write latency, and the events the eBPF probe
  fails to emit.
- [issue #300](https://github.com/frack113/sigmacatch/issues/300) — Publish a
  text summary per run and version under `diags/runs/`, with a fingerprint of
  the round's rules and payload, and render the figures of the
  [diagnostics synthesis](dev/diagnostics-synthesis.md) as charts. Waits on
  #299.
- [issue #301](https://github.com/frack113/sigmacatch/issues/301) — Stamp every
  eBPF event in the probe with the kernel time of the event (ABI V4) and count
  the events the probe fails to emit; the latency and loss metrics of #299
  read them.
- [issue #310](https://github.com/frack113/sigmacatch/issues/310) — Pin the
  third-party GitHub Actions to a commit SHA, the tag kept in a comment, and
  compile the fuzz harness on the pull requests that touch it or the
  functions it wraps.

## Code quality

- [issue #308](https://github.com/frack113/sigmacatch/issues/308) — Name the
  global filters that are dropped, with their path and the reason, leave a
  consistent rule set when rules are removed, and cover the filters' target
  kinds with tests. Follows the global filters of #275; what a filter does
  to a rule does not change.
- [issue #311](https://github.com/frack113/sigmacatch/issues/311) — Review
  follow-ups of the 0.13.0 cycle that belong to no other issue: the tools,
  the runner, the macOS and Windows collectors, the run loop, the git layer
  and the writers. One pull request per finding, or a line closed here when
  it is judged not worth a change.

## Documentation

- [issue #302](https://github.com/frack113/sigmacatch/issues/302) —
  Reorganise the Dev section: one entrance per platform, a telemetry page
  that is a pure inventory, and a test lab page that says what is reproducible
  from the checkout.
- [issue #303](https://github.com/frack113/sigmacatch/issues/303) — One source
  for the build commands (Getting Started), a `diags/README.md` that keeps only
  the how-to, and a complete documentation list in the README.
