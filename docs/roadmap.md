# Roadmap

Planned evolutions for sigmacatch. Items are listed in no strict order; each
becomes a tracked change when picked up. The project is WIP, so this list is
not a commitment, just the current intent.

## Regression data

- Upstream the `log` and `raw` test types into the SigmaHQ regression
  specification. sigmacatch records line-oriented Linux data (auditd, syslog,
  Sysmon tail) as `log` and unprocessed Cisco output as `raw`; the spec only
  knows `evtx`/`json`/`ndjson`/`jsonl`, so the upstream runner skips both and
  `regressiondata-check` reports the gap as a warning. The follow-up PR depends
  on [#6471](https://github.com/SigmaHQ/sigma/pull/6471) — the `rules` /
  `test_cases` rewrite of `info.yml` — landing first, and must also settle the
  runner side (`type: log` dispatch, `type: raw` handling) and the
  `SIGMA_SPEC_TYPES` list the validator documents
  ([`regression_data/validation.md`](regression_data/validation.md)), whose code
  counterpart is `logtype::SIGMA_SPEC_TYPES`.
- Reconcile the spec-side regression schema with the `rules`/`test_cases`
  rewrite. [sigma-specification#217](https://github.com/SigmaHQ/sigma-specification/pull/217)
  adds the regression-data JSON schema and spec page, but codifies the pre-#6471
  shape (`rule_metadata`/`regression_tests_info`, `<rule-id>.<ext>` sample
  naming, rule-side `regression_tests_path`, `additionalProperties: false`) and
  the lenient `match_count` of the runner on `main` today (a minimum; excess
  only warns), while sigmacatch follows #6471 (strict `match_count`, arbitrary
  sample names, rules referenced by `id` only). The spec's `v2.2.0` branch
  already carries `sigmahq/sigmahq-regression-convention.md` describing the same
  pre-#6471 shape. Until schema and #6471 agree, sigmacatch `info.yml` files
  fail the schema and `log`/`raw` cannot join the `type` enum.
- Apply per-test-case `pipelines`/`filters` during JSON replay.
  `regressiondata-check` validates those files exist but replays every JSON
  sample through the single engine built with the embedded pipelines; a test
  case that declares a field-mapping pipeline or a Sigma filter is never
  replayed with them, so it cannot be replayed faithfully. See also the
  global-filter item under [Sigma specification](#sigma-specification).
- Close the parity gaps between `regressiondata-check` and the SigmaHQ
  runner ([#210](https://github.com/frack113/sigmacatch/issues/210)): legacy
  `info.yml` schema until #6471 lands, an entry with no `test_cases`,
  per-test-case counts in the JSON, the rule directories loaded, and the
  `Mimikatz Use` double count of evtx-sigma-checker. Measured parity is in
  [regressiondata-check](user/regressiondata-check.md#parity-with-the-sigmahq-runner).
- Find why `EvtExportLog` sometimes exports no record
  ([#208](https://github.com/frack113/sigmacatch/issues/208)). On one Windows
  correlation capture, the `record_id_selector` query returned a valid file
  with 0 of the 3 selected Security records on every retry; the pure-Rust
  writer took over, so the sample is valid but not the original records'
  binary form.

## Sigma specification

Rule parsing and evaluation delegate to `rsigma` 0.31.0, which covers the full
v2.1.0 detection surface: every modifier (`neq`, `fieldref`, `base64offset`,
the time modifiers, the `utf16`/`utf16le`/`wide`/`utf16be` family), keyword
search, quantifiers (`1 of selection*`), the special field values (`''`,
`null`), and `|expand` placeholders resolved from the `placeholders:` block of
`config.yaml` (the five standard names plus custom ones). Rule validity is
enforced through rsigma's diagnostics rather than the
upstream JSON schemas; no action planned there. v2.1.0 is still the current
release (2025-09-12) and has not changed normatively since — only typo fixes —
so the specification reference stays valid. The gaps below are what remains to
be spec-complete.

- Correlation engine follow-up. The `rsigma-eval` 0.31.0 `CorrelationEngine`
  is wired in (`regression.correlation`, default off): event_count,
  value_count, temporal, temporal_ordered, absence and the metric operators
  are captured, with one regression file per Path and replay through
  `regressiondata-check` (#196). Deadman correlations are not captured, and
  chained correlations are not captured yet. Revisit the shape when the
  upstream v2.2.0 correlation changes land
  ([#196](https://github.com/SigmaHQ/sigma-specification/pull/196),
  [#205](https://github.com/SigmaHQ/sigma-specification/pull/205)).
  `detection.timeframe` (v1.x aggregation) stays ignored.
- Bound the correlation alert buffer per `group-by` group
  ([#207](https://github.com/frack113/sigmacatch/issues/207)). The buffer keeps
  `event_count_max + 1` alerts per base rule across all groups, while rsigma
  keeps that many per group: a noisy base rule (Security 4624/4625 by
  `TargetUserName`) evicts a quiet group's events, and that group's firing is
  refused with a `WARN` until a later firing is captured.
- Apply global filter rules. `filter:` documents are dropped, counted and
  warned about (zero in the corpus today), but not applied: the rules they
  target evaluate without their filter conditions. The regression-data side is
  the practical hook — see the per-test-case `filters` item under
  [Regression data](#regression-data). v2.2.0 adds `filter.rules: any`.
- Route service-less generic `category: network` rules. The generic network
  logsource is routed for its two taxonomy services (`connection` → Sysmon
  EID 3, `dns` → EID 22); a rule that omits the service should cover both,
  which requires splitting it across two concrete categories
  (`network_connection` and `dns_query`) because logsource pruning matches one
  category exactly. Such rules stay out of scope (counted and warned) until
  then.
- Capture flow-level generic network fields. The routed `connection` and
  `dns` rules use the Sysmon connection-setup and DNS query events:
  `source.*`/`destination.*` IPs and ports, `network.transport`,
  `network.type`, `network.community_id`, `dns.question.name` and
  `dns.question.type` are mapped, but `event.duration`, byte/packet counters,
  `network.state`/`history` and DNS ids/flags/answers TTL need flow
  accounting (a Zeek-style or packet input). macOS Endpoint Security exposes
  no IP network event either: macOS network telemetry needs Network Extension
  or BPF.
- Watch the v2.2.0 branch (unreleased). Adoption candidates when it lands:
  `output_fields` replacing `fields`
  ([#225](https://github.com/SigmaHQ/sigma-specification/pull/225) — sigmacatch
  does not consume `fields` today, so the rename is a no-op until a writer
  picks it up); the MITRE ATLAS tag namespace
  ([#223](https://github.com/SigmaHQ/sigma-specification/pull/223)); macOS ESF
  categories/fields
  ([#204](https://github.com/SigmaHQ/sigma-specification/pull/204)) and the
  macOS Unified Log logsource
  ([#230](https://github.com/SigmaHQ/sigma-specification/pull/230)), to align
  with the macOS collector's field vocabulary; scalar values in lists/maps and
  the `re`/`fieldref`/`neq` clarifications (rsigma 0.31.0 already matches).
  YAML anchors/aliases
  ([#224](https://github.com/SigmaHQ/sigma-specification/pull/224)) work
  through serde_yaml with no change; the taxonomy split
  ([#226](https://github.com/SigmaHQ/sigma-specification/pull/226)) is
  documentation-only.

## Distribution

- Let a first-time user clone SigmaHQ without an SSH key: an anonymous,
  read-only `https://` `sigma_repo_url`
  ([#211](https://github.com/frack113/sigmacatch/issues/211)). Today the
  Discover path in [Getting started](getting-started.md) clones it with `git`
  and runs offline.
- Authenticode-sign the Windows release executables, so SmartScreen does not
  block a first run ([#212](https://github.com/frack113/sigmacatch/issues/212)).
  The kernel driver stays unsigned and lab-only.

## Codebase organization

- Review codebase organization. The project is a single Cargo workspace with
  20 members after the layered reorganisation: `common/` (shared data models and
  services), `detection/` (Sigma engine), `runner/` (orchestration),
  `collector/*` (adapters in) and `persist/*` (adapters out), plus the binary.
  Layout is documented in [Dev Layout](dev/layout.md).
  Further structure changes still to define.

## Documentation

- Keep changelog and roadmap in `docs/`, not at the repository root. Roadmap
  lives at `docs/roadmap.md`; changelog lives at `docs/changelog.md`.
  The release workflow now writes `docs/changelog.md` via git-cliff.
