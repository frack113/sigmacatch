# Roadmap

Planned evolutions for sigmacatch. Items are listed in no strict order; each
becomes a tracked change when picked up. The project is WIP, so this list is
not a commitment, just the current intent.

## CI/CD

- Improve CI/CD. Current required checks are documented in
  [Contributing](https://github.com/frack113/sigmacatch/blob/main/CONTRIBUTING.md):
  `cargo fmt --check`, `cargo clippy --all-targets -W warnings`, `cargo test`,
  the macOS clippy/test pass, the Windows cross-build
  (`cargo xwin build --release --target x86_64-pc-windows-msvc`), plus
  `typos`, `zizmor`, markdownlint and `cargo deny`. Scope and concrete
  improvements still to define.
- Gate the declared MSRV. The workspace sets `rust-version = "1.97.1"`
  (inherited by every member) but no CI job builds with it — all jobs run
  `toolchain: stable`, and the guarantee rests on a manual check recorded in
  `Cargo.toml`. Add a CI job that builds and tests with exactly 1.97.1 so the
  declared MSRV stays true; bump both together when rsigma raises its own.

## Collectors

- Resolve the disabled `init_module` eBPF tracepoints. Attaching
  `sys_enter_init_module`/`sys_exit_init_module` caused a startup segfault on
  the AlmaLinux test VM; the attachments are commented out in
  `collector/ebpf/src/ebpf.rs` while the probe handlers remain in the BPF
  object. The investigation is pending and the gap is tracked nowhere else —
  either fix the attach path, or drop the handlers and state that legacy
  `init_module` loads are not captured (`finit_module` and `delete_module`
  still are).
- Decide the kernel-driver distribution story. The release zip ships the
  `driver`-feature client binary but not the driver itself, a distributable
  build needs an EV certificate, and the test VM runs test-signed
  ([Driver](dev/windows/driver.md)). Choose one: ship a test-signed
  `sigmacatch.sys` with the test-signing instructions, keep the driver
  CI-only and document the local build as the supported path, or pursue the
  certificate.

## Git transport

- Enforce the configured git timeouts. `git.clone_timeout_secs` and
  `git.fetch_timeout_secs` are accepted and range-checked but never applied:
  the clone path sets no deadline and fetch/push run with
  `CancelToken::never()`, so a hung remote blocks the run indefinitely
  ([Configuration](user/config.md) documents the gap). Wire both values into
  the grit-lib cancel tokens and decide whether push gets a deadline of its
  own (no config key today).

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

## Sigma specification

Rule parsing and evaluation delegate to `rsigma` 0.30.0, which covers the full
v2.1.0 detection surface: every modifier (`neq`, `fieldref`, `base64offset`,
the time modifiers, the `utf16`/`utf16le`/`wide`/`utf16be` family), keyword
search, quantifiers (`1 of selection*`), and the special field values (`''`,
`null`). Rule validity is enforced through rsigma's diagnostics rather than the
upstream JSON schemas; no action planned there. v2.1.0 is still the current
release (2025-09-12) and has not changed normatively since — only typo fixes —
so the specification reference stays valid. The gaps below are what remains to
be spec-complete.

- Expand the `|expand` placeholders. Today the priority-0 pipeline rejects
  every rule whose `|expand` placeholders no pipeline resolves
  (`allow_unresolved: false`, sigmacatch ships no variables), as the
  specification requires — without the rejection a missing field expands to
  `""` and `contains ""` matches everything, silently disabling `not filter`
  (#129). No corpus rule uses `|expand` today, so the rejection is preventive;
  when rules land they are dropped, counted and warned. The action is a
  placeholder-variables pipeline for the five standard placeholders
  (`%Administrators%`, `%JumpServers%`, `%Workstations%`, `%Servers%`,
  `%DomainControllers%`), fed from configuration, so those rules stop being
  dropped; custom placeholders stay a configuration extension.
- Make dropped `correlation:` documents visible. The loader reads
  `SigmaCollection::rules` only: correlation documents are dropped with no
  counter and no warning — the same silent coverage loss `rules_parse_failed`
  exists to prevent. The SigmaHQ corpus ships none today, so nothing is lost
  yet; the first step is to count and warn like the other drop categories.
- Integrate the correlation engine. `rsigma-eval` 0.30.0 ships a
  `CorrelationEngine` (event_count, value_count, temporal, temporal_ordered,
  absence and deadman correlations, the metric operators, timespan windows,
  bloom prefilter, late/delayed event tolerance). Wiring it into
  the continuous runner means per-rule stateful event buffers and lifecycle
  management; design it together with the upstream v2.2.0 correlation changes
  ([#196](https://github.com/SigmaHQ/sigma-specification/pull/196),
  [#205](https://github.com/SigmaHQ/sigma-specification/pull/205)) so
  sigmacatch does not build against a shape that is about to move.
  `detection.timeframe` (v1.x aggregation) stays ignored until then.
- Surface global filter rules. `filter:` documents are dropped like
  correlations (zero in the corpus today). The regression-data side is the
  practical hook — see the per-test-case `filters` item under
  [Regression data](#regression-data). v2.2.0 adds `filter.rules: any`.
- Route the generic `network` logsource category. v2.1.0 added a product-less
  `category: network` (services `connection`, `dns`) with its own generic field
  vocabulary. No corpus rule uses it yet and sigmacatch has no network
  telemetry collector; when rules land, decide whether they are out of scope
  (and say so in the resolver warnings) or need a new input.
- Fix v2.1.0 tag handling. The tags appendix added the `d3fend` namespace and
  `attack.ds*`/`attack.m*`/`attack.a*` (data sources, mitigations, assets).
  `attack_techniques()` classifies `ds*` as a tactical group and the ART link
  builder mangles the result; one corpus rule already carries `attack.ds0005`.
  The remaining namespaces (`car`, `cve`, `stp`, `tlp`, `detection`) are
  metadata-only for sigmacatch.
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
  the `re`/`fieldref`/`neq` clarifications (rsigma 0.30.0 already matches).
  YAML anchors/aliases
  ([#224](https://github.com/SigmaHQ/sigma-specification/pull/224)) work
  through serde_yaml with no change; the taxonomy split
  ([#226](https://github.com/SigmaHQ/sigma-specification/pull/226)) is
  documentation-only.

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
