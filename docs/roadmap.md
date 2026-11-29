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
