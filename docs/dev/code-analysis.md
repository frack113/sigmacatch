# Code analysis

Reference page: what Archify's Code Analysis reports on this repository, how to
run it, and how to read it. The findings themselves are not published here;
they describe the tree of one commit, and the report is regenerated in one
command.

## When to run it

Before an architecture refactor, after adding or moving a crate, and whenever
the crate graph in [Layout](layout.md) is in doubt. The tool is the Archify
skill installed outside this repository; the rust adapter needs `cargo` and
`rustc` (1.71+) and reads the root `Cargo.toml`.

## Run

```bash
# from the repository root; <archify> is the installed Archify skill directory
node <archify>/bin/archify.mjs code-analysis prepare . --language rust \
  --out .archify/code-analysis-rust
```

Open the printed `.archify/code-analysis-rust/analysis/repo.analysis.html` in
a browser. `--out` is required for a persistent report; `.archify/` is
gitignored and never published. `code-analysis serve` runs the same analysis
behind a local server that can re-analyse after a source edit.

## What it measures

Static analysis of the workspace: the module dependency graph
(`module-graph.json`), per-function cyclomatic complexity and nesting depth,
and coupling signals — concentration (how many modules depend on one crate),
import cycles, internal leaks. Every finding carries a severity (`error`,
`warning`, `info`), the module or function it points at, and the source line
it comes from.

The rust adapter excludes tests and generated files, and counts symbols it
cannot resolve as unknowns rather than errors. A clean verdict says nothing
about runtime behaviour, and a finding is a maintenance signal, not a defect
to fix on sight: a large function can have the right shape, and a concentrated
crate is often the design (the shared core).

## Use the report

- A finding opens its source excerpt; **Copy task** turns it into a prompt an
  agent can work from.
- Keep the report local: it carries captured source excerpts and absolute paths
  from the machine that ran it.
- Re-run it when the tree moves; it costs less than trusting an old report.

## Track known debt in CI

`code-analysis check` is the headless form; it exits non-zero on findings at or
above `--fail-on` (default `warning`). Record the debt already present once,
with reasons, and commit the baseline file:

```bash
node <archify>/bin/archify.mjs code-analysis check . --language rust \
  --baseline analysis-baseline.json --update-baseline --reason "existing debt when analysis was adopted"
node <archify>/bin/archify.mjs code-analysis check . --language rust \
  --baseline analysis-baseline.json --fail-on error
```

Accepted findings stay listed with their reason and stop counting toward the
verdict: the baseline records a decision to wait, not a repair.

## What stays out of this page

Current numbers, hotspots and cycles are not copied here; they change with
every commit and the report is one command away. Durable architecture facts —
which crate the others depend on, and why the dependencies run that way —
belong in [Architecture](architecture.md) and [Layout](layout.md).
