# overlapdata-check

A standalone binary, no collector, Linux and Windows, that reports which corpus
rules also match a proposed Sigma rule or its regression data. It is
read-only: it reports hits, it never rewrites a rule or a sample.

The output is evidence, never a verdict. Every hit carries the rule id, title,
level, logsource, coverage (events matched / events replayed) and the fields
that fired, so a person decides whether an overlap is a duplicate or an
intended one.

## What it does

Three targets, one per invocation:

- **`--rule <FILE>`** (proposed rule):
  - **rule sample against corpus** (`--regression-data` given): the proposed
    rule's sample is replayed against the corpus rules. Candidate rules are
    prefiltered with a `(logsource, field, value)` index built from the rule
    files, so only rules that can match are compiled and evaluated.
  - **rule against corpus samples** (always): the proposed rule is replayed
    against every `regression_data` entry of the corpus. This is the only axis
    when the rule carries no sample yet.
- **`--rule-id <UUID>`** — the same two axes, with the rule resolved by id
  against the corpus (the #6471 binding: each `info.yml` names its rules by
  id, nothing is declared on the rule side). Use it to ask "does this existing
  rule overlap another regression_data?".
- **`--all-entries`** — every corpus `regression_data` entry replayed against
  the whole corpus, listing for each sample the rules that match it. The
  entry's own rule (from `rules[].id`) is marked `under_test`, every extra
  match `match`. No `--regression-data` with this target.

An entry that carries both an event sample and a raw-JSON sample with
pipelines/filters is replayed both ways, and the hit counts are merged. A
root-level `pipelines:` fallback applies to the JSON test cases that declare
none; a case's own `pipelines` take precedence.

## Get it

Each release attaches a static Linux x86-64 build, `overlapdata-check`
(musl, no glibc requirement, so any runner image runs it), with its `.sha256`,
a Sigstore `.bundle` and a GitHub build provenance attestation.

To build it:

```bash
# Linux
cargo build --release -p overlapdata-check
# Linux, static (needs musl-gcc, package musl-tools)
cargo build --release --target x86_64-unknown-linux-musl -p overlapdata-check
# Windows
cargo xwin build --release --target x86_64-pc-windows-msvc -p overlapdata-check
```

## Usage

```text
overlapdata-check (--rule <FILE> | --rule-id <UUID> | --all-entries)
                  [--regression-data <PATH>] [--corpus <DIR>]
                  [--format markdown|json] [--max-events <N>]
```

Options:

- `--regression-data <PATH>` — the regression entry carrying the proposed
  rule's sample: its directory or its `info.yml`. Optional; refused with
  `--all-entries`.
- `--corpus <DIR>` — root of the sigma repository (default: `./sigma`).
- `--format <FORMAT>` — `markdown` (default) or `json`.
- `--max-events <N>` — cap of events replayed per `regression_data` entry
  (default: 1000).
- `--version`, `-V` — print `overlapdata-check <version>` and exit.
- `--help`, `-h` — print usage and exit.

Exit 0 when the run completes, 1 on an unreadable input or an empty corpus (or
a rule under test that fails to compile), 2 on a usage error. An overlap never
changes the exit code: the tool is evidence for a reviewer, not a gate.

## Output

Markdown groups the hits by regression entry and lists the rules hit on it:

```text
## `sigma/regression_data/rules/windows/image_load/...` — rule sample against corpus (1/1 event(s) replayed)

| Rule | Level | Logsource | Coverage | Role | Title |
|---|---|---|---|---|---|
| `416bc4a2-7217-4519-8dc7-c3271817f1d5` | high | image_load / windows | 1/1 | under_test | Suspicious Loading of Dbgcore/Dbghelp DLLs from Uncommon Location |
| `8a2f4b1c-3d5e-4f7a-9b2c-1e4f6d8a9c2b` | medium | image_load / windows | 1/1 | overlap | WerFaultSecure Loading DbgCore or DbgHelp - EDR-Freeze |

- `8a2f4b1c-3d5e-4f7a-9b2c-1e4f6d8a9c2b` — selections: `selection`; matched fields: `Event.EventData.ImageLoaded` = `C:\Windows\System32\dbgcore.dll` (pattern `\dbgcore.dll, \dbghelp.dll`)
```

Each entry names its `direction` in JSON: `pr_sample` (a rule's sample against
the corpus), `corpus_sample` (a rule against a corpus sample) or `corpus_entry`
(`--all-entries`). The role is `under_test` for the rule being checked (or the
entry's own rule in `--all-entries`), `overlap` otherwise in the rule targets,
and `match` for extra rules in `--all-entries`.

`--format json` prints the same data as one JSON payload (`entries[].hits[]`
carries `rule`, `role`, `hits`, `events`, `coverage`, `selections` and
`matched_fields`). Raw-JSON replay has no per-event explanation, so
`matched_fields` is empty on that path.

The Markdown report also lists warnings, such as corpus rules that failed to
compile, `regression_data` entries that declare no test cases, or a sample type
that cannot be replayed.

## Running it in a CI

The `overlap-check` action downloads the binary of a sigmacatch release,
verifies it, replays the rule files proposed by a pull request against the
other `regression_data` entries of a Sigma repository checkout, and prints the
clean Markdown report to the step log and the step summary. An overlap never
fails the step: the report is evidence for a person.

```yaml
name: Rule overlap (sigmacatch)
on: [pull_request]

permissions:
  contents: read
  pull-requests: read  # lists the pull request's changed files

jobs:
  overlap:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha>  # pin by commit
        with:
          persist-credentials: false
      - uses: frack113/sigmacatch/overlap-check@<sha>  # vX.Y.Z
        with:
          path: .
          # The `overlapdata-check.sha256` of that release.
          sha256: <64 hex characters>
```

With `rules` empty, the action lists the pull request's changed files through
the GitHub API and keeps the `rules*/**/*.yml` and `.yaml` ones (removed files
excluded).
Pass `rules` explicitly (one per line or space separated) to check a fixed
list instead, or outside a pull request event.

Each rule is checked on its own (`--rule` without `--regression-data`): the
rule is replayed against every corpus `regression_data`, and its own entry is
excluded by the id binding. The action sets `RUST_LOG=error`, so tracing
warnings stay out of the step log; the report's own warnings (see
[Output](#output)) still appear under `## Warnings`. A pull request that
changes no rule file only gets a notice and passes.

Pin the action by the commit of a release tag: its default `version` is the
latest published release (`v0.13.0` and upwards carry `overlapdata-check`).
Inputs:

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Root of the Sigma repository (`rules*/` and `regression_data/`) |
| `rules` | empty | Rule files of the pull request, one per line or space separated; empty detects the changed `rules*/**/*.yml`/`.yaml` files via the pull request files API |
| `max-events` | `1000` | Cap of events replayed per entry |
| `version` | the action's release | sigmacatch release tag to download |
| `sha256` | empty | Expected digest of the binary. Set: checked against it and nothing but the download is contacted. Empty: GitHub build provenance is verified instead |

There is no unverified mode: a binary that fails its check is deleted and the
step fails, and the same modes as `regression-check` apply (digest pin, or
`gh attestation verify` with `attestations: read`, which needs the GitHub API
and Sigstore). The binary is cached under its digest (or the tag) and verified
again on every restore. The action runs on Linux x64 runners only.
