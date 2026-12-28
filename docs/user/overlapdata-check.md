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
