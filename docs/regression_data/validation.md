# Validation

What makes a set valid — and what
[`regressiondata-check`](../user/regressiondata-check.md)
enforces when it replays every stored event through the detection engine.

## rule_id consistency

The same UUID must appear in `rules[0].id` of `info.yml` and in the name of every
data file sigmacatch generates for it. The link itself runs the other way: an
entry names the rule(s) it tests by `id`, and the rule declares nothing. A
`rules[].id` no loaded rule answers to is a hard failure — the test cannot be
attributed, so nothing about it can be trusted.

## Completeness

A set is **complete** if:

- `info.yml` exists and declares at least one `rules` entry and one `test_cases` entry
- every `test_cases[].path` is repository-relative (no absolute path, no `..`), and resolves to an
  existing, non-empty file that passes the writer's own
  cheap check before it is read whole: EVTX header, UTF-8 text, JSON prefix, and at most 64 MiB
- every `pipelines` or `filters` file referenced by a test case (or by the root-level
  `pipelines`) resolves when searched from the entry directory and then from each ancestor — the
  upstream runner's `get_absolute_path` walk

The file name itself is arbitrary: only `path` matters. A JSON sample — the data file itself, or
the auxiliary `<rule_id>.json` beside an EVTX/log entry — must hold valid JSON (one document, or
one object per line) and exactly one trailing newline. For an EVTX/log data set, the auxiliary
`.json` is not part of the validity check beyond that layout. For eBPF, the
`.json` named by `path` is the data file and must be valid.

## Coverage

A rule whose status is `test` or `stable` should be named by some `info.yml`.
`regressiondata-check` reports an uncovered rule as a failure, and
`--ignore-validation` downgrades it to a warning — the upstream runner's flag,
which its own CI passes because a real checkout still has uncovered rules.
`experimental`, `deprecated` and `unsupported` rules are never required to be
covered.

## `type` must describe the data file

`test_cases[].type` qualifies the file named by `test_cases[].path` — nothing
else. Accepted values are `evtx`, `log`, `json`, `ndjson`, `jsonl` and `raw`.
`json` means one JSON document; `ndjson`/`jsonl` mean one compact JSON object
per line.

For EVTX/log data, enabling `regression.add_json_output` never changes
`type`. `type: ndjson` over an `.evtx` path is not a valid combination and is
resolved from the data-file extension. `type: ndjson` over a `.json` path is
the normal multi-record eBPF layout.

> **SigmaHQ spec vs sigmacatch extensions.** The upstream regression spec
> defines only four `type` values — `evtx`, `json`, `ndjson` and `jsonl` — and
> its runner skips every other value as an unknown test type. `log` and
> `raw` are sigmacatch extensions: entries declaring them validate and replay
> with `regressiondata-check`, but the upstream runner cannot read them.
> `regressiondata-check` reports the gap without failing the run, one line
> per distinct type:
>
> ```text
> [WARN] 12 test(s) declare type 'log', a sigmacatch extension outside the SigmaHQ regression spec (evtx/json/ndjson/jsonl); the upstream runner skips them
> ```

When `type` is unrecognised, readers infer the format from the data file's
extension rather than defaulting, so already-committed sets survive a bad
`type`. A `type` that is recognised but disagrees with the extension on disk
is reported as a warning.

## info.yml format validation

For an `info.yml` to be valid:

1. The file must be UTF-8 (BOM allowed)
2. The `rules` field must be a non-empty sequence
3. `rules[].id` must be a parseable UUID; a hard error is raised only on unparsable values. Non-v4 or non-lowercase-canonical (`8-4-4-4-12`) ids are accepted with a warning — upstream SigmaHQ ships such ids and their regression entries must not be dropped
4. The root `id` in the YAML (instance ID) is ignored for rule_id validation
5. Pre-6471 key names (`rule_metadata`, `regression_tests_info`, a per-rule `title`) are unknown fields: the document is rejected with an error naming the key, never converted. The entry has to be rewritten

Unparsable `info.yml` files are skipped with a warning (never silently) so
they cannot fall out of the skip set unnoticed.

## Naming validation

- The parent directory name is **never** validated against the rule_id
- A generated data file is named `<rule_id>.<ext>`; a committed entry may name
  its sample anything it likes, as long as `test_cases[].path` points at it
- Nothing is filtered by file name: a file nobody references is simply never
  opened. `--lint` is the exception — it normalizes every `.json` inside an entry
  directory, referenced or not.
