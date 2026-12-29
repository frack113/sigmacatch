# Validation

What makes a set valid — and what
[`regressiondata-check`](../user/regressiondata-check.md)
enforces when it replays every stored event through the detection engine.

## rule_id consistency

`rules[].id` in `info.yml` names the rule under test; the rule itself declares
nothing. A `rules[].id` no loaded rule answers to is a hard failure — the test
cannot be attributed, so nothing about it can be trusted. sigmacatch names the
files it generates `<rule_id>.<ext>` from that id, but the name is only a
convention: validation never compares a file name to the UUID, only `path`
matters (see [Naming validation](#naming-validation)).

## Completeness

A set is **complete** if:

- `info.yml` exists and declares at least one `rules` entry; an entry with no
  `test_cases` has nothing to replay and is skipped with a warning
- every path of `test_cases[].path` (a string, or a list for a correlation test) is
  repository-relative (no absolute path, no `..`), and resolves to an
  existing, non-empty file that passes the writer's own
  cheap check before it is read whole: EVTX header, UTF-8 text, JSON prefix, and at most 64 MiB
- every `pipelines` or `filters` file referenced by a test case (or by the root-level
  `pipelines`) resolves when searched from the entry directory and then from each ancestor — the
  upstream runner's `get_absolute_path` walk

For a correlation entry (`path` is a list, or `rules` names a correlation
rule), `regressiondata-check` loads every listed file, merges their events by
event time, replays detection plus the correlations named in `rules` with the
event-time clock, and advances the clock past pending absence deadlines
(timespan plus `rsigma.absence_grace` and `rsigma.absence_max_lag`) at the end.
`date` must be `YYYY-MM-DD`: it anchors events without their own time, and a
dateless RFC3164 syslog line is read in UTC on every replaying host. `match_count`
counts correlation firings (always 1 in a captured sample), not base events.

A JSON test case that declares `pipelines` (its own, or the root-level list)
or `filters` is replayed the way the upstream JSON test runs it (`sigma
convert -p <pipeline> --filter <filter>`): the documents as they are on disk,
and the rules it names compiled with exactly those pipelines and filters —
none of sigmacatch's embedded pipelines, no event normalisation. The declared
pipeline is the whole field mapping, so a mapping that misses the field fails
the test. A JSON case without them is replayed like a captured event, through
the embedded pipelines; a correlation test cannot declare them.

A `.log` sample made only of RFC3164 syslog lines is read as the syslog and
Sysmon-tail collectors emitted it (plain lines, or Sysmon-for-Linux XML
bodies); any other `.log` sample is read as auditd records.

The file name itself is arbitrary: only `path` matters. A JSON sample — the data file itself, or
the auxiliary `<rule_id>.json` beside an EVTX/log entry — must hold valid JSON (one document, or
one object per line) and exactly one trailing newline. For an EVTX/log data set, the auxiliary
`.json` is not part of the validity check beyond that layout. For eBPF, the
`.json` named by `path` is the data file and must be valid.

## Coverage

Out of scope for `regressiondata-check`: whether every `test`/`stable` rule is
named by some `info.yml` is a coverage audit of the corpus, not a validation of
the entries present. The tool validates every `info.yml` it finds — dangling
`rules[].id` references fail — and never reports a rule simply because no entry
tests it.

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
> `raw` are sigmacatch extensions: a `log` entry validates and replays with
> `regressiondata-check`, while a `raw` entry is **skipped** (it is never
> validated or replayed, as the upstream runner has no handler for it either).
> `regressiondata-check` reports the gap without failing the run, one line
> per distinct type:
>
> ```text
> [WARN] 12 test(s) declare type 'log', a sigmacatch extension outside the SigmaHQ regression spec (evtx/json/ndjson/jsonl); the upstream runner skips them
> ```

When `type` is unrecognised, readers infer the format from the data file's
extension rather than defaulting, so already-committed sets survive a bad
`type`. `ndjson`/`jsonl` also resolve silently from the extension. Any other
recognised `type` that disagrees with the extension on disk is reported as a
warning.

## info.yml format validation

For an `info.yml` to be valid:

1. The file must be UTF-8 (BOM allowed)
2. The `rules` field must be a non-empty sequence
3. `rules[].id` must be a parseable UUID; a hard error is raised only on unparsable values. Non-v4 or non-lowercase-canonical (`8-4-4-4-12`) ids are accepted with a warning — upstream SigmaHQ ships such ids and their regression entries must not be dropped
4. The root `id` in the YAML (instance ID) is ignored for rule_id validation
5. Pre-6471 key names (`rule_metadata`, `regression_tests_info`) are read through a key mapping (see [`info.yml`](info-yml.md#reading-a-pre-6471-entry)) and validated in the current model; a document mixing the two key sets is refused with an error naming the conflicting key, and any other unknown field is still an error. `rules[].title` is accepted as informational and never trusted over the rule's own title

An unparsable `info.yml` is reported as a failed file (`<invalid info.yml>`)
and counts in `X`, so it cannot fall out of the count unnoticed.

## Naming validation

- The parent directory name is **never** validated against the rule_id
- No other file is filtered by name: the one exception is the auxiliary
  `<rule_id>.json`, which `regressiondata-check` opens and checks by naming
  convention whenever it exists beside the entry, referenced or not — the
  entries' `rules[].id` drive that lookup. Everything else nobody references
  is never opened, and the run is read-only.

## Overlaps

An overlap is not a validation failure: a sample may legitimately match several
rules. To see which other rules also match a proposed rule or a regression
sample, run [`overlapdata-check`](../user/overlapdata-check.md).
