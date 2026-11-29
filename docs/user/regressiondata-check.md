# regressiondata-check

A standalone binary — no collector, Linux and Windows — that validates
regression data. It loads the Sigma rules and every regression entry, replays
each stored event through the detection engine, and verifies that the expected
rule still matches.

It shares `config.yaml` with `sigmacatch` (no `--config` flag); see
[Configuration](config.md).

## Build

```bash
# Linux
cargo build --release -p sigmacatch --bin regressiondata-check
# Windows
cargo xwin build --release --target x86_64-pc-windows-msvc -p sigmacatch --bin regressiondata-check
```

## Usage

```text
regressiondata-check [--json] [--ignore] [--ignore-validation] [--lint] [--path <DIR>]
```

- `--json` — outputs JSON instead of human-readable text.
- `--ignore` — skip invalid entries (missing entry/raw data, empty events)
  without counting them as failures.
- `--ignore-validation` — report an uncovered `test`/`stable` rule as a warning
  instead of a failure. The upstream runner has the same flag and its own CI
  passes it: a real SigmaHQ checkout has uncovered rules, so use it for the
  documented `--path .` run.
- `--lint` — report and normalize JSON trailing newlines and `info.yml` indentation
  (it repairs what it reports, then exits 0; a bare run does the actual validation).
  A file it cannot fully place — unparsable YAML, an unknown key — is left
  byte-identical and reported as an error: it never rewrites a document it did not
  understand.
- `--path <DIR>` — root of the sigma repository (default: `./sigma`).
- `--help`, `-h` — print usage and exit.
- An unknown flag, including the old `--fix`, exits 2 with the usage text: a step that
  normalizes nothing must not report success.

## What it validates

Deep validation of all regression data in the sigma root's `regression_data/`
(`./sigma/regression_data` by default). Entries are parsed according to their
`LogType`: `.evtx` via `evtx_reader::parse_evtx_bytes`, `.log` via the auditd
parser, JSON/NDJSON via a stream deserializer. JSON events re-inject the Linux
logsource (`auditd` or `sysmon`) instead of the Windows default. The `Raw`
logtype is skipped.

### Pipeline

1. Loads all Sigma rules from the sigma root (`./sigma` by default, `--path <DIR>` to override)
2. Builds the `DetectionEngine` once in **lenient** mode (`new_lenient`): rules that fail
   to compile are skipped with a warning, never a failure
3. Loads regression entries from `<DIR>/regression_data`
4. Id-reference validation, in the two directions that replaced
   `regression_tests_path` (SigmaHQ/sigma#6471):
   - every `rules[].id` in an `info.yml` must resolve to a loaded rule (`Missing rules`)
   - every rule with status `test` or `stable` should be named by some `info.yml`
     (`Untested rules`); `--ignore-validation` downgrades that direction to a
     warning, as upstream's CI does
5. Non-blocking warnings: rule ids that are not UUID v4 (upstream SigmaHQ ships some;
   warned, never failed) and rules that failed to compile (lenient mode)
6. For each `info.yml` entry, for every test case in it, against every rule it names:
   - Validates the `info.yml`: non-empty `rules` (always a failure), SigmaHQ
     4-space indentation, non-empty `test_cases` (empty → failure, or ignored with
     `--ignore`). A pre-6471 document never reaches this step: it is rejected at
     load with `unparsable info.yml`, the error naming the unknown key
   - Validates the auxiliary `<rule_id>.json` if present: valid **JSON or NDJSON**
     (one object per line), exactly one trailing newline
   - Resolves `test_cases[].path` from the entry directory upwards, then rejects a missing,
     empty, structurally broken (EVTX header / UTF-8 / JSON prefix) or oversized (> 64 MiB)
     sample before reading it for the replay
   - Loads the raw data according to the `logtype` (`.evtx`, `.log`, JSON/NDJSON),
     parses events
   - Evaluates events and counts the hits for each named rule
   - Validates: `match_count` must be exact — fewer hits *or* more hits fail. An
     omitted `match_count` means "at least one hit"
7. Reports pass/fail per (test case, rule) pair + summary (exit 1 on any detection,
   reference or coverage failure)

## Output

```text
[PASS] 1 alert(s), rule ca94a6db-8106-4737-9ed2-3e3bb826af0a matched — test[0] Positive Detection Test
...
[FAIL] test[0] Positive Detection Test: EMPTY — no events produced from regression_data/...
[PASS] 1 alert(s), rule 06d71506-7beb-4f22-8888-e2e5e2ca7fd8 matched — test[0] Positive Detection Test
...
[FAIL] test[0] Positive Detection Test: RULE NOT MATCHED — expected '460479f3-80b7-42da-9c43-2cc1d54dbccd', 0 alert(s) produced

============================================================
  VALIDATION SUMMARY
============================================================
  Total checks:    202
  Passed:          200
  Failed:          2
  Pass rate:       99.0%
============================================================
```

The summary also reports, when non-zero: `Missing rules`, `Untested rules`,
`Ignored`, `Skipped`, `Dropped lines` and `Warnings`, followed by the
`Failed rules` list (`FAIL <rule_name> — <error>`) when anything failed. A
failing summary exits 1 (detection failures, dangling rule references or — unless
`--ignore-validation` — uncovered `test`/`stable` rules).

**Example:**

```bash
regressiondata-check
regressiondata-check --json --ignore
# from the root of a sigma repository checkout (e.g. CI/CD on SigmaHQ/sigma):
regressiondata-check --ignore-validation --path .
regressiondata-check --lint --path .
```

### JSON output

`--json` produces:

```json
{
  "total": 202,
  "passed": 200,
  "skipped": 0,
  "ignored": 0,
  "missing_rule": 0,
  "untested_rule": 0,
  "failed_count": 2,
  "pass_rate": 99.0,
  "failed": [
    {
      "rule_name": "registry_event_add_local_hidden_user",
      "error": "test[0] Positive Detection Test: RULE NOT MATCHED — expected '460479f3-...', 0 alert(s) produced"
    },
    {
      "rule_name": "cisco_cli_dot1x_disabled",
      "error": "test[0] Positive Detection Test: EMPTY — no events produced from regression_data/..."
    }
  ],
  "warning_count": 1,
  "warnings": [
    "1 rule(s) failed to compile (lenient mode): [7]"
  ]
}
```

`warnings` collects non-v4 rule ids and rules that failed to compile
(lenient mode); they never trigger exit 1.

`total` counts every check: one per (test case, rule) pair actually replayed,
plus one per reference failure (`missing_rule`, `untested_rule`). The payload
therefore satisfies `total == passed + failed_count + skipped`, and a rule that
is both dangling and unreplayable is counted once, not twice.
