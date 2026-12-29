# regressiondata-check

A standalone binary — no collector, Linux and Windows — that validates
regression data. It loads the Sigma rules and every regression entry, replays
each stored event through the detection engine, and verifies that the expected
rule still matches.

Its input is `--path` and the flags below, so it runs as is in any CI. The
one file it reads besides the Sigma root is optional: when the root holds a
`config.yaml` (a self-contained root such as sigmacatch's
`tests/sigma-rules/`), its `placeholders:` block resolves the `|expand` rules
the way the collector did when it captured them; every other key is ignored.
A SigmaHQ clone has none, so its `|expand` rules stay rejected.

## Validation pipeline

<!-- markdownlint-disable MD033 -->
<iframe src="../media/interactive/validator-pipeline.html?embed=1" loading="lazy"
        title="regressiondata-check pipeline, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1197/694;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*Load rules leniently and every `info.yml` on disk, validate references and
shapes, replay each sample, then report a Y/X Pass table and exit code.*

## Get it

Each release attaches a static Linux x86-64 build, `regressiondata-check`
(musl, no glibc requirement, so any runner image runs it), with its `.sha256`,
a Sigstore `.bundle` and a GitHub build provenance attestation. In a GitHub
workflow, use the [action](#running-it-in-a-ci) rather than downloading it by
hand.

To build it:

```bash
# Linux
cargo build --release -p sigmacatch-regressiondata-check
# Linux, static (needs musl-gcc, package musl-tools)
cargo build --release --target x86_64-unknown-linux-musl -p sigmacatch-regressiondata-check
# Windows
cargo xwin build --release --target x86_64-pc-windows-msvc -p sigmacatch-regressiondata-check
```

## Usage

```text
regressiondata-check [--json | --full-report] [--path <DIR>] [--rules <DIR>]... [--hir-cache <FILE>]
```

- `--json` — output one JSON payload instead of the console report.
- `--full-report` — list every `info.yml` on disk (`VALID`, `SKIP` or its error)
  in the console table, instead of only the failures. Exclusive with `--json`
  (exit 2).
- `--path <DIR>` — root of the sigma repository (default: `./sigma`).
- `--rules <DIR>` — load Sigma rules from `DIR` only, resolved against `--path`
  when relative (an absolute path is taken as-is); repeatable. Default: every
  `rules*` directory under the root. Reproduces the upstream workflow's
  `--rules-paths rules rules-emerging-threats rules-threat-hunting`; a
  directory that does not exist (or holds no rule file) exits 1.
- `--hir-cache <FILE>` — persist the compiled rule subset in `FILE`: a matching
  cache warm-starts the engine instead of recompiling, a cold compile writes it.
  The cache is only written when every rule compiled (placeholder rejections
  aside), so a warm run cannot hide a compile failure; its key covers the
  subset's content and the embedded pipelines, so any edit invalidates it.
- `--version`, `-V` — print `regressiondata-check <version>` and exit.
- `--help`, `-h` — print usage and exit.
- An unknown or removed flag (`--fix`, `--lint`, `--ci`, `--ci-jsonl`,
  `--ignore-validation`, `--ignore`, `--github`) exits 2 with the usage text:
  the tool is read-only, and a step that normalizes nothing must not report
  success.

## What it validates

Deep validation of all regression data in the sigma root's `regression_data/`
(`./sigma/regression_data` by default). Entries are parsed according to their
`LogType`: `.evtx` via `evtx_reader::parse_evtx_bytes`, `.log` as RFC3164 syslog
lines when the sample is syslog (plain or Sysmon-for-Linux XML) and as auditd
records otherwise, JSON/NDJSON via a stream deserializer. JSON events re-inject the Linux
logsource (`auditd` or `sysmon`) instead of the Windows default. The `Raw`
logtype is skipped.

### Pipeline

1. Loads the Sigma rules from the sigma root (`./sigma` by default, `--path <DIR>` to override; `--rules <DIR>` loads only the named directories), parsing them in parallel and merging in directory-walk order so the first file declaring a rule id still wins
2. Builds the `DetectionEngine` once in **lenient** mode (`new_lenient_with_options`,
   with the `placeholders:` of `<DIR>/config.yaml` when it exists and `--hir-cache`
   when given) over only the rules the entries name — the union of every
   `rules[].id` plus the base rules a referenced correlation needs — so the rest of
   a large tree is never compiled: rules that fail to compile are skipped with a
   warning, an unresolved `|expand` placeholder is reported as a skip, and an entry
   naming one fails as `RULE NOT MATCHED`
3. Enumerates every `info.yml` on disk under `<DIR>/regression_data` (the `Y/X`
   denominator), then loads regression entries from it. An `info.yml` that
   fails to parse or declares no `rules` is reported as an invalid file instead
   of silently vanishing from the count
4. Id-reference validation for the id references that replaced
   `regression_tests_path` (SigmaHQ/sigma#6471): every `rules[].id` in an
   `info.yml` must resolve to a loaded rule (`missing_rule`). The reverse
   direction — which `test`/`stable` rules no entry names — is a coverage
   audit of the corpus, out of scope: this tool validates the entries that
   exist, it does not hunt for the ones missing
5. Non-blocking warnings: rule ids that are not UUID v4 (upstream SigmaHQ ships some;
   warned, never failed), rules that failed to compile and rules skipped for an
   unresolved `|expand` placeholder (lenient mode)
6. For each `info.yml` entry, for every test case in it, against every rule it names:
   - Validates the `info.yml`: non-empty `rules` (always a failure), SigmaHQ
     4-space indentation, at least one `test_cases` entry — an entry with none
     (`cisco_cli_dot1x_disabled` upstream) has nothing to replay and is skipped
     with a warning, as the upstream runner does. A pre-6471 document
     (`rule_metadata`/`regression_tests_info`) is read through that key mapping,
     its indentation checked under the key it loads into, and counted in one
     warning line (see [`info.yml`](../regression_data/info-yml.md#reading-a-pre-6471-entry))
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
7. Prints a table of failed `info.yml` files, one `Y/X Pass` line, one
   `::error` annotation per failure on its `info.yml` and a summary in
   `$GITHUB_STEP_SUMMARY` when that variable is set. `Y` is the number of
   `info.yml` files on disk with no failure, `X` is all of them; the run exits
   0 iff `X > 0` and `Y == X`, 1 otherwise

## Output

The default console output is shaped for a log or a CI: a `Y/X Pass` line, a
table of failed `info.yml` files (one row per failure), GitHub Actions error
annotations and a step summary. `--full-report` adds one row for every
`VALID` or `SKIP` file too:

```text
regressiondata-check 0.11.0
474/476 Pass (99.6%) — 2 failed, 0 skipped, 3 warnings

| Path (info.yml) | Status | Error |
|---|---|---|
| regression_data/rules/network/cisco/aaa/cisco_cli_dot1x_disabled/info.yml | FAIL | test[0] Positive Detection Test: EMPTY — no events produced from regression_data/... |
| regression_data/rules/windows/registry/registry_event/registry_event_add_local_hidden_user/info.yml | FAIL | test[0] Positive Detection Test: MATCH COUNT MISMATCH — expected 2 hit(s), got 1 |
```

A `VALID` row has an empty error cell; `SKIP` marks an entry the run could not
replay: a sample whose type is `raw`, or an `info.yml` with no `test_cases` —
skipped by the upstream runner too. Warnings (non-v4 rule ids, rules that
failed to compile or were skipped for an unresolved `|expand` placeholder in
lenient mode, out-of-spec test types, pre-6471 key names, entries with no
`test_cases`) are counted on the `Y/X Pass` line but never fail the run. GitHub shows at most 10
`::error` annotations per step; the table and `$GITHUB_STEP_SUMMARY` (first 200
failures) keep the rest.

**Example:**

```bash
regressiondata-check
regressiondata-check --full-report
regressiondata-check --json
# from the root of a sigma repository checkout (e.g. CI/CD on SigmaHQ/sigma):
regressiondata-check --path .
```

### JSON output

`--json` produces:

```json
{
  "version": "0.11.0",
  "total": 202,
  "total_files": 100,
  "valid_files": 98,
  "passed": 200,
  "skipped": 0,
  "missing_rule": 0,
  "failed_count": 2,
  "pass_rate": 99.0,
  "failed": [
    {
      "rule_name": "registry_event_add_local_hidden_user",
      "error": "test[0] Positive Detection Test: RULE NOT MATCHED — expected '460479f3-...', 0 alert(s) produced",
      "file": "regression_data/rules/windows/registry/registry_event/registry_event_add_local_hidden_user/info.yml"
    },
    {
      "rule_name": "cisco_cli_dot1x_disabled",
      "error": "test[0] Positive Detection Test: EMPTY — no events produced from regression_data/...",
      "file": "regression_data/rules/network/cisco/aaa/cisco_cli_dot1x_disabled/info.yml"
    }
  ],
  "test_cases": [
    {
      "file": "regression_data/rules/windows/registry/registry_event/registry_event_add_local_hidden_user/info.yml",
      "test": "test[0] Positive Detection Test",
      "rule_id": "460479f3-...",
      "hits": 1,
      "expected": 2,
      "passed": false
    }
  ],
  "warning_count": 1,
  "warnings": [
    "1 rule(s) skipped (lenient mode): an unresolved |expand placeholder no configured variable resolves"
  ]
}
```

`test_cases` lists every replayed (test case, rule) check with its hit count,
the declared `match_count` (`expected`, `null` when omitted) and the verdict,
passing and failing alike, so a count mismatch can be diagnosed from the
numbers without rewriting the entry. `warnings` collects non-v4 rule ids, rules
that failed to compile or were skipped for an unresolved `|expand` placeholder
(lenient mode), out-of-spec test types, pre-6471 key names and entries with no
`test_cases`; they never trigger exit 1. `file` is
the `info.yml` behind the failure or the check, as reached from `--path`.

A corpus with no `info.yml` at all (a wrong `--path`, or a `regression_data/`
the tool cannot read) exits 1 in every mode; `--json` then prints
`{"version", "error", "total": 0, "total_files": 0, "valid_files": 0,
"passed": 0, "failed_count": 0}`.

`total` counts every check: one per (test case, rule) pair actually replayed,
plus one per dangling reference (`missing_rule`) and one per unparsable
`info.yml`. The payload therefore satisfies
`total == passed + failed_count + skipped`, and a rule that is both dangling
and unreplayable is counted once, not twice. `total_files` and `valid_files`
are the file-level `X` and `Y` of the console `Y/X Pass` line, `skipped` is
the number of skipped checks, and `pass_rate` is the check-level share
`passed / (total - skipped)`.

## Running it in a CI

The `regression-check` action downloads the binary of a sigmacatch release,
verifies it, and runs it on a Sigma repository checkout:

```yaml
name: Regression tests (sigmacatch)
on: [pull_request]

permissions:
  contents: read

jobs:
  regression:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha>  # pin by commit
        with:
          persist-credentials: false
      - uses: frack113/sigmacatch/regression-check@<sha>  # vX.Y.Z
        with:
          path: .
          # The `regressiondata-check.sha256` of that release.
          sha256: <64 hex characters>
```

Pin the action by the commit of a release tag: its default `version` is the
release that commit belongs to. Inputs:

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Root of the Sigma repository (`rules*/` and `regression_data/`) |
| `version` | the action's release | sigmacatch release tag to download |
| `sha256` | empty | Expected digest of the binary. Set: the binary is checked against it, and nothing but the download is contacted. Empty: the GitHub build provenance is verified instead |

Releases up to `v0.10.2` predate the default `::error` annotations and step
summary (`--github` was opt-in then): with such a tag the action still gates on
the exit code, but prints the legacy console stream and writes no summary. The
action's default version is `v0.11.0` and upwards.

There is no unverified mode: a binary that fails its check is deleted and the
step fails.

- **With `sha256`** — the digest is pinned in your workflow, so a release asset
  replaced after the fact is refused, and the run depends on no other service
  than the download from `github.com`, which the checkout needs anyway. This is
  the mode for a CI that must not depend on Sigstore or the GitHub API.
- **Without `sha256`** — `gh attestation verify` checks that the binary was
  built by sigmacatch's `release.yml` from the tag
  (`--signer-workflow`, `--source-ref`, no self-hosted runner). Grant
  `attestations: read` to the job. The check needs the GitHub API and
  Sigstore; when either is unreachable, the step fails.

Both modes also refuse a binary whose `--version` is not the requested
release, and a 404 on the download names the cause (an unpublished tag). The
binary is cached under its digest (or the tag) and verified again on every
restore. The action runs on Linux x64 runners only.

Without GitHub Actions, the same verification is two commands:

```bash
base="https://github.com/frack113/sigmacatch/releases/download/vX.Y.Z"
curl -sSfLO "$base/regressiondata-check"
echo "<64 hex characters>  regressiondata-check" | sha256sum -c
chmod +x regressiondata-check
./regressiondata-check --path .
```

Release tags carry the `v` prefix (`v0.11.0`). Take the digest from the
release's `regressiondata-check.sha256` once, when you pin the version.

## Scale

Measured on 2026-12-29 against the SigmaHQ tree (3806 rule files, 475
`info.yml`, 477 test cases), 4 vCPU, warm cache, median of 3 runs, release
build: **0.10–0.13 s** and **~58 MB** peak RSS, against 0.38–0.41 s and 263 MB
before the work. What made the difference:

- only the referenced rules (the union of `rules[].id`, 475 of 3806, plus the
  base rules of referenced correlations) are compiled; the whole tree is still
  parsed once, in parallel, for reference validation;
- `info.yml` files are walked once, read once and parsed once — the loader hands
  the raw text to the layout check — and JSON samples are validated and parsed
  in the same pass;
- a non-correlation sample is counted through the engine's chunked evaluation
  without building `Alert`s, on detection-only events (no `event_raw`,
  `event_json_raw` or `event_json_raw_all`), and is not time-sorted;
- `--hir-cache` avoids the compile entirely on a later run with the same rule
  subset (it costs a little more RSS, ~67 MB, because the loaded engine keeps
  its HIR).

## Parity with the SigmaHQ runner

Measured on 2026-12-20 against the upstream workflow (`regression-tests.yml`:
evtx-sigma-checker v0.8.5, json_matcher v0.0.2, sigma-cli 3.1.0), on SigmaHQ
master `5ba74f2` and on the head of
[SigmaHQ/sigma#6471](https://github.com/SigmaHQ/sigma/pull/6471) (`e1471b4`):

- **Detection agrees.** On 476 of the 477 test cases, both tools count the
  same hits. The exception is `Mimikatz Use` (`06d71506`): evtx-sigma-checker
  reports its single Sysmon EID 1 event twice (once per matching `thor.yml`
  logsource), sigmacatch once; #6471 set `match_count: 2` to absorb the
  duplicate, so sigmacatch fails that entry.
- **Schema.** Both shapes load: the #6471 `info.yml` (`rules:`, `test_cases:`)
  and the pre-6471 one master still ships (`rule_metadata:`,
  `regression_tests_info:`), mapped onto the current model and reported in one
  warning line.
- **By design, stricter.** `match_count` is exact (upstream only warns on
  excess); `info.yml` sequences must use the 4-space style; the auxiliary
  `.json` must be valid. An `info.yml` with no `test_cases`
  (`cisco_cli_dot1x_disabled`) and a `raw` sample are skipped with a warning,
  as upstream does.
- **Rule directories.** The default loads every `rules*` directory under the
  root, which on master includes `rules-placeholder`; `--rules rules --rules
  rules-emerging-threats --rules rules-threat-hunting` loads exactly the
  upstream `--rules-paths` set.
- **JSON test cases with `pipelines`/`filters`** are replayed like the upstream
  JSON test: raw documents, the rule compiled with exactly those pipelines and
  filters (see [Validation](../regression_data/validation.md)). A JSON case
  that declares none is replayed through sigmacatch's own field resolution,
  where upstream converts it `--without-pipeline`.

The corpus is Windows only (474 EVTX and 3 JSON cases), so this says nothing
yet about `.log`, NDJSON or correlation entries.
