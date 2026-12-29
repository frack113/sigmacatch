# Regression Data

sigmacatch produces regression data compatible with the
[SigmaHQ](https://github.com/SigmaHQ/sigma) repository format, ready for PR
submission. For every matched rule it writes a **set**: an `info.yml`
(metadata) plus a **data file** that stores the captured event. The
validation tool [`regressiondata-check`](../user/regressiondata-check.md)
replays the stored event through the detection engine and verifies the rule
still matches, so a rule change that breaks a known detection is caught.

| Page | Content |
|---|---|
| [info.yml](info-yml.md) | Metadata schema and examples |
| [Data files](data-files.md) | Formats (`.evtx`, `.log`, `.json`/NDJSON, `.raw`), naming, platforms |
| [Validation](validation.md) | What makes a set valid, and what `regressiondata-check` enforces |

## Set lifecycle

<!-- markdownlint-disable MD033 -->
<iframe src="../media/interactive/regression-lifecycle.html?embed=1" loading="lazy"
        title="Regression set lifecycle, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1128/884;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*One alert becomes one rule directory and a per-rule commit (correlation
entries stay local and are excluded from automatic PRs);
`regressiondata-check` replays the stored sample against the rule.*

## Directory layout

The output always lives inside the sigma repo, under `regression_data/`, and
mirrors the rule path under `rules/`, `rules-emerging-threats/` and
`rules-threat-hunting/`:

```text
regression_data/
├── rules/windows/process_creation/<slug>/            # main rules
├── rules/linux/auditd/execve/<slug>/
└── rules-emerging-threats/2026/Exploits/CVE-2026-33829/<slug>/
```

```text
sigma/rules/windows/builtin/security/win_security_foo.yml
    → sigma/regression_data/rules/windows/builtin/security/win_security_foo/
```

Intermediate directories reflect the SigmaHQ category hierarchy. The last
directory before the files is always a **slug** derived from the rule YAML
name (lowercase with underscores). The slug is **never** compared to the
rule_id UUID.

## Files per set

```text
<slug>/
├── info.yml                    # Metadata + test cases
├── <rule_id>.evtx              # Windows (EvtExportLog or pure Rust writer)
├── <rule_id>.log               # Linux auditd/syslog/Sysmon tail
└── <rule_id>.json              # Linux eBPF / macOS data, or optional auxiliary raw event
```

| File | Content | Condition |
|---|---|---|
| `info.yml` | Test metadata and test cases (always written) | — |
| `<rule_id>.evtx` | Valid binary EVTX (Windows) | Windows collectors |
| `<rule_id>.log` | Original lines (Linux auditd/syslog/Sysmon tail) | Linux line collectors |
| `<rule_id>.json` | JSON/NDJSON event (Linux eBPF, macOS), or auxiliary raw event | eBPF or macOS collector, or `regression.add_json_output: true` (EVTX/log only) |

The `<rule_id>` is the **UUID** in `rules[0].id` of the `info.yml` file — never
the directory name — for a single-event entry. It is also what the entry uses
to name its rule: the link runs from the entry to the rule, not the other way
round. A **correlation** entry is the exception: it writes one file per Path,
named after the Path (`Security.evtx`, `audit.log`, …), and lists them all in
`test_cases[].path`.

The data file + `info.yml` are the mandatory output. sigmacatch generates three
formats — `.evtx`, `.log`, `.json`; the `.raw` files some committed SigmaHQ
rules (e.g. cisco) carry are never generated and entries declaring
`type: raw` are skipped by `regressiondata-check`. For EVTX/log data, a
`.json` export is an optional extra (see [Data files](data-files.md)).

## No annotation on the source rule

The rule file is left byte-for-byte untouched. Until
[SigmaHQ/sigma#6471](https://github.com/SigmaHQ/sigma/pull/6471) sigmacatch
appended a `regression_tests_path:` line to the matched rule; that key is gone
from the format, so the rule no longer knows (or has to know) where it is
tested. The `info.yml` names the rule by `rules[].id` instead — the id is also
what the entry uses to name its rule, so the link runs from the entry to the
rule, not the other way round — and `regressiondata-check` builds the id → rule
index from the loaded rule set.

A rule file that still carries the key is read fine — the parser treats it as
an ordinary unknown attribute, and the local validator ignores it — but a
generated set now commits only the data file and `info.yml`.

An `info.yml` this schema cannot read is **occupied**: the generator leaves it
untouched and logs a warning rather than replacing a committed entry it does not
understand. A pre-6471 entry (`rule_metadata`, `regression_tests_info`) is read
through that key mapping, so it is owned like any other and left byte-identical
in its own shape; see [`info.yml`](info-yml.md#reading-a-pre-6471-entry).
