# info.yml

Every set has an `info.yml`: it names the rule(s) under test and describes the
samples they are tested against. Since
[SigmaHQ/sigma#6471](https://github.com/SigmaHQ/sigma/pull/6471) the entry
references its rule by `id` — a rule no longer declares where it is tested — and
each sample gets an entry under `test_cases`.

## Required fields

| Field | Type | Description |
|-------|------|-------------|
| `id` | string (UUID) | Test instance ID (distinct from the rule's rule_id) |
| `description` | string | Test description (often `"N/A"`) |
| `date` | string (ISO 8601) | Test creation date (`YYYY-MM-DD`) |
| `author` | string | Test author |
| `rules` | sequence | Rule references, at least one `- id:` entry |

## Optional fields

| Field | Type | Description |
|-------|------|-------------|
| `pipelines` | sequence | Pipelines applied to every test case that declares none (JSON tests only) |
| `test_cases` | sequence | Regression test entries |
| `modified` | string (ISO 8601) | Last-modified date (`YYYY-MM-DD`); informational — upstream ships it in some entries and its runner ignores it. Sigmacatch reads it, keeps it verbatim, and never invents it when absent |

## `rules` structure

```yaml
rules:
    - id: <rule-UUID>           # Canonical SigmaHQ rule ID (UUID v4)
      title: <display title>    # Optional, informational only
```

`rules[].id` is the **canonical ID**. This UUID uniquely identifies the rule
across the entire system; the runner resolves it against the rule directories it
was given. It is used for:

- Lookup of the rule under test (no back-reference in the rule file)
- Indexing in data structures
- Naming the single-event data files sigmacatch generates (`regression_data/rules/<rel>/<rule_id>.<ext>`; correlation entries use Path names, below); since #6471 the name is arbitrary and `path` is authoritative

The optional `rules[].title` is kept because upstream's migrated entries still
carry it: it is informational, the runner binds by `id` only, and a stored title
is never trusted over the rule's own. A single `info.yml` may name several
rules — every listed rule is run against every test case.

## `test_cases` structure (optional)

```yaml
test_cases:
    - name: Positive Detection Test
      type: evtx                  # raw for cisco; log for auditd/syslog/sysmon tail; json/ndjson for eBPF and macOS
      provider: <ProviderName>    # dynamically extracted from event's XML ProviderName (e.g., Microsoft-Windows-Sysmon, sigmacatch, or "auditd")
      match_count: 1              # Expected number of matches; omit for "at least one"
      pipelines: []               # optional, overrides the root-level `pipelines`
      filters: []                 # optional; JSON tests: applied with `pipelines` on the raw documents
      path: regression_data/.../<sample>  # Repository-relative path to the data file (or a list of them)
```

`type` qualifies the file named by `path` — the accepted values and the
cross-check with the file extension are specified in
[Validation](validation.md#type-must-describe-the-data-file). The file name is
arbitrary; only `path` matters, and it must stay inside the repository: an
absolute path or a `..` component is rejected at load.

For a correlation rule, `path` may be a **list**: one data file per Path (one
EVTX per channel on Windows, one `.log` per log file on Linux), all of the same
`type` — formats are never mixed. The `rules` list names only the correlation
rule; its base rules are resolved from the rule tree and are not listed here.
A single-file entry stays a plain string, so existing documents are unchanged.
Files are named after their Path: `Security.evtx`,
`Microsoft-Windows-Sysmon%4Operational.evtx`, `audit.log`, `<provider>.json`.

## Examples

### Windows (EVTX)

```yaml
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
description: N/A
date: 2024-01-15
author: sigmacatch
rules:
    - id: d059842b-6b9d-4ed1-b5c3-5b89143c6ede
test_cases:
    - name: Positive Detection Test
      type: evtx
      provider: Microsoft-Windows-Sysmon
      match_count: 1
      path: regression_data/rules/windows/process_creation/proc_creation_win_bitsadmin_download/d059842b-6b9d-4ed1-b5c3-5b89143c6ede.evtx
```

### Linux auditd (`type: log`)

Plain-text event without XML — fallback provider `auditd`:

```yaml
id: 60ff02c2-a649-436c-972d-7c6fe6af8711
description: N/A
date: 2026-08-20
author: frack113
rules:
    - id: 1543ae20-cbdf-4ec1-8d12-7664d667a825
test_cases:
    - name: Positive Detection Test
      type: log
      provider: auditd
      match_count: 1
      path: regression_data/rules/linux/auditd/execve/lnx_auditd_susp_cmds/1543ae20-cbdf-4ec1-8d12-7664d667a825.log
```

### Linux syslog (`type: log`)

A syslog line has no provider: its Sigma service is recorded instead (`sshd`,
`cron`, `auth`, …). `regressiondata-check` reads that value back to restore
the `auth`/`cron` service of a program that has no mapping of its own:

```yaml
test_cases:
    - name: Positive Detection Test
      type: log
      provider: auth
      match_count: 1
      path: regression_data/rules/linux/builtin/auth/<rule_file>/<rule_id>.log
```

### Linux Sysmon-for-Linux (`type: log`)

Provider extracted from the event XML:

```yaml
id: 8f2a5c31-9d64-4b7e-a1c2-3f5d8e90b7aa
description: N/A
date: 2026-08-23
author: frack113
rules:
    - id: f74107df-b6c6-4e80-bf00-4170b658162b
test_cases:
    - name: Positive Detection Test
      type: log
      provider: Linux-Sysmon
      match_count: 1
      path: regression_data/rules-emerging-threats/2019/Exploits/CVE-2019-14287/proc_creation_lnx_exploit_cve_2019_14287/f74107df-b6c6-4e80-bf00-4170b658162b.log
```

## Reading a pre-6471 entry

The pre-6471 key names are **read**, never written: `rule_metadata` is loaded
as `rules`, `regression_tests_info` as `test_cases`, and the entry is validated
in the #6471 model. That is what lets `regressiondata-check` validate a SigmaHQ
checkout whose default branch still ships the old shape instead of dropping
its whole corpus. The provenance is kept: the validator warning line counts the
entries that still use the old key names, and the file is never rewritten —
the validator is read-only and the collector only writes an entry it is
generating, never an existing one.

A document that mixes the two key sets (`rules` next to `rule_metadata`, or
`test_cases` next to `regression_tests_info`) is ambiguous and refused with an
error naming the conflicting key, as is any other unknown key. There is no
blanket acceptance of old documents, only this one key mapping. (`rules[].title`
is separately accepted as informational: upstream keeps it during the
migration.)
