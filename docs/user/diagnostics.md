# Diagnostic subcommands

`check-filter` and `list-rules` are subcommands of `sigmacatch`, **always
compiled** — no feature is required. An absent subcommand starts the normal
collection loop (or, with `--evtx`, the one-shot EVTX pass); an unknown first
argument is not a subcommand and is rejected by the main parser
(`unknown flag`, exit 1).

> **Prerequisite:** every subcommand loads `config.yaml` through
> `Config::load`, which runs **full** validation (including
> `git.author`/`email`/SSH key) — not just the `filter` section. On a fresh
> machine with the default `config.yaml`, a diagnostic subcommand can
> therefore fail on a git error before reaching its own work.

An explicit `filter.product` from the config wins. Unlike the collection loop,
a subcommand never applies the collector's product default: with the key absent
it filters nothing and reports every product's rules.

## check-filter

**Usage:** `sigmacatch check-filter [--json]`

**Purpose:** validates `SigmaFilterConfig` (product / status / level /
author) against the real Sigma rule set. No CLI args beyond `--json` — runs
every filter combination automatically.

**Pipeline:**

1. Loads all rules once from `git.sigma_repo_path` (`SigmahqRules::new_from_path`; the
   hard-coded `./sigma` of `SigmahqRules::new()` is not used, so a non-default path is honoured)
2. For each filter combination: applies the filter and reads `LoadStats`
3. Independently recomputes ground-truth counts per dimension (`count_ground_truth`)
4. Compares each bucket: `loaded`, `product`, `status`, `level`, `author`, `total`
5. Reports per-test pass/fail + summary (exit 1 if any mismatch)

This is **not circular**: the stats come from `filter()`, the ground truth
is counted directly from the raw rules — so a self-consistent but wrong
`stats()` would still fail.

## list-rules

**Usage:** `sigmacatch list-rules [--json] [--coverage]`

**Purpose:** lists the loaded rules with their path. With `--coverage`, also
shows the ratio of rules that have local regression data (`with_data /
total`, not a percentage); the ids on pending remote `sigmacatch/*` branches
are counted in the skip set without being listed separately. The local half of
that count only looks for `<rule_id>.evtx`: on a Linux or eBPF machine, whose
data is `.log`/`.json`, committed local data is not counted. The missing-technique
list produced by `list-rules --json --coverage` is the working view of what still
needs captured data.

**Pipeline:**

1. `Config::load("config.yaml")` (filter section)
2. Loads Sigma rules from `git.sigma_repo_path` + filter config
3. Per rule: id, title, status, level, techniques (`attack.t*` technique IDs and bare
   `attack.<tactic>` tags; non-technique ATT&CK identifiers `attack.g*`/`s*`/`ds*`/`m*`/`a*`
   and other tag namespaces are ignored), path, and an ART link built from **every** extracted
   tag joined with `/` — not just the first sub-technique

```bash
sigmacatch list-rules
sigmacatch list-rules --json --coverage
```
