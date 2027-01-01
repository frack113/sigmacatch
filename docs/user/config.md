# Configuration

`sigmacatch` reads its settings from a single `config.yaml` in the working
directory (CWD). On the first run a file is created with placeholder defaults
and the run stops (`exit 1`) until you edit it. Every section and field is
optional in the file — a missing section or field falls back to its default.
Unknown fields are rejected.

## Full reference

```yaml
git:
  author: "sigmacatch"          # PLACEHOLDER — set your GitHub username before the next run
  email: ""                     # required (any non-empty value containing @)
  fork_repo_url: null           # SSH URL of your fork; unset = git@github.com:<author>/sigma.git
                                # (an empty string is rejected, not treated as the default)
  ssh_key_path: null            # absolute path to an SSH private key (unset = SSH agent)
  sigma_repo_url: "git@github.com:SigmaHQ/sigma.git"   # SSH only
  sigma_repo_path: "sigma"      # local clone path; a relative path resolves against the working directory
  offline: false                # true = zero git operations (no pull/clone/commit/push)
  contrib: false                # true = push commits to your remote fork
  working_branch: ""            # optional working branch; default sigmacatch/<YYYYMMDD> (contrib) or sigmacatch/local
  shallow_clone: true           # depth=1 initial clone; full history fetched at startup when contrib is on (default true)
  sparse_checkout: true         # cone-mode sparse checkout: rules/, rules-emerging-threats/, regression_data/ (default true)
  clone_timeout_secs: 600       # deadline for the clone fetch phase, seconds (0 < n ≤ 3600)
  fetch_timeout_secs: 300       # deadline for fetch/pull/push, seconds (0 < n ≤ 1800)
  max_retries: 3                # max retry attempts for transient failures
log:
  level_file: debug             # debug | info | warn | error
filter:
  # product: windows            # omit for the collector's own product (windows/linux/macos);
                                # any value, "" included, is explicit and disables that default
  # min_status: stable          # keep only rules with status >= this (values below)
  # min_level: critical         # keep only rules with level >= this (values below)
  author: ""                    # keep only rules authored by this author (empty = no filter)
  max_rule_size: 1048576        # bytes; range 1024..10MB
regression:
  max_failed_cycles: 3          # block a rule after N consecutive failure cycles
  add_json_output: false        # also write an auxiliary <rule_id>.json for EVTX/log data
  correlation: false            # capture regression data for correlation rules (format not accepted upstream yet; excluded from auto PRs)
  correlation_max_timespan: 15m # largest correlation timespan captured live (bounds the buffer and sample)
  event_count_max: 100          # maximum contributing events in a correlation sample (larger windows are refused)
engine:
  cross_rule_ac: false          # rsigma-eval cross-rule Aho-Corasick prefilter (off: slower on the SigmaHQ ruleset)
  bloom_prefilter: false        # rsigma-eval bloom prefilter for substring matchers (off: slower on the SigmaHQ ruleset)
placeholders: {}                # Sigma |expand variables (empty = unresolved placeholders still reject their rules)
  # Servers: "srv-01,srv-02"   # name without %...%; CSV, one string, or a non-empty list
  # Administrators: ['*\Administrator']
  # DomainControllers: {file: lookups/dcs.csv, column: host}  # CSV lookup table
hir_cache: null                 # path to a persistent HIR cache file (warm-start engine);
                                # unset = compile every run
stop_file: ".sigmacatch.stop"   # create this file to gracefully stop a continuous (-r 0) run
```

## git

| Key | Default | Description |
|---|---|---|
| `author` | `sigmacatch` | GitHub username. The placeholder `sigmacatch` and an empty value are rejected; the value may only use `[A-Za-z0-9-]`. Skipped entirely with `offline: true`. |
| `email` | `""` | Commit email. Must contain `@`. Required unless `offline: true`. |
| `fork_repo_url` | `git@github.com:<author>/sigma.git` | SSH URL of your fork: push target and source of pending `sigmacatch/*` branches. Must be an SSH URL; leave the key out (or `null`) to use the default — an empty string is rejected. |
| `ssh_key_path` | *(unset)* | Absolute path to an SSH private key (ed25519). Leave it unset (or `null`) to use the SSH agent; an empty string is rejected. The key is written as an `IdentityFile` in the block described below. Must exist and be a file when a network op is active. `chmod 600` recommended. |
| `sigma_repo_url` | `git@github.com:SigmaHQ/sigma.git` | SigmaHQ repository to clone/fetch. SSH only — an `https://` URL is rejected at startup. |
| `sigma_repo_path` | `sigma` | Local clone path. A relative path resolves against the process working directory; must not be empty or contain `..`. |
| `offline` | `false` | Skip all git operations (no pull/clone/commit/push). On-disk files are used as-is (`.git` optional). **Neutralizes `contrib`** (forced to `false`). |
| `contrib` | `false` | Push commits to your remote fork. Neutralized by `offline: true`. |
| `working_branch` | *(unset)* | Working branch name. When empty, the default is `sigmacatch/<YYYYMMDD>` (today's date) with contrib on, one branch per pull request, and the single branch `sigmacatch/local` when the commits stay local. |
| `shallow_clone` | `true` | Initial clone uses depth=1 (fast); with `contrib` on, the full history is fetched at startup, before the capture. Set `false` for full history. |
| `sparse_checkout` | `true` | Cone-mode sparse checkout: only `rules/`, `rules-emerging-threats/`, `regression_data/` materialize. Set `false` for full worktree. |
| `clone_timeout_secs` | `600` | Deadline for the clone fetch phase (>0 and ≤3600). A watchdog cancels the transfer when it elapses; the retry loop re-attempts. Ref discovery has no deadline. |
| `fetch_timeout_secs` | `300` | Deadline for fetch, pull, unshallow and push (>0 and ≤1800) — push reuses this budget. Same cancellation mechanism. |
| `max_retries` | `3` | Max retry attempts for transient network failures. Must be ≤10. |

> Both deadlines are cooperative: the git client checks for the cancel at its
> poll boundaries (negotiation rounds, pack-stream rounds, push side-band rounds),
> so a remote that stalls *inside* a single blocking read is not interrupted
> until that read returns. A deadline cancellation is classified as transient
> and retried like any other network failure.

### What the first run writes to the SSH config

On the first run with a network operation, sigmacatch adds one block to the
user's `~/.ssh/config`, between a `# sigmacatch: begin` line and a
`# sigmacatch: end` line. It names the hosts of `sigma_repo_url` and
`fork_repo_url` — GitHub by default — and nothing else, never `Host *`:

```text
Host github.com
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
    IdentityFile <git.ssh_key_path>
```

`UserKnownHostsFile` is `NUL` on Windows, and the `IdentityFile` line is
written only when `git.ssh_key_path` is set. Host-key checking is turned off
for these hosts because `ssh` otherwise asks to confirm an unknown host key,
a prompt a run without a terminal cannot answer; the verification of every
other SSH connection of the user is untouched. Nothing outside the block is
rewritten.

A setting of the user's that already decides host-key checking for one of
these hosts wins, because `ssh` keeps the first value of an option for a host:
sigmacatch then writes nothing for that host, warns about it, and the first
connection may still ask to confirm the host key. A `Host *` block that turns
host-key checking off for every host — which sigmacatch 0.13 and earlier
wrote — is reported with a warning and left alone; remove it unless you set it
yourself. To undo, delete the block, from its begin line to its end line.

## log

| Key | Default | Description |
|---|---|---|
| `level_file` | `debug` | File log level: `debug`, `info`, `warn`, `error`. |

## filter

All filters are optional; unset means no filtering.

| Key | Default | Description |
|---|---|---|
| `product` | collector product | SigmaHQ product to keep: `windows`, `linux`, or `macos`. An explicit value always wins; the key counts as explicit as soon as it is present, so `""` means **no product filter**. Omit it to let the collector apply its own product. |
| `min_status` | *(unset)* | Keep only rules whose status ranks at or above this: `unsupported` < `deprecated` < `experimental` < `test` < `stable`. |
| `min_level` | *(unset)* | Keep only rules whose level ranks at or above this: `informational` < `low` < `medium` < `high` < `critical`. |
| `author` | *(unset)* | Keep only rules authored by this author (normalized). |
| `max_rule_size` | `1048576` | Intended byte bound on a rule's YAML. Range 1024..10485760 (10MB); validated by config but not yet enforced by the rule filter. |

> On Linux, set `product: linux` or leave the key out so the collector default applies. The
> key counts as explicit as soon as it is present: `product: ""` disables the product filter
> instead of restoring the default, and a `windows` left over from an older `config.yaml` is
> never overridden automatically.
>
> Setting `min_status` to `stable` or `min_level` to `high`/`critical` is very
> restrictive and prints a `WARNING` on stderr at startup — before logger init,
> so it is not written to the log file.

## regression

| Key | Default | Description |
|---|---|---|
| `max_failed_cycles` | `3` | After N consecutive failed capture cycles a rule is retired from the active engine (logged, no more capture). Min 1. |
| `add_json_output` | `false` | For EVTX/log data, also write the auxiliary `<rule_id>.json` (raw event). eBPF already writes JSON/NDJSON as its primary data file. See [Data files](../regression_data/data-files.md). |
| `correlation` | `false` | Keep Sigma correlation rules for capture instead of dropping them. Correlation entries use a format extension (`path` as a list) not accepted by SigmaHQ yet, so they are written and checked locally but never included in automatic PRs. |
| `correlation_max_timespan` | `15m` | Largest `timespan` a correlation may have to be captured live (Sigma duration such as `5s`, `15m`, `30m`). Bounds the in-memory buffer and the sample. Deadman correlations are never captured. |
| `event_count_max` | `100` | Maximum number of contributing events a correlation sample may hold. A correlation whose condition needs more events is skipped with a warning at load; a firing whose window holds more events is refused at capture, never written truncated. Also bounds the alerts kept per `group-by` group of each base rule. |

## engine

| Key | Default | Description |
|---|---|---|
| `cross_rule_ac` | `false` | Enable rsigma-eval's cross-rule Aho-Corasick prefilter. |
| `bloom_prefilter` | `false` | Enable rsigma-eval's bloom (trigram) prefilter for substring matchers. |

Both prefilters are optional and never change which rules match, only how fast the engine builds and evaluates. They are off by default: on the SigmaHQ Windows ruleset they cost more engine build and evaluation time than they save. Turn them on to compare on your own workload.

## placeholders

Variables substituted for Sigma `|expand` placeholders (`%name%`). Keys are the
placeholder names without the surrounding `%…%`. A value is a non-empty list of
replacement strings; a scalar string is accepted either as a single value or as
a comma-separated list (the common form: `Servers: "srv-01,srv-02,srv-03"`),
split on commas with each item trimmed. Use the list form when a replacement
must contain a literal comma.

A `file:` mapping reads the values from a CSV lookup table instead, relative to
the directory of `config.yaml`. The first row is the header; the values are the
non-empty cells of the column `column:` names, or of the first column when it
is omitted. Cells follow RFC 4180 (quote a cell that holds a comma, double a
quote inside it) and are trimmed. A missing file or column, or a column with no
value, fails the load and names the placeholder.

```yaml
placeholders:
  Administrators: ['*\Administrator', 'Administrator']
  JumpServers: ["jump*"]
  Workstations: "ws-01,ws-02"
  Servers: ["srv-*"]
  DomainControllers:
    file: lookups/domain_controllers.csv   # header row: host,site
    column: host
```

The five standard placeholders of the Sigma specification are
`%Administrators%`, `%JumpServers%`, `%Workstations%`, `%Servers%` and
`%DomainControllers%`; custom names are accepted too. Names must be non-empty
and contain no `%`, `*`, `?`, `\` or whitespace (`Servers`, not `%Servers%`);
every replacement value (a CSV item included) must be non-empty.

A rule whose `|expand` placeholder is not configured is rejected at load time
and skipped with a warning. The specification requires a tool that cannot
resolve a placeholder to reject the rule: left to rsigma-eval, a missing field
would be filled at match time as `""` and `contains ""` would match everything.
Configure every placeholder the rules use to keep those rules in the evaluated
set. `regressiondata-check` reads this block from `<root>/config.yaml` when the
Sigma root it replays holds one, so samples captured from a self-contained root
replay with the same values. Changing a value — in `config.yaml` or in a
lookup table — invalidates the HIR cache (the compiled rules embed the
expanded values).

## hir_cache

| Key | Default | Description |
|---|---|---|
| `hir_cache` | *(unset)* | Path to a persistent HIR cache file. When set, the compiled detection engine is persisted after each rule change and warm-started on the next run, skipping rule recompilation. Leave it unset to compile every run. Can also be set via `--hir-cache <PATH>` CLI flag. |

## stop_file

`stop_file` names a control file (default `.sigmacatch.stop`, relative to the
working directory). While the file exists, a continuous run (`-r 0`) performs a
graceful shutdown — drain, flush, commit — on the next poll, so a live run can
be ended without a hard kill. Remove the file to keep running.
