# Run and git failures

Startup, clone/push and config problems — the failures shared by every platform. Windows and Linux capture sources have their own pages: [Windows](windows.md), [Linux](linux.md).

## First run exits 1

**Symptom:** the run stops right after writing `config.yaml`.

**Cause:** the generated file carries the placeholder `git.author:
sigmacatch` and an empty `email` — both are rejected.

**Fix:** set a real `git.author` and a non-empty `git.email` (any value
containing `@`), then re-run. Or run
[offline](../config.md#git) — no author/email is required.

## `https://` URL rejected

**Symptom:** startup aborts because `sigma_repo_url` or `fork_repo_url` is
an `https://` value.

**Cause:** transport is SSH only — there is no HTTP support and no GitHub
token.

**Fix:** use the SSH form `git@github.com:<owner>/<repo>.git`.

## SSH failure

**Symptom:** the run aborts with the exact cause; there is no fallback
transport.

- The `ssh` binary is missing (Windows without OpenSSH / Git for Windows).
- The key is not accepted by GitHub (wrong `git.ssh_key_path`, key not
  registered for the account, file permissions).

**Fix:** install OpenSSH / Git for Windows; point `git.ssh_key_path` at an
ed25519 key with `chmod 600`, or leave it empty to use the SSH agent.

## Slow first run

**Cause:** the initial clone.

**Check:** the clone logs `Cloning via SSH into <path>`, then `Fetch done in …`,
`Checkout done in …` and `Clone finished in …` — a slow run is diagnosable from
the log.
The default clone is shallow (`depth=1`) and sparse; only set
`git.shallow_clone: false` / `git.sparse_checkout: false` if you need the
full history / worktree.

## Pull failure

**Symptom:** a warning pointing at the `ssh` binary and at the agent (or
`git.ssh_key_path`) key, followed by the transport error passed through
unchanged — it names the cause, not the repo path. The repo is left **as-is**:
no delete, no re-clone.

**Fix:** resolve the network/credential cause and re-run. If the machine has no
network at all, set `git.offline: true` — the message itself does not suggest it.

## A git operation is cancelled with "timeout"

**Symptom:** clone, fetch, pull, unshallow or push aborts with a transport
error naming `timeout`, and the run retries it (up to `git.max_retries`).

**Cause:** the configured deadline elapsed — `git.clone_timeout_secs` bounds
the clone fetch phase, `git.fetch_timeout_secs` bounds fetch, pull, unshallow
and push. The cancellation is classified as transient, so it is retried like
any other network failure; the run only fails if every attempt times out.
Deadlines are cooperative: a remote stalled *inside* a single blocking read is
not interrupted until that read returns, and ref discovery has no deadline.

**Fix:** if the network is genuinely slow, raise the timeout (`clone_timeout_secs`
≤ 3600, `fetch_timeout_secs` ≤ 1800). If the remote is unreachable, fix the
network or set `git.offline: true`. See
[config.md](../config.md#git) and the [SigmaHQ workflow](../../dev/git.md).

## A rule is never captured

**Cause:** it is in the **skip set** — its `info.yml` plus valid data already
exist in the worktree, or its id is on a pending remote `sigmacatch/*`
branch (a still-open PR).

**Fix:** `--all-rules` disables the skip set for the run.

## A rule is skipped for an unresolved `|expand` placeholder

**Symptom:** startup logs `Skipping rule '<title>' (<path>): unresolved
|expand placeholder; configure it under 'placeholders:' in config.yaml
(<reason>)`.

**Cause:** the rule matches on a Sigma placeholder (`%name%` with the
`|expand` modifier) and `placeholders:` in `config.yaml` defines no variable
for that name. Left to rsigma-eval, the placeholder would be filled from the
event at match time — a missing field becomes `""`, `contains ""` matches
every value, and a `not filter` then hides every hit. The Sigma specification
requires a tool that cannot resolve a placeholder to reject the rule, so the
rule is skipped instead of silently mis-matching; the rest of the rule set
loads normally.

**Fix:** add the placeholder to the
[`placeholders:`](../config.md#placeholders) block of `config.yaml`, as a name
without the surrounding `%…%` mapped to a non-empty list of values; a scalar
string works too and is split on commas (`"srv-01,srv-02"`), which is the
common form. The five standard names are `Administrators`,
`JumpServers`, `Workstations`, `Servers` and `DomainControllers`; custom names
are accepted. SigmaHQ's `rules-placeholder` bucket uses custom placeholders, so
check the rule's `|expand` value for the exact spelling and case.

## A generic `category: network` rule never matches

**Symptom:** startup logs ``Rule "<title>" at "<path>" uses the generic
`category: network` logsource with service Some("http") — …`` (Rust `Debug`
quoting), the `Loaded ...` line ends with `N generic network rules out of
scope`, and `--dry-run` prints the matching `WARNING`.

**Cause:** sigmacatch routes the product-less generic `category: network`
logsource onto the two services the Sigma taxonomy defines for it: `connection`
(Sysmon EID 3 `network_connection`) and `dns` (Sysmon EID 22 `dns_query`). A
rule that omits the service is compiled for both — one variant per concrete
category, under the same rule id, because logsource pruning matches one
category exactly. A rule that names any other service cannot be mapped onto
the collected telemetry and never matches.

**Fix:** drop the `service:` key (the rule covers both services) or set it to
`connection` or `dns`. The routed rule then matches the Sysmon-schema
telemetry collected on Windows (ETW/driver) and Linux (eBPF). Fields with no
collected equivalent (`event.duration`, `source.bytes`, `source.packets`,
`network.state`, `network.history`, DNS ids/flags/answers TTL, …) stay
unmapped and do not match; macOS has no IP network telemetry input.

## A rule stops being re-captured after failures

**Cause:** after `regression.max_failed_cycles` (default 3) consecutive
failed capture cycles, the rule is blocked for the rest of the run —
retired from the engine so the cycle loop does not retry it.

**Next run:** if the committed data is still invalid (or absent), the rule
is back in scope and gets re-captured.

## Config is rejected or ignored

- **Unknown fields** are rejected at load — remove them.
- **`product: windows` on Linux** is an explicit value and is *not*
  overridden automatically — set `product: linux` or remove the key so the
  collector default applies.
- **Very restrictive filters** (`min_status: stable`, `min_level: high` or
  `critical`) load, but print a `WARNING` on stderr before logger init — it is
  not in the log file.
