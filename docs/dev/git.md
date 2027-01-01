# SigmaHQ Workflow

How sigmacatch interacts with the SigmaHQ repository: clone, working branch,
per-rule commits, push to your fork, and the skip set that keeps a fresh VM
from re-capturing data that is already on a pending PR. All git operations
run through **grit-lib** (pure Rust) in the `sigmacatch-repo` crate
(`crates/common/repo/`, re-exported as `sigmacatch_core::repo`) — never a `git`
binary on PATH. The configuration keys for every step live in
[config.md](../user/config.md#git).

## Lifecycle at a glance

<!-- markdownlint-disable MD033 -->
<iframe src="../media/interactive/git-lifecycle.html?embed=1" loading="lazy"
        title="SigmaHQ clone, branches and commits, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1126/724;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*Startup prepares the clone and the skip set, capture commits per rule, and push
is opt-in; a failed commit or push rolls back to the pre-batch tip.*

## Transport: SSH only

Every clone, fetch and push runs over SSH through the system `ssh` binary.
There is no HTTP transport and no GitHub token: authentication comes from
the SSH agent, or from `git.ssh_key_path` wired into `~/.ssh/config`
(`IdentityFile`/`UserKnownHostsFile` directives are written there
idempotently, atomic tmp + rename, before any transport op; skipped in
offline mode). On Windows, `ssh` is resolved via Windows OpenSSH / Git for
Windows and executed directly.

- Clone/fetch read `git.sigma_repo_url` (default
  `git@github.com:SigmaHQ/sigma.git`).
- Push and the pending-`sigmacatch/*` fetch use `git.fork_repo_url` (default
  `git@github.com:<author>/sigma.git`).
- Both must be SSH URLs — an `https://` value is rejected at startup with an
  actionable error.
- A missing `ssh` binary (Windows without OpenSSH) or a key not accepted by
  GitHub **aborts the run** with the exact cause — there is no fallback.
- `GIT_SSH` and `GIT_SSH_COMMAND` are not honoured: sigmacatch opens its
  repositories with an explicit environment (empty, with `GIT_SSH=ssh` pinned in
  `plumbing::repo_options`), so grit-lib never sees them and always runs the
  `ssh` program from `PATH`; a warning names the variable when one is set.
  Default-branch discovery (`Remote::list_refs`) passes that same repository, so
  it is pinned too. `core.sshCommand` in the clone's `.git/config` is read from
  the repository and still replaces `ssh`.

When `git.ssh_key_path` is set, every regression commit is signed with
pure-Rust ed25519 (`ssh-key`); the `gpgsig` header reproduces
`git commit -S` (the SSH signature format is enabled via the git config
`gpg.format = ssh`), so GitHub shows "Verified".

## Clone

- **Shallow by default** (`git.shallow_clone: true`): the initial clone uses
  `depth=1` for a fast first run. With `git.contrib` on, the full history is
  fetched at startup, before the capture begins, so the push has the
  ancestors it needs without stalling the capture loop; if that fetch fails,
  the first push fetches it instead.
- **Sparse checkout** (`git.sparse_checkout: true`): cone mode materializes
  only `rules/`, `rules-emerging-threats/`, `regression_data/` — the rest of
  the Sigma repo (docs/tools/tests, ~500 MB+) is never written to disk.
- **Deadlines via cooperative cancellation**: `git.clone_timeout_secs` bounds
  the clone fetch phase and `git.fetch_timeout_secs` bounds fetch, pull,
  unshallow and push (push reuses the fetch budget — same network path). A
  watchdog thread cancels the grit-lib `CancelToken` when the deadline elapses;
  grit aborts at its next cooperative poll boundary and the cancellation
  surfaces as a transient "timeout" error, so the retry loops re-attempt.
  Limits: a remote stalled *inside* a single blocking read is not interrupted
  until that read returns, and `Remote::list_refs` (ref discovery) takes no
  cancel token in grit-lib 0.5.x, so discovery is not deadline-bounded.
- **Retries with exponential backoff**: clone, fetch, pull, unshallow and push
  retry on transient failures (including a deadline cancellation surfacing as a
  timeout), capped at 60 s and bounded by `git.max_retries`. The paths differ by
  one doubling: a clone or a pull doubles *before* sleeping (10 s, 20 s, 40 s,
  logged as 5 s, 10 s, 20 s), while fetch, unshallow and push sleep first (5 s,
  10 s, 20 s, logged as slept).
- **Pack loose objects**: clone, pull and unshallow consolidate loose objects
  into a V2 pack (zlib, no delta, rayon). Objects written by local commits stay
  loose until the next of those operations. Remote fetches need none —
  grit-lib installs the received packs directly.
- **Diagnosable timings**: the clone logs `Cloning via SSH into <path>`, then
  `Fetch done in …`, `Checkout done in …` and `Clone finished in …`, so a slow
  first run is diagnosable from the log.
- **Non-destructive pull failure**: a failed pull logs a warning (check the
  `ssh` binary and the agent or `git.ssh_key_path`) and returns the transport
  error unchanged; the repository is left **as-is** — no delete, no re-clone.
- A repo is accepted as complete as soon as HEAD resolves to a readable
  commit; an unreadable repo is deleted and re-cloned (online only —
  offline uses the repo as-is without any check).

The diagram below traces one network operation through the deadline watchdog
and the retry loop: a stalled transfer is cancelled at its next cooperative
poll, surfaces as a transient `timeout`, and is re-attempted with backoff
instead of blocking the run forever.

<!-- markdownlint-disable MD033 -->
<iframe src="../media/interactive/git-deadline.html?embed=1" loading="lazy"
        title="Git deadlines and retry, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1463/697;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

## Working branch

The working branch name comes from `git.working_branch` in `config.yaml` or
the `--branch` CLI flag. Without one, it is `sigmacatch/<YYYYMMDD>` (today's
date) when contrib is on — one branch per pull request — and the single
branch `sigmacatch/local` when the commits stay local.

- With contrib, the branch is based on the remote ref when present (else
  HEAD) to keep fast-forward. A local branch that is ahead of the remote, or
  that has no remote ref yet, keeps its commits: a commit that was never
  pushed is not dropped by the next start (#317).
- A branch outside the `sigmacatch/*` namespace (e.g. `feature/my-test`) is
  explicitly fetched from the fork before creation, so same-day re-runs and
  custom names stay in sync with the remote.
- Startup always runs the default-branch (`master`/`main`) pull first: the
  working branch name is set after `init()`, so a same-day re-run on
  `sigmacatch/<date>` still takes the default-branch → working-branch
  round-trip.
- With contrib, the remote branch of the day is validated at startup (readable
  commit, ≥ 1 parent, tree with `rules/`); a missing branch is fine (fresh
  day).
- Without contrib, the default branch is merged into `sigmacatch/local` at
  each start, so the rules stay current while the local commits are kept
  (#322). A path changed by one side takes that side's version. A path
  changed on both sides takes the default branch's version under
  `regression_data/`; elsewhere the merge is refused with a warning and the
  branch stays as it was.

The worktree mirrors the working branch's tree: a file of the previous tree
that the new tree no longer has is deleted at checkout. Of the untracked
files, only two kinds are removed (#316): a file gone from the previous
tree, and a file under `regression_data/` that sigmacatch did not record as
kept (the files of a batch that failed to commit). The correlation entries
written and kept locally are recorded in `.git/sigmacatch-local-files` and
stay, as does any other untracked file of the clone. `.git` itself is never
touched.

## Commits and push

- **One commit per captured rule**: `🧪 test: add regression data for rule
  {rule_id}` — the data file(s) plus `info.yml`, which names the rule by
  `rules[].id`. The rule file itself is left untouched (see
  [the data layout](../regression_data/index.md#no-annotation-on-the-source-rule)).
- **Push is opt-in** (`git.contrib: true` or `--contrib`): without it,
  commits stay local. `offline: true` neutralizes `contrib` (forced to
  `false`) — no push is ever attempted offline.
- A commit/push failure rolls the local branch back to the pre-batch tip.

## Skip set: pending PRs

The skip set (see [the design notes](design-notes.md)) is built
from the worktree **plus** the trees of all remote `sigmacatch/*` branches —
the namespace is fetched once, enumerated through `list_sigmacatch_remote_refs`
and its `regression_data/` trees walked in RAM from the object store, never a
checkout. Ids are extracted from `<uuid>.<ext>` filenames. Consequences:

- A fresh VM does not re-capture data that is already on a still-open PR of
  another day.
- The new PR diff stays based on main — previous PR data is never included.
- `.evtx` blobs are validated at scan time (size ≤ 64 MiB then a full
  re-parse); `.log` files are accepted without structural validation at scan
  time (deep validation repeats at write time). An unreadable, empty or
  corrupt `.evtx` blob excludes the rule from the skip set (self-healing,
  bounded RAM).
- Offline mode: the scan is skipped entirely — the skip set is built from
  the on-disk worktree only.

## Offline mode

`git.offline: true` makes every git operation a no-op (`init`, working
branch, checkout, commit, push): on-disk files are used as-is, a `.git` is
not even required (an extracted sigma zip works), and local edits made for
testing survive a restart. `contrib` is neutralized and no network is
touched.
