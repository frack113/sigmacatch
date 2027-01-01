// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Git operations via grit-lib (pure Rust Git reimplementation).
//!
//! Architecture:
//!   Transport    → SSH only (`ssh` binary, key from agent or `git.ssh_key_path`)
//!   Plumbing     → Raw git ops: Odb, Index, commit, checkout, refs (`plumbing/`)
//!   Porcelain    → High-level wrappers: clone, pull, push, add, commit (`porcelain.rs`)
//!   Branch       → Branch and HEAD management (`branch.rs`)
//!   SigmaRepo    → High-level sigma repository manager — the single entry point
//!
//! # Example
//!
//! ```rust,no_run
//! use sigmacatch_repo::SigmaRepo;
//! use std::path::Path;
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let mut repo = SigmaRepo::new();
//! repo.set_repo_path(Path::new("sigma").into());
//! repo.set_info_user("myuser", "me@example.com");
//! repo.init().await?;
//! # Ok(())
//! # }
//! ```

pub(crate) mod branch;
pub(crate) mod plumbing;
pub(crate) mod porcelain;
pub(crate) mod signing;
pub(crate) mod transport;

pub use crate::transport::ensure_ssh_host_config;

#[cfg(test)]
mod regression_tests;

use grit_lib::objects::ObjectId;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use tracing::{info, warn};
use uuid::Uuid;

use crate::branch::{create_branch, switch_head};
use crate::porcelain::{
    git_add, git_clone, git_clone_shallow, git_commit, git_pull, git_unshallow,
};
use crate::transport::{https_to_ssh_url, sanitize_url};
use std::time::Duration;

/// Default SigmaHQ repository URL (SSH only).
pub const DEFAULT_SIGMA_REPO_URL: &str = "git@github.com:SigmaHQ/sigma.git";

/// Check if an error is transient (network-related, retryable)
fn is_transient_error(e: &RepoError) -> bool {
    match e {
        RepoError::Io(io_err) => {
            matches!(
                io_err.kind(),
                std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::BrokenPipe
            )
        }
        RepoError::Transport(msg) => {
            msg.contains("timeout")
                || msg.contains("connection")
                || msg.contains("network")
                || msg.contains("TLS")
                || msg.contains("DNS")
        }
        RepoError::Grit(msg) => {
            msg.contains("timeout")
                || msg.contains("connection")
                || msg.contains("network")
                || msg.contains("EOF")
                || msg.contains("unexpected")
        }
        RepoError::State(msg) => msg.contains("timeout") || msg.contains("panicked"),
        _ => false,
    }
}

/// Errors produced by git repository operations (plumbing, porcelain, transport).
#[derive(Debug, thiserror::Error)]
pub enum RepoError {
    /// Filesystem failure.
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    /// Underlying grit-lib plumbing failure.
    #[error("git operation failed: {0}")]
    Grit(String),
    /// Invalid branch or ref name.
    #[error("invalid ref: {0}")]
    InvalidRef(String),
    /// Repository state does not allow the requested operation.
    #[error("{0}")]
    State(String),
    /// Commit signing failure.
    #[error("signing failure: {0}")]
    Signing(String),
    /// Remote/transport resolution or configuration failure.
    #[error("transport error: {0}")]
    Transport(String),
}

/// Crate-local result alias over [`RepoError`].
pub type Result<T> = std::result::Result<T, RepoError>;

/// What [`SigmaRepo::upload_rule_batches`] did with the batches it was given.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UploadOutcome {
    /// The commits of the upload were pushed to the fork by the call: contrib
    /// is enabled, at least one commit was made and the push succeeded. Only
    /// then is the branch on the remote.
    pub pushed: bool,
    /// The batches that were not committed, because a stop was requested once
    /// the first commit was made. Their files are on disk; the caller sends
    /// them again, with or without a new stop request.
    pub uncommitted: Vec<(Uuid, Vec<String>)>,
}

/// High-level Sigma repository manager — the single entry point.
#[derive(Debug)]
pub struct SigmaRepo {
    repo_path: PathBuf,
    remote_url: Option<String>,
    working_branch: Option<String>,
    // User info for git commits (defaults from Config)
    author: String,
    email: String,
    /// SSH URL of the fork: push target and source of `sigmacatch/*` branches.
    /// `None` falls back to the `origin` remote (repos cloned before this key
    /// existed).
    fork_url: Option<String>,
    // Optional ed25519 key for signing regression commits (pure-Rust ssh-key)
    signing_key: Option<PathBuf>,
    offline: bool,
    contrib: bool,
    // Clone/fetch optimization settings
    shallow_clone: bool,
    sparse_checkout: bool,
    // Timeout and retry settings
    clone_timeout_secs: u64,
    fetch_timeout_secs: u64,
    max_retries: u32,
}

impl SigmaRepo {
    /// Repo rooted at the default `./sigma` path, offline disabled.
    pub fn new() -> Self {
        Self {
            repo_path: PathBuf::from("sigma"),
            remote_url: None,
            working_branch: None,
            author: String::new(),
            email: String::new(),
            fork_url: None,
            signing_key: None,
            offline: false,
            contrib: false,
            shallow_clone: true,
            sparse_checkout: true,
            clone_timeout_secs: 600,
            fetch_timeout_secs: 300,
            max_retries: 3,
        }
    }

    /// Set git commit identity (author name and email).
    pub fn set_info_user(&mut self, author: &str, email: &str) {
        self.author = author.to_string();
        self.email = email.to_string();
    }

    /// Override the local sigma repository path (default: `./sigma`).
    pub fn set_repo_path(&mut self, path: PathBuf) {
        self.repo_path = path;
    }

    /// Set the SSH URL of the fork: push target and source of `sigmacatch/*`
    /// branches. When unset, the `origin` remote (the clone URL) is used.
    pub fn set_fork_url(&mut self, url: String) {
        self.fork_url = Some(url);
    }

    /// Set an ed25519 OpenSSH private key used to sign every regression commit
    /// (pure-Rust signing, no `ssh-keygen`/`gpg` binary needed). `None`
    /// disables signing.
    pub fn set_signing_key(&mut self, signing_key: Option<PathBuf>) {
        self.signing_key = signing_key;
    }

    /// Set git operation modes.
    ///
    /// When `offline` is true, all git operations are skipped entirely
    /// (`init`, working-branch setup, remote checks, commits and pushes are
    /// no-ops): the on-disk files are used as-is, so the repo path needs no
    /// `.git` at all. When `contrib` is true, commits are pushed to the remote
    /// fork; when false, commits stay local only.
    pub fn set_git_operations(&mut self, offline: bool, contrib: bool) {
        self.offline = offline;
        self.contrib = contrib;
    }

    /// Configure clone optimization settings.
    /// - `shallow_clone`: use depth=1 for initial clone, unshallow before push
    /// - `sparse_checkout`: use cone-mode sparse checkout (only rules/, rules-emerging-threats/, regression_data/)
    /// - `clone_timeout_secs`: overall clone timeout in seconds
    /// - `fetch_timeout_secs`: fetch/pull/push timeout in seconds
    /// - `max_retries`: maximum retry attempts for transient failures
    #[allow(clippy::too_many_arguments)]
    pub fn set_clone_optimizations(
        &mut self,
        shallow_clone: bool,
        sparse_checkout: bool,
        clone_timeout_secs: u64,
        fetch_timeout_secs: u64,
        max_retries: u32,
    ) {
        self.shallow_clone = shallow_clone;
        self.sparse_checkout = sparse_checkout;
        self.clone_timeout_secs = clone_timeout_secs;
        self.fetch_timeout_secs = fetch_timeout_secs;
        self.max_retries = max_retries;
    }

    /// Returns whether contrib (push to remote) is enabled.
    pub fn contrib_enabled(&self) -> bool {
        self.contrib
    }

    /// Select (and switch to) the working branch for this session.
    pub fn set_working_branch(&mut self, branch_name: String) -> Result<()> {
        assert!(!branch_name.is_empty(), "working_branch must not be empty");
        self.working_branch = Some(branch_name);
        self.switch_to_working_branch()
    }

    /// Clone or open the sigma repository (no-op in offline mode).
    pub async fn init(&mut self) -> Result<()> {
        if self.offline {
            info!("Offline mode — skipping all repository operations (on-disk files used as-is)");
            return Ok(());
        }

        let git_dir = self.repo_path.join(".git");

        if git_dir.exists() && !is_repo_complete(&git_dir) {
            warn!(
                "Incomplete repository at {:?}, removing and re-cloning",
                self.repo_path
            );
            std::fs::remove_dir_all(&git_dir)?;
        }

        // Retry repo_exists check a few times to handle filesystem race conditions
        // after external clean commands (e.g., rmdir on Windows).
        // The common case (repository present) answers immediately; the sleep
        // only happens while it is still missing.
        let repo_exists = (0..3).any(|_| {
            if git_dir.exists() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(200));
            false
        }) || git_dir.exists();

        if repo_exists {
            if self.is_head_on_working_branch() {
                info!(
                    "Already on working branch '{}' — skipping master switch; the default branch \
                     is pulled and merged into it when the working branch is switched to",
                    self.working_branch.as_deref().unwrap_or_default()
                );
            } else {
                self.switch_to_tracking_branch()?;
            }

            // The default branch is pulled by name, whatever branch HEAD is
            // on: it is the branch that moves upstream, and a fetch whose
            // refspec names a branch the remote does not have (the local
            // working branch) fails as a whole.
            let Some(default_branch) = default_branch_name(&git_dir).map(str::to_string) else {
                warn!(
                    "No default branch (master or main) found locally in {:?} — nothing pulled",
                    git_dir
                );
                return Ok(());
            };
            info!("Sigma repository exists, pulling latest...");
            let max_retries = self.max_retries;

            // Synchronous retry with exponential backoff for pull
            let mut delay = Duration::from_secs(5);
            for attempt in 0..=max_retries {
                let git_dir_clone = git_dir.clone();
                let fetch_timeout = Duration::from_secs(self.fetch_timeout_secs);
                let branch = default_branch.clone();
                let outcome = tokio::task::spawn_blocking(move || {
                    git_pull(&git_dir_clone, fetch_timeout, &branch)
                })
                .await
                .map_err(|e| RepoError::State(format!("Pull task panicked: {}", e)))?;
                if let Err(ref e) = outcome {
                    warn!(
                        "SSH pull failed ({e}) — run will abort. Check that the `ssh` \
                         binary exists and that the agent (or git.ssh_key_path) holds \
                         a key accepted by GitHub."
                    );
                }

                match outcome {
                    Ok(()) => break,
                    Err(e) if attempt < max_retries && is_transient_error(&e) => {
                        warn!(
                            "Pull attempt {} failed (transient): {} — retrying in {:.1}s",
                            attempt + 1,
                            e,
                            delay.as_secs_f32()
                        );
                        delay = std::cmp::min(delay * 2, Duration::from_secs(60));
                        tokio::time::sleep(delay).await;
                    }
                    Err(e) => return Err(e),
                }
            }
        } else {
            info!(
                "Fresh clone — skipping pull (shallow={}, sparse={})",
                self.shallow_clone, self.sparse_checkout
            );
            let clone_start = std::time::Instant::now();
            self.clone_repo().await?;
            info!("Clone completed in {:.2?}", clone_start.elapsed());
        }

        Ok(())
    }

    /// Point at a remote (fork) URL and re-run init against it.
    pub async fn set_remote_url(&mut self, url: String) -> Result<()> {
        self.remote_url = Some(url);
        self.init().await
    }

    /// Switch to the contribution working branch.
    /// Creates it from the remote tracking ref (or HEAD for a fresh branch),
    /// then materializes the working tree and reconciles it with the branch:
    /// files already pushed to the fork are present, the files of a batch
    /// that could not be committed are removed, and the untracked files that
    /// are not regression data stay. In offline mode the switch is skipped
    /// entirely: no fetch, no branch creation, no checkout — the on-disk files
    /// are left untouched, so an extracted sigma/ tree without `.git` (or
    /// local edits made for testing) works as-is.
    ///
    /// The whole `sigmacatch/*` namespace is fetched first (glob refspec, one
    /// fetch): the pull in `init()` only fetches the default branch now, so
    /// without this `refs/remotes/origin/sigmacatch/<date>` would go stale and
    /// `create_branch` would base the local branch on HEAD instead of the fork
    /// tip — producing a sibling commit rejected with `RejectNonFastForward`.
    /// A fresh day (branch not yet on the fork) matches nothing: zero updates,
    /// no error. Fetching every `sigmacatch/*` branch (all pending-PR branches,
    /// not just today's) also feeds `pending_regression_rule_ids()` so the
    /// skip set covers data from PRs still open on other days. The fetch is
    /// best-effort: a network failure is logged (`warn!`) and swallowed so the
    /// run degrades to a worktree-only skip set instead of aborting at startup.
    pub fn switch_to_working_branch(&mut self) -> Result<()> {
        if self.offline {
            info!("Offline mode — skipping working-branch setup (on-disk files kept as-is)");
            return Ok(());
        }
        let branch_name = self.working_branch.clone().ok_or_else(|| {
            RepoError::State(
                "No working branch configured — call with_working_branch() before switching"
                    .to_string(),
            )
        })?;
        let git_dir = self.repo_path.join(".git");

        // Fetch sigmacatch/* namespace (for pending PR skip set)
        self.fetch_sigmacatch_branches(&git_dir)?;

        // If working branch doesn't match sigmacatch/*, also fetch it explicitly
        // so create_branch can base it on the fork's tip instead of local HEAD
        if !branch_name.starts_with("sigmacatch/") {
            self.fetch_working_branch(&git_dir, &branch_name)?;
        }

        self.merge_default_branch_into_working_branch(&git_dir, &branch_name)?;
        create_branch(&git_dir, &branch_name)?;
        crate::plumbing::checkout_main_branch(&git_dir, &self.repo_path)?;
        Ok(())
    }

    /// Bring the default branch (`master`/`main`) into the local working
    /// branch, for the runs whose commits stay local (issue #322).
    ///
    /// The work tree mirrors the working branch's tree. A local branch left
    /// on the commit it was created from would keep its regression data but
    /// freeze the rules of that day; recreated from the default branch, as
    /// contrib runs do, it would lose the data. So the default branch (pulled
    /// by `init`) is merged into it: a merge commit with both tips as parents
    /// whose tree is the default branch's tree with the files of the local
    /// commits over it. The commits of the previous days stay in the history,
    /// their data stays checked out, and the rules are current. A local
    /// branch that already contains the default branch, or that holds no
    /// commit of its own, is moved or left alone without a merge commit.
    ///
    /// A merge both sides would change outside `regression_data/`, or a merge
    /// that fails, is not fatal: the branch is left as it is and the run
    /// proceeds (with a warning naming the cause). With contrib enabled the
    /// working branch is a pull-request branch: nothing is merged.
    pub(crate) fn merge_default_branch_into_working_branch(
        &self,
        git_dir: &Path,
        branch_name: &str,
    ) -> Result<()> {
        if self.contrib {
            return Ok(());
        }
        let Some(local_tip) = local_branch_tip(git_dir, branch_name) else {
            return Ok(());
        };
        let Some(default_branch) = default_branch_name(git_dir) else {
            return Ok(());
        };
        let Some(default_tip) = local_branch_tip(git_dir, default_branch) else {
            warn!(
                "Local branch '{}' of the default branch not found — '{}' keeps the rules of \
                 its base commit",
                default_branch, branch_name
            );
            return Ok(());
        };
        if local_tip == default_tip {
            return Ok(());
        }
        let odb = crate::plumbing::open_odb(git_dir);
        let merged = crate::plumbing::merge::merge_default_branch(
            git_dir,
            &odb,
            branch_name,
            local_tip,
            (default_branch, default_tip),
            crate::plumbing::merge::Committer {
                author: self.author.trim(),
                email: self.email.trim(),
                signing_key: self.signing_key.as_deref(),
            },
        );
        match merged {
            Ok(crate::plumbing::merge::Merge::Contains) => {
                info!(
                    "Local branch '{}' already contains '{}' — nothing to merge",
                    branch_name, default_branch
                );
            }
            Ok(crate::plumbing::merge::Merge::FastForwarded) => {
                let local_ref = format!("refs/heads/{branch_name}");
                crate::plumbing::refs::write_direct_ref(git_dir, &local_ref, &default_tip)?;
                info!(
                    "Local branch '{}' holds no commit of its own — moved to '{}' ({})",
                    branch_name, default_branch, default_tip
                );
            }
            Ok(crate::plumbing::merge::Merge::Merged { .. }) => {}
            Ok(crate::plumbing::merge::Merge::Conflict(path)) => {
                crate::plumbing::merge::warn_merge_refused(branch_name, default_branch, &path);
            }
            Err(e) => {
                warn!(
                    "The default branch '{}' could not be merged into local branch '{}': {e}. \
                     The branch keeps its commits and the rules of its base commit.",
                    default_branch, branch_name
                );
            }
        }
        Ok(())
    }

    /// URL used for fork-side operations (push, `sigmacatch/*` fetch).
    /// Falls back to the `origin` remote for repositories cloned before
    /// `git.fork_repo_url` existed.
    fn fork_remote_url(&self, git_dir: &Path) -> Result<String> {
        match &self.fork_url {
            Some(url) if !url.trim().is_empty() => Ok(url.trim().to_string()),
            _ => crate::plumbing::read_remote_url_from_config(git_dir, "origin"),
        }
    }

    /// Fetch the specific working branch from the fork remote.
    /// Used when working_branch doesn't match sigmacatch/* pattern (issue #95).
    fn fetch_working_branch(&self, git_dir: &Path, branch_name: &str) -> Result<()> {
        let remote_url = self.fork_remote_url(git_dir)?;
        let ssh_url = https_to_ssh_url(&remote_url).unwrap_or_else(|| remote_url.clone());
        let opts = crate::plumbing::fetch::fetch_options_for_branches(&[branch_name]);
        let max_retries = self.max_retries;

        // Synchronous retry with exponential backoff
        let mut delay = Duration::from_secs(5);
        for attempt in 0..=max_retries {
            let outcome = crate::plumbing::fetch_remote(
                git_dir,
                &ssh_url,
                &opts,
                Duration::from_secs(self.fetch_timeout_secs),
            );

            match outcome {
                Ok((_count, _default_branch)) => {
                    info!("Fetched working branch '{}' from fork", branch_name);
                    return Ok(());
                }
                Err(e) if attempt < max_retries && is_transient_error(&e) => {
                    warn!(
                        "Fetch attempt {} failed (transient): {} — retrying in {:.1}s",
                        attempt + 1,
                        e,
                        delay.as_secs_f32()
                    );
                    std::thread::sleep(delay);
                    delay = std::cmp::min(delay * 2, Duration::from_secs(60));
                }
                Err(e) => {
                    warn!(
                        "Failed to fetch working branch '{}' from fork ({}): \
                         SSH key invalid or ssh binary unavailable. \
                         The branch will be created from local HEAD instead of fork tip: {e}",
                        branch_name,
                        sanitize_url(&remote_url),
                    );
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Fetch every `sigmacatch/*` branch from the fork with a single glob
    /// refspec, so their remote tracking refs are current before `create_branch`
    /// bases on them and before `pending_regression_rule_ids()` scans them.
    /// No-op (zero updates) when no such branch exists on the fork yet.
    ///
    /// This is a **best-effort** fetch: a network failure (transient outage,
    /// unreachable host, missing SSH key) is logged as a `warn!` and swallowed.
    /// The run then degrades gracefully — the skip set is built only from the
    /// checked-out worktree (main) instead of the worktree ∪ pending branches,
    /// so an already-captured PR *could* be re-captured, but the run still
    /// proceeds and completes rather than aborting at startup. The push-rollback
    /// guard still protects against a sibling-commit push (`RejectNonFastForward`).
    fn fetch_sigmacatch_branches(&self, git_dir: &Path) -> Result<()> {
        let remote_url = self.fork_remote_url(git_dir)?;
        let ssh_url = https_to_ssh_url(&remote_url).unwrap_or_else(|| remote_url.clone());
        let opts = crate::plumbing::fetch_options_for_sigmacatch_namespace();
        let max_retries = self.max_retries;

        // Synchronous retry with exponential backoff
        let mut delay = Duration::from_secs(5);
        for attempt in 0..=max_retries {
            let outcome = crate::plumbing::fetch_remote(
                git_dir,
                &ssh_url,
                &opts,
                Duration::from_secs(self.fetch_timeout_secs),
            );

            match outcome {
                Ok((_count, _default_branch)) => return Ok(()),
                Err(e) if attempt < max_retries && is_transient_error(&e) => {
                    warn!(
                        "Fetch attempt {} failed (transient): {} — retrying in {:.1}s",
                        attempt + 1,
                        e,
                        delay.as_secs_f32()
                    );
                    std::thread::sleep(delay);
                    delay = std::cmp::min(delay * 2, Duration::from_secs(60));
                }
                Err(e) => {
                    warn!(
                        "Failed to fetch sigmacatch/* branches from fork ({}): \
                         SSH key invalid or ssh binary unavailable. \
                         The skip set will only cover the checked-out worktree. \
                         Re-runs on this repo can still resolve pending-PR data: {e}",
                        sanitize_url(&remote_url),
                    );
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Record regression files that stay out of every commit, so the next
    /// start-up keeps them on disk.
    ///
    /// The correlation entries are written and checked locally and never
    /// pushed. Without a record, the reconcile of the next checkout takes an
    /// untracked file under `regression_data/` for the file of a batch that
    /// could not be committed, and removes it. The runner records the files
    /// of a correlation entry as soon as the cycle that wrote them returns.
    /// A no-op offline (no checkout reconciles) and with no file to record.
    pub fn keep_local_files(&self, files: &[String]) -> Result<()> {
        if files.is_empty() || self.offline {
            return Ok(());
        }
        let git_dir = self.repo_path.join(".git");
        if !git_dir.is_dir() {
            return Ok(());
        }
        crate::plumbing::record_local_files(&git_dir, files)
    }

    /// Collect the rule ids that already have regression data on any remote
    /// `sigmacatch/*` branch (pending PRs not yet merged into main), without
    /// touching the working tree. Walks each branch's `regression_data/` tree
    /// for files whose stem is a `Uuid` (the generator commits `<rule_id>.json`,
    /// `<rule_id>.evtx` and `info.yml` in one atomic commit).
    ///
    /// A rule is in the set when one pending branch holds usable data for it:
    /// the set is the union over the branches of what each branch validly
    /// holds, so a broken entry on one branch does not make a rule whose data
    /// another branch holds be captured again (issue #322). Within one
    /// branch, a rule whose EVTX is broken (empty export) is not validly held:
    /// it is captured again for that branch.
    ///
    /// A branch whose ref, commit, tree or blob cannot be read is skipped and
    /// named in a warning: one damaged pending branch does not cost the skip
    /// set of every other, which would capture all their rules again.
    ///
    /// Offline mode: the scan is skipped entirely (no local `.git` refs are
    /// read) — the skip set is built from the on-disk worktree only.
    /// `validate_evtx` decides whether a committed `.evtx` blob contains
    /// usable records; the Git layer does not parse event logs itself.
    pub fn pending_regression_rule_ids(
        &self,
        validate_evtx: impl Fn(&[u8]) -> bool,
    ) -> Result<Vec<Uuid>> {
        if self.offline {
            info!("Offline mode — skipping pending-regression scan");
            return Ok(Vec::new());
        }
        let git_dir = self.repo_path.join(".git");
        let branches = crate::plumbing::list_sigmacatch_remote_refs(&git_dir)?;
        if branches.is_empty() {
            return Ok(Vec::new());
        }
        let odb = crate::plumbing::open_odb(&git_dir);
        let mut skipped: HashSet<Uuid> = HashSet::new();
        let mut broken_total = 0usize;
        let mut unreadable = Vec::new();
        for (refname, oid) in branches {
            let branch_name = refname
                .strip_prefix("refs/remotes/origin/")
                .unwrap_or(&refname);
            let mut broken: HashSet<Uuid> = HashSet::new();
            match branch_rule_ids(&odb, oid, &validate_evtx, &mut broken) {
                Ok(valid) => {
                    let held = valid.difference(&broken).count();
                    skipped.extend(valid.difference(&broken).copied());
                    broken_total += broken.len();
                    info!(
                        "Found remote branch {}: {} regression rule(s)",
                        branch_name, held
                    );
                }
                Err(e) => {
                    warn!(
                        "Pending branch '{}' skipped, its regression data cannot be read: {e}. \
                         Its rules are not in the skip set and may be captured again",
                        branch_name
                    );
                    unreadable.push(branch_name.to_string());
                }
            }
        }
        info!(
            "{} rule ids found in pending sigmacatch/* branches ({} with broken data, {} \
             branch(es) unreadable: {})",
            skipped.len(),
            broken_total,
            unreadable.len(),
            unreadable.join(", ")
        );
        Ok(skipped.into_iter().collect())
    }

    /// Validate the remote tracking branch for the working branch, if present.
    ///
    /// Runs once at startup right after the working branch is set. A branch
    /// already pushed to the fork (same-day re-run) must be usable as the base
    /// for the next commit: the commit must be readable, have at least one
    /// parent (a child of master, never an orphan/root), and its tree must
    /// contain the `rules/` directory. A corrupt/amputated remote branch is
    /// rejected with an actionable message so the loop never commits onto it.
    /// Returns `Ok` when the branch does not exist on the fork yet (fresh day).
    pub fn check_remote_working_branch(&self) -> Result<()> {
        if self.offline {
            info!("Offline mode — skipping remote working-branch check");
            return Ok(());
        }
        let branch = self
            .working_branch
            .as_deref()
            .ok_or_else(|| RepoError::State("No working branch configured".to_string()))?;
        let git_dir = self.repo_path.join(".git");
        let remote_ref = format!("refs/remotes/origin/{}", branch);

        let Some(oid_str) = crate::plumbing::read_loose_or_packed_ref(&git_dir, &remote_ref) else {
            info!(
                "No remote tracking ref '{}' — fresh working branch",
                remote_ref
            );
            return Ok(());
        };

        let oid = ObjectId::from_hex(&oid_str).map_err(|e| {
            RepoError::InvalidRef(format!("Invalid OID for '{}': {}", remote_ref, e))
        })?;
        let odb = crate::plumbing::open_odb(&git_dir);
        let obj = odb.read(&oid).map_err(|e| {
            RepoError::Grit(format!(
                "Remote working branch '{}' commit {} is unreadable: {}. \
                 Delete the branch on GitHub and re-run.",
                branch, oid, e
            ))
        })?;
        let commit = grit_lib::objects::parse_commit(&obj.data).map_err(|e| {
            RepoError::Grit(format!(
                "Remote working branch '{}' commit {} is not a valid commit: {}. \
                 Delete the branch on GitHub and re-run.",
                branch, oid, e
            ))
        })?;
        if commit.parents.is_empty() {
            return Err(RepoError::Grit(format!(
                "Remote working branch '{}' commit {} is an orphan/root commit (no parent). \
                 Expected a child of master. Delete the branch on GitHub and re-run.",
                branch, oid
            )));
        }

        let tree_obj = odb.read(&commit.tree).map_err(|e| {
            RepoError::Grit(format!(
                "Remote working branch '{}' tree {} is unreadable: {}. \
                 Delete the branch on GitHub and re-run.",
                branch, commit.tree, e
            ))
        })?;
        let entries = grit_lib::objects::parse_tree(&tree_obj.data).map_err(|e| {
            RepoError::Grit(format!(
                "Remote working branch '{}' tree {} is not a valid tree: {}. \
                 Delete the branch on GitHub and re-run.",
                branch, commit.tree, e
            ))
        })?;
        let has_rules = entries
            .iter()
            .any(|e| e.mode == 0o040000 && e.name.as_slice() == b"rules");
        if !has_rules {
            return Err(RepoError::Grit(format!(
                "Remote working branch '{}' tree is missing the 'rules/' directory — \
                 the branch is amputated/corrupt. Delete the branch on GitHub and re-run.",
                branch
            )));
        }

        info!(
            "Remote working branch '{}' is valid (commit {} with rules/ tree)",
            branch,
            &oid_str[..12.min(oid_str.len())]
        );
        Ok(())
    }

    /// Object id the working branch currently points at locally.
    /// Returns an error if the branch ref is missing or its oid is malformed.
    pub fn working_branch_oid(&self) -> Result<ObjectId> {
        let branch = self
            .working_branch
            .as_deref()
            .ok_or_else(|| RepoError::State("No working branch configured".to_string()))?;
        let git_dir = self.repo_path.join(".git");
        let local_ref = format!("refs/heads/{}", branch);
        let oid_str =
            crate::plumbing::read_loose_or_packed_ref(&git_dir, &local_ref).ok_or_else(|| {
                RepoError::State(format!("Working branch '{}' not found locally", branch))
            })?;
        ObjectId::from_hex(&oid_str).map_err(|e| {
            RepoError::InvalidRef(format!("Invalid OID for branch '{}': {}", branch, e))
        })
    }

    /// Roll the working branch ref back to `oid` after a push failure that left
    /// an orphaned local commit behind, so the local branch tip stays consistent
    /// with the remote (no dangling commits). The worktree is left untouched;
    /// the next `checkout_main_branch` reconciles it against the restored tip.
    pub fn reset_working_branch_to_commit(&self, oid: ObjectId) -> Result<()> {
        let branch = self
            .working_branch
            .as_deref()
            .ok_or_else(|| RepoError::State("No working branch configured".to_string()))?;
        let git_dir = self.repo_path.join(".git");
        let odb = crate::plumbing::open_odb(&git_dir);
        let obj = odb.read(&oid).map_err(|e| {
            RepoError::Grit(format!(
                "Cannot reset branch '{}' to {} — object not found in ODB: {}",
                branch, oid, e
            ))
        })?;
        if obj.kind != grit_lib::objects::ObjectKind::Commit {
            return Err(RepoError::Grit(format!(
                "Cannot reset branch '{}' to {} — object is a {} (expected commit)",
                branch, oid, obj.kind
            )));
        }
        let local_ref = format!("refs/heads/{}", branch);
        crate::plumbing::refs::write_direct_ref(&git_dir, &local_ref, &oid)?;
        info!(
            "Reset working branch '{}' back to {} after a failed push",
            branch, oid
        );
        Ok(())
    }

    /// Returns true when HEAD already points to the working branch.
    /// Used to skip the master→working-branch round-trip on same-day re-runs.
    fn is_head_on_working_branch(&self) -> bool {
        let branch = match &self.working_branch {
            Some(b) => b,
            None => return false,
        };
        let git_dir = self.repo_path.join(".git");
        let expected = format!("refs/heads/{branch}");
        match crate::plumbing::symbolic_ref_target(&git_dir, "HEAD") {
            Ok(Some(target)) => target == expected,
            _ => false,
        }
    }

    fn switch_to_tracking_branch(&self) -> Result<()> {
        let git_dir = self.repo_path.join(".git");
        for candidate in &["master", "main"] {
            let local_ref = format!("refs/heads/{}", candidate);
            if crate::plumbing::read_loose_or_packed_ref(&git_dir, &local_ref).is_some() {
                switch_head(&git_dir, candidate)?;
                break;
            }
        }
        Ok(())
    }

    async fn clone_repo(&self) -> Result<()> {
        let max_retries = self.max_retries;

        // Synchronous retry with exponential backoff for clone
        let mut delay = Duration::from_secs(5);
        for attempt in 0..=max_retries {
            let url = self
                .remote_url
                .clone()
                .unwrap_or_else(|| DEFAULT_SIGMA_REPO_URL.to_string());
            let ssh_url = https_to_ssh_url(&url).unwrap_or(url);
            let path = self.repo_path.clone();
            let shallow = self.shallow_clone;
            let sparse = self.sparse_checkout;
            let clone_timeout = Duration::from_secs(self.clone_timeout_secs);

            info!(
                "Cloning Sigma repository from {}... (shallow={}, sparse={})",
                sanitize_url(&ssh_url),
                self.shallow_clone,
                self.sparse_checkout,
            );
            let clone_start = std::time::Instant::now();

            let outcome = tokio::task::spawn_blocking(move || {
                if shallow {
                    git_clone_shallow(&ssh_url, &path, sparse, clone_timeout)
                } else {
                    git_clone(&ssh_url, &path, clone_timeout)
                }
            })
            .await
            .map_err(|e| RepoError::State(format!("Clone task panicked: {}", e)))?;

            match outcome {
                Ok(()) => {
                    info!("Clone completed in {:.2?}", clone_start.elapsed());
                    break;
                }
                Err(e) if attempt < max_retries && is_transient_error(&e) => {
                    warn!(
                        "Clone attempt {} failed (transient): {} — retrying in {:.1}s",
                        attempt + 1,
                        e,
                        delay.as_secs_f32()
                    );
                    delay = std::cmp::min(delay * 2, Duration::from_secs(60));
                    tokio::time::sleep(delay).await;
                }
                Err(e) => return Err(e),
            }
        }

        info!("Sigma repository cloned to {:?}", self.repo_path);
        Ok(())
    }

    /// Filter out paths that must not be staged: any containing a NUL byte or
    /// `..`, each skipped with a warning.
    fn valid_commit_paths(files: &[String]) -> Vec<&str> {
        files
            .iter()
            .filter(|f| {
                if f.contains('\0') || f.contains("..") {
                    warn!("Skipping commit for invalid path: {}", f);
                    false
                } else {
                    true
                }
            })
            .map(String::as_str)
            .collect()
    }

    /// Commit a set of files with a single message (add + commit only, no push).
    ///
    /// Invalid paths (traversal, NUL) are filtered out via `valid_commit_paths`;
    /// when nothing valid remains the commit is skipped with an `info!` log.
    pub fn git_commit_files(&self, files: Vec<String>, message: String) -> Result<()> {
        if self.offline {
            info!("Offline mode — skipping commit of {} file(s)", files.len());
            return Ok(());
        }
        let git_dir = self.repo_path.join(".git");
        let name = self.author.trim();
        let addr = self.email.trim();

        let valid = Self::valid_commit_paths(&files);

        if valid.is_empty() {
            if files.is_empty() {
                info!("No files to commit");
            } else {
                info!("No valid files to commit");
            }
        } else {
            let staged = git_add(&git_dir, &self.repo_path, &valid)?;
            git_commit(
                &git_dir,
                &staged,
                message.as_str(),
                name,
                addr,
                self.signing_key.as_deref(),
            )?;
            info!("Committed {} file(s)", valid.len());
        }

        Ok(())
    }

    /// Commit regression data rule by rule, then push once at the end.
    ///
    /// Each `(rule_id, files)` pair becomes its own commit with a rule-specific
    /// message (`test: add regression data for rule {id}`). Empty/fully-invalid
    /// file lists are skipped (a no-op `git_commit` would bail with
    /// "Nothing to commit"). On a push failure the local branch is rolled back
    /// to its pre-batch tip so an orphaned local commit cannot diverge from the
    /// remote (which would cause `RejectNonFastForward` on the next run); the
    /// generated files stay on disk, and the next start-up removes them with
    /// the other files of batches that were not committed, so the rules are
    /// captured again.
    /// When contrib is disabled, commits stay local and no push is attempted.
    ///
    /// `should_abort` is polled before each rule commit after the first (Ctrl+C
    /// during a large batch must not block shutdown behind a long commit/push
    /// sequence; the first rule still lands). On a stop the rules that were not
    /// committed are returned in [`UploadOutcome::uncommitted`] for the caller
    /// to send again, and the upload still ends the way a complete one does:
    /// the commits that were made are pushed when contrib is enabled. A stop
    /// never leaves a commit unpushed behind an `Ok` return, and a push that
    /// fails rolls the whole batch back like any other failure.
    pub fn upload_rule_batches(
        &self,
        batches: Vec<(Uuid, Vec<String>)>,
        should_abort: &dyn Fn() -> bool,
    ) -> Result<UploadOutcome> {
        if self.offline {
            info!(
                "Offline mode — skipping {} rule commit(s) (data left on disk)",
                batches.len()
            );
            return Ok(UploadOutcome::default());
        }
        let pre_oid = self.working_branch_oid()?;
        let mut committed = 0;
        let mut uncommitted = Vec::new();

        for (index, (rule_id, files)) in batches.iter().enumerate() {
            if files.is_empty() {
                info!("Skipping empty batch for rule {}", rule_id);
                continue;
            }
            if committed > 0 && should_abort() {
                warn!(
                    "Shutdown requested — stopping after {committed}/{} rule commit(s); \
                     the remaining rules are not committed and are sent again by the caller",
                    batches.len()
                );
                uncommitted.extend(
                    batches[index..]
                        .iter()
                        .filter(|(_, files)| !files.is_empty())
                        .cloned(),
                );
                break;
            }
            let message = format!("🧪 test: add regression data for rule {}", rule_id);
            if let Err(e) = self.git_commit_files(files.clone(), message) {
                warn!(
                    "Commit failed for rule {} after {} commit(s): {} — \
                     rolling local branch back to pre-batch tip {}",
                    rule_id, committed, e, pre_oid
                );
                let _ = self.reset_working_branch_to_commit(pre_oid);
                return Err(e);
            }
            committed += 1;
        }

        if committed == 0 {
            info!("Nothing to commit — skipping push");
            return Ok(UploadOutcome {
                pushed: false,
                uncommitted,
            });
        }

        if !self.contrib {
            info!(
                "Contrib disabled — {} commit(s) kept local (no push)",
                committed
            );
            return Ok(UploadOutcome {
                pushed: false,
                uncommitted,
            });
        }

        if let Err(e) = self.push() {
            warn!(
                "Push failed after {} commit(s): {} — rolling local branch back to pre-batch tip {}",
                committed, e, pre_oid
            );
            self.reset_working_branch_to_commit(pre_oid)?;
            return Err(e);
        }

        info!(
            "Pushed {} commit(s) for {} rule(s)",
            committed,
            batches.len()
        );
        Ok(UploadOutcome {
            pushed: true,
            uncommitted,
        })
    }

    /// Push the working branch to the fork remote (falling back to `origin`).
    /// No-op (logged) when contrib is disabled.
    pub fn push(&self) -> Result<()> {
        if self.offline {
            info!("Offline mode — skipping push");
            return Ok(());
        }
        if !self.contrib {
            info!("Contrib disabled — skipping push to remote (local commit only)");
            return Ok(());
        }

        // If shallow clone was used, ensure full history is available before push
        if self.shallow_clone {
            self.ensure_unshallowed()?;
        }

        let branch = self
            .working_branch
            .as_deref()
            .ok_or_else(|| RepoError::State("No working branch configured".to_string()))?;
        let git_dir = self.repo_path.join(".git");

        let head_target =
            crate::plumbing::symbolic_ref_target(&git_dir, "HEAD")?.ok_or_else(|| {
                RepoError::State(format!(
                    "HEAD is detached (not on a branch) — refusing to push branch '{}'",
                    branch
                ))
            })?;
        let expected_ref = format!("refs/heads/{branch}");
        if head_target != expected_ref {
            return Err(RepoError::Grit(format!(
                "HEAD is not on branch '{}' (HEAD → {}). Refusing to push.",
                branch, head_target
            )));
        }

        let remote_url = self.fork_remote_url(&git_dir)?;
        let ssh_url = https_to_ssh_url(&remote_url).unwrap_or(remote_url);

        // Push reuses the fetch deadline: same network path, same budget.
        // Transient failures — including a deadline cancellation surfacing as
        // a "timeout" — retry with exponential backoff, like fetch and pull,
        // so a transient network blip does not roll the whole batch back.
        let max_retries = self.max_retries;
        let mut delay = Duration::from_secs(5);
        for attempt in 0..=max_retries {
            match crate::plumbing::push_branch(
                &git_dir,
                &ssh_url,
                branch,
                Duration::from_secs(self.fetch_timeout_secs),
            ) {
                Ok(()) => return Ok(()),
                Err(e) if attempt < max_retries && is_transient_error(&e) => {
                    warn!(
                        "Push attempt {} failed (transient): {} — retrying in {:.1}s",
                        attempt + 1,
                        e,
                        delay.as_secs_f32()
                    );
                    std::thread::sleep(delay);
                    delay = std::cmp::min(delay * 2, Duration::from_secs(60));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Fetch the full history now when a push will need it (contrib mode on a
    /// shallow clone), so the first push does not unshallow from inside the
    /// capture loop. No-op otherwise, and once the history is complete.
    pub fn unshallow_for_push(&self) -> Result<()> {
        if self.offline || !self.contrib || !self.shallow_clone {
            return Ok(());
        }
        self.ensure_unshallowed()
    }

    /// Ensure repository is unshallowed (fetch full history) if it was cloned shallow.
    fn ensure_unshallowed(&self) -> Result<()> {
        let git_dir = self.repo_path.join(".git");
        if !git_dir.exists() {
            return Ok(());
        }
        // Check if already unshallowed (no .git/shallow file)
        if !git_dir.join("shallow").exists() {
            return Ok(());
        }

        info!("Repository was cloned shallow — fetching full history before push...");
        let max_retries = self.max_retries;
        let mut delay = Duration::from_secs(5);
        for attempt in 0..=max_retries {
            match git_unshallow(&git_dir, Duration::from_secs(self.fetch_timeout_secs)) {
                Ok(()) => return Ok(()),
                Err(e) if attempt < max_retries && is_transient_error(&e) => {
                    warn!(
                        "Unshallow attempt {} failed (transient): {} — retrying in {:.1}s",
                        attempt + 1,
                        e,
                        delay.as_secs_f32()
                    );
                    std::thread::sleep(delay);
                    delay = std::cmp::min(delay * 2, Duration::from_secs(60));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl Default for SigmaRepo {
    fn default() -> Self {
        Self {
            repo_path: PathBuf::from("sigma"),
            remote_url: None,
            working_branch: None,
            author: String::new(),
            email: String::new(),
            fork_url: None,
            signing_key: None,
            offline: false,
            contrib: false,
            shallow_clone: true,
            sparse_checkout: true,
            clone_timeout_secs: 600,
            fetch_timeout_secs: 300,
            max_retries: 3,
        }
    }
}

/// The default branch the clone has locally: `master` or `main`.
fn default_branch_name(git_dir: &Path) -> Option<&'static str> {
    ["master", "main"]
        .into_iter()
        .find(|candidate| local_branch_tip(git_dir, candidate).is_some())
}

/// The commit a local branch points at, or `None` when the branch does not
/// exist locally or its ref does not hold a commit id.
fn local_branch_tip(git_dir: &Path, branch: &str) -> Option<ObjectId> {
    let oid = crate::plumbing::read_loose_or_packed_ref(git_dir, &format!("refs/heads/{branch}"))?;
    ObjectId::from_hex(&oid).ok()
}

fn is_repo_complete(git_dir: &Path) -> bool {
    // A repository is usable when HEAD resolves to a commit object that is
    // readable in the ODB. This covers both real-git clones (packed refs +
    // packs) and grit-lib clones (packs installed under `objects/pack/`),
    // which the previous check wrongly treated as incomplete — deleting and
    // re-cloning the repository on every run.
    let Ok(head) = crate::plumbing::resolve_head(git_dir) else {
        return false;
    };
    crate::plumbing::open_odb(git_dir).read(&head).is_ok()
}

/// The rule ids one commit's tree validly holds regression data for, and the
/// ones whose EVTX it holds broken.
fn branch_rule_ids(
    odb: &grit_lib::objects::odb::Odb,
    commit_oid: ObjectId,
    validate_evtx: &impl Fn(&[u8]) -> bool,
    broken: &mut HashSet<Uuid>,
) -> Result<HashSet<Uuid>> {
    let obj = odb
        .read(&commit_oid)
        .map_err(|e| RepoError::Grit(format!("failed to read commit: {e}")))?;
    let commit = grit_lib::objects::parse_commit(&obj.data)
        .map_err(|e| RepoError::InvalidRef(format!("not a valid commit: {e}")))?;
    let mut valid: HashSet<Uuid> = HashSet::new();
    let tree_obj = odb
        .read(&commit.tree)
        .map_err(|e| RepoError::Grit(format!("failed to read the tree: {e}")))?;
    let entries = grit_lib::objects::parse_tree(&tree_obj.data)
        .map_err(|e| RepoError::InvalidRef(format!("not a valid tree: {e}")))?;
    for entry in entries {
        if entry.mode == 0o040000 && entry.name.as_slice() == b"regression_data" {
            collect_tree_rule_ids(odb, entry.oid, &mut valid, broken, validate_evtx)?;
        }
    }
    Ok(valid)
}

/// Recursively walk a git tree in memory and collect `<uuid>` data filenames
/// under `regression_data/` (the generator's skip markers). Never touches the
/// working tree. `.evtx` blobs are parsed to validate they contain records.
fn collect_tree_rule_ids(
    odb: &grit_lib::objects::odb::Odb,
    tree_oid: ObjectId,
    valid: &mut HashSet<Uuid>,
    broken: &mut HashSet<Uuid>,
    validate_evtx: &impl Fn(&[u8]) -> bool,
) -> Result<()> {
    collect_tree_rule_ids_depth(odb, tree_oid, valid, broken, 0, validate_evtx)
}

const MAX_REGRESSION_TREE_DEPTH: u32 = 32;
/// Maximum EVTX blob size we are willing to parse in memory (64 MiB).
/// Larger blobs are treated as broken so the rule gets re-captured instead of
/// consuming unbounded RAM on a corrupted or synthetic blob.
const MAX_EVTX_BLOB_SIZE: usize = 64 * 1024 * 1024;

fn collect_tree_rule_ids_depth(
    odb: &grit_lib::objects::odb::Odb,
    tree_oid: ObjectId,
    valid: &mut HashSet<Uuid>,
    broken: &mut HashSet<Uuid>,
    depth: u32,
    validate_evtx: &impl Fn(&[u8]) -> bool,
) -> Result<()> {
    if depth > MAX_REGRESSION_TREE_DEPTH {
        warn!("regression_data tree exceeds depth limit at {:?}", tree_oid);
        return Ok(());
    }
    let obj = crate::plumbing::refs::map_grit(odb.read(&tree_oid))?;
    let entries = crate::plumbing::refs::map_grit(grit_lib::objects::parse_tree(&obj.data))?;
    for entry in entries {
        if entry.mode == 0o040000 {
            collect_tree_rule_ids_depth(odb, entry.oid, valid, broken, depth + 1, validate_evtx)?;
        } else if matches!(entry.mode, 0o100644 | 0o100755) {
            let name = String::from_utf8_lossy(&entry.name);
            let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(&name);
            if let Ok(id) = Uuid::parse_str(stem) {
                if name.ends_with(".evtx") {
                    // Empty/undecodable EVTX blob = the empty-export bug: do not
                    // skip the rule so it is re-captured with valid data.
                    match odb.read(&entry.oid) {
                        Ok(blob) if blob.data.len() <= MAX_EVTX_BLOB_SIZE => {
                            if validate_evtx(&blob.data) {
                                valid.insert(id);
                            } else {
                                warn!(
                                    "rule {} excluded from pending skip-set: broken EVTX '{}' (will be re-captured)",
                                    id, name
                                );
                                broken.insert(id);
                            }
                        }
                        Ok(_blob) => {
                            warn!(
                                "rule {} excluded from pending skip-set: EVTX '{}' exceeds {} MiB (will be re-captured)",
                                id,
                                name,
                                MAX_EVTX_BLOB_SIZE / 1024 / 1024
                            );
                            broken.insert(id);
                        }
                        Err(e) => {
                            warn!("failed to read EVTX blob '{}': {}", name, e);
                            broken.insert(id);
                        }
                    }
                } else {
                    valid.insert(id);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
