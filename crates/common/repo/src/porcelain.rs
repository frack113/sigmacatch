// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Porcelain layer — high-level wrappers: clone, pull, push, add, commit.

use crate::{RepoError, Result};
use std::path::Path;
use std::time::{Duration, Instant};
use tracing::{info, warn};

use crate::plumbing::{
    PatchTreeError, add_directory_to_index, add_file_to_index, add_tree_to_index,
    checkout_main_branch, commit_tree, discover_and_fetch, fast_forward_local_branch,
    fetch_options_for_branches, fetch_options_for_shallow_clone, fetch_options_for_unshallow,
    fetch_remote, init_repo, open_odb, patch_tree, read_remote_url_from_config, resolve_head,
    set_head_after_fetch, setup_sparse_checkout, symbolic_ref_target, write_index_for_tree,
};
use crate::transport::https_to_ssh_url;

/// Format a `Duration` for log lines: `512 ms` under a second, `1.23 s` above.
fn fmt_dur(d: std::time::Duration) -> String {
    if d >= std::time::Duration::from_secs(1) {
        format!("{:.2} s", d.as_secs_f64())
    } else {
        format!("{} ms", d.as_millis())
    }
}

/// Branch name (e.g. `master`) that HEAD currently points at, when HEAD is on
/// a symbolic ref. Returns `None` for a detached HEAD.
fn current_branch_name(git_dir: &Path) -> Result<Option<String>> {
    Ok(symbolic_ref_target(git_dir, "HEAD")?
        .and_then(|target| target.strip_prefix("refs/heads/").map(String::from)))
}

/// Clone a repository over SSH (full history).
///
/// `timeout` bounds the fetch phase (`git.clone_timeout_secs`); ref discovery
/// has no deadline (grit-lib 0.5.x `list_refs` takes no cancel token).
pub(crate) fn git_clone(url: &str, dest: &Path, timeout: Duration) -> Result<()> {
    let git_dir = dest.join(".git");
    if git_dir.exists() {
        info!("Repository already exists at {:?}, skipping clone", dest);
        return Ok(());
    }

    info!("Cloning via SSH into {:?}", dest);
    let started = Instant::now();
    init_repo(&git_dir, dest, url)?;
    let (count, default_branch) = match discover_and_fetch(
        &git_dir,
        url,
        |branch| {
            info!("Remote default branch: {branch}");
            fetch_options_for_branches(&[branch])
        },
        timeout,
    ) {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&git_dir);
            return Err(e);
        }
    };
    if count == 0 {
        let _ = std::fs::remove_dir_all(&git_dir);
        return Err(RepoError::State(
            "No refs fetched from remote via SSH — empty or unreachable repository".to_string(),
        ));
    }
    info!("Fetch done in {}", fmt_dur(started.elapsed()));

    set_head_after_fetch(&git_dir, Some(default_branch.as_str()));

    checkout_main_branch(&git_dir, dest)?;
    info!("Checkout done in {}", fmt_dur(started.elapsed()));

    crate::plumbing::pack_loose_objects(&git_dir)?;

    info!("Clone finished in {}", fmt_dur(started.elapsed()));
    Ok(())
}

/// Clone a repository using SSH transport with shallow clone and optional sparse checkout.
///
/// `timeout` bounds the fetch phase (`git.clone_timeout_secs`); ref discovery
/// has no deadline (grit-lib 0.5.x `list_refs` takes no cancel token).
pub(crate) fn git_clone_shallow(
    url: &str,
    dest: &Path,
    sparse_checkout: bool,
    timeout: Duration,
) -> Result<()> {
    let git_dir = dest.join(".git");
    if git_dir.exists() {
        info!("Repository already exists at {:?}, skipping clone", dest);
        return Ok(());
    }

    info!(
        "Cloning via SSH into {:?} (shallow, sparse={})",
        dest, sparse_checkout
    );
    let started = Instant::now();
    init_repo(&git_dir, dest, url)?;

    // Configure sparse checkout before fetch if requested
    if sparse_checkout {
        setup_sparse_checkout(&git_dir)?;
    }

    let (count, default_branch) = match discover_and_fetch(
        &git_dir,
        url,
        |branch| {
            info!("Remote default branch: {branch}");
            fetch_options_for_shallow_clone(&[branch])
        },
        timeout,
    ) {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&git_dir);
            return Err(e);
        }
    };
    if count == 0 {
        let _ = std::fs::remove_dir_all(&git_dir);
        return Err(RepoError::State(
            "No refs fetched from remote via SSH — empty or unreachable repository".to_string(),
        ));
    }
    info!("Fetch done in {}", fmt_dur(started.elapsed()));

    set_head_after_fetch(&git_dir, Some(default_branch.as_str()));

    checkout_main_branch(&git_dir, dest)?;
    info!("Checkout done in {}", fmt_dur(started.elapsed()));

    crate::plumbing::pack_loose_objects(&git_dir)?;

    info!("Clone finished in {}", fmt_dur(started.elapsed()));
    Ok(())
}

/// Unshallow a shallow repository over SSH (fetch full history).
/// Used before push when repo was cloned with shallow_clone=true.
///
/// `timeout` bounds the fetch phase (`git.fetch_timeout_secs`).
pub(crate) fn git_unshallow(git_dir: &Path, timeout: Duration) -> Result<()> {
    let remote_url = read_remote_url_from_config(git_dir, "origin")?;
    let ssh_url = https_to_ssh_url(&remote_url).unwrap_or(remote_url);
    let branch = current_branch_name(git_dir)?
        .ok_or_else(|| RepoError::State("Cannot unshallow — HEAD is detached".to_string()))?;
    let opts = fetch_options_for_unshallow(&[branch.as_str()]);

    fetch_remote(git_dir, &ssh_url, &opts, timeout)?;
    crate::plumbing::pack_loose_objects(git_dir)?;

    let work_tree = git_dir
        .parent()
        .ok_or_else(|| RepoError::State("Cannot determine worktree from git_dir".to_string()))?;
    checkout_main_branch(git_dir, work_tree)?;

    Ok(())
}

/// Fetch one branch of origin over SSH and fast-forward the local branch of
/// the same name, whether or not HEAD is on it: the default branch, after
/// `switch_to_tracking_branch` or when HEAD stays on the working branch — a
/// narrow refspec, never the wildcard `+refs/heads/*`. The branch under HEAD
/// is never requested from origin: the working branch lives on the fork or
/// nowhere, and a fetch whose refspec names a branch the remote does not
/// have fails as a whole.
///
/// `timeout` bounds the fetch phase (`git.fetch_timeout_secs`).
pub(crate) fn git_pull(git_dir: &Path, timeout: Duration, branch: &str) -> Result<()> {
    let remote_url = read_remote_url_from_config(git_dir, "origin")?;
    let ssh_url = https_to_ssh_url(&remote_url).unwrap_or(remote_url);
    let opts = fetch_options_for_branches(&[branch]);

    fetch_remote(git_dir, &ssh_url, &opts, timeout)?;
    fast_forward_local_branch(git_dir, branch)?;

    crate::plumbing::pack_loose_objects(git_dir)?;

    // Re-checkout worktree to reflect any changes from fast-forward
    let work_tree = git_dir
        .parent()
        .ok_or_else(|| RepoError::State("Cannot determine worktree from git_dir".to_string()))?;
    checkout_main_branch(git_dir, work_tree)?;
    Ok(())
}

/// Stage files under `paths` (relative to `work_tree`): their blobs are
/// written and the entries returned, for [`git_commit`]. `.git/index` is left
/// alone until the commit exists.
pub(crate) fn git_add(
    git_dir: &Path,
    work_tree: &Path,
    paths: &[&str],
) -> Result<grit_lib::index::Index> {
    let mut index = grit_lib::index::Index::new();
    for path in paths {
        let full_path = work_tree.join(path);
        if !full_path.exists() {
            warn!("Path does not exist, skipping: {:?}", full_path);
            continue;
        }
        if full_path.is_dir() {
            add_directory_to_index(git_dir, &full_path, work_tree, &mut index)?;
        } else if full_path.is_file() {
            add_file_to_index(git_dir, &full_path, work_tree, &mut index)?;
        }
    }
    Ok(index)
}

/// Commit the `staged` entries on top of HEAD's tree, then rewrite
/// `.git/index` to the new tree so the clone's index matches its HEAD.
pub(crate) fn git_commit(
    git_dir: &Path,
    staged_index: &grit_lib::index::Index,
    msg: &str,
    author: &str,
    email: &str,
    signing_key: Option<&Path>,
) -> Result<()> {
    let odb = open_odb(git_dir);

    let parent_oid = resolve_head(git_dir)?;
    let parent_obj = odb
        .read(&parent_oid)
        .map_err(|e| RepoError::Grit(format!("Failed to read HEAD commit: {}", e)))?;
    let parent_commit = grit_lib::objects::parse_commit(&parent_obj.data)
        .map_err(|e| RepoError::Grit(format!("Failed to parse HEAD commit: {}", e)))?;

    // Patch only the trees along the staged paths. A path that collides with
    // an entry of the other kind falls back to the full-index merge below:
    // the HEAD tree at stage 0, overlaid with the staged entries by
    // `add_or_replace` so staged blob content wins. There is no staged-paths
    // filtering in the fallback — that was the site of a prior tree-amputation
    // bug (inverted condition).
    let mut staged_sorted: Vec<&grit_lib::index::IndexEntry> = staged_index
        .entries()
        .iter()
        .filter(|entry| entry.stage() == 0 && !entry.intent_to_add())
        .collect();
    staged_sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let tree_oid = match patch_tree(&odb, Some(parent_commit.tree), &staged_sorted, 0) {
        Ok(oid) => oid,
        Err(PatchTreeError::Repo(e)) => return Err(e),
        Err(PatchTreeError::Unsupported) => {
            let mut merged_index = grit_lib::index::Index::new();
            add_tree_to_index(&odb, parent_commit.tree, "", &mut merged_index)?;
            for entry in staged_index.entries() {
                merged_index.add_or_replace(grit_lib::index::IndexEntry { ..entry.clone() });
            }
            grit_lib::index::write_tree::write_tree_from_index(&odb, &merged_index, "")
                .map_err(|e| RepoError::Grit(format!("Failed to write tree: {}", e)))?
        }
    };

    // Nothing changed relative to HEAD — skip creating an empty commit.
    if tree_oid == parent_commit.tree {
        return Err(RepoError::Grit(
            "Nothing to commit — the staged changes match the current HEAD tree".to_string(),
        ));
    }

    commit_tree(git_dir, &odb, tree_oid, msg, author, email, signing_key)?;
    write_index_for_tree(git_dir, &odb, tree_oid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plumbing::init::init_repo;
    use grit_lib::objects::{CommitData, ObjectKind};

    /// Minimal repo: one commit on `main`, HEAD symbolic, origin in config.
    fn setup_repo(tmp: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf, String) {
        let git_dir = tmp.join(".git");
        init_repo(&git_dir, tmp, "https://example.com/sigma.git").unwrap();

        let commit = CommitData {
            tree: grit_lib::objects::ObjectId::from_hex("4b825dc642cb6eb9a060e54bf8d69288fbee4904")
                .unwrap(),
            parents: Vec::new(),
            author: "test <t@example.com> 0 +0000".to_string(),
            committer: "test <t@example.com> 0 +0000".to_string(),
            message: "initial\n".to_string(),
            encoding: None,
            author_raw: Vec::new(),
            committer_raw: Vec::new(),
            raw_message: None,
            extra_headers: Vec::new(),
        };
        let odb = open_odb(&git_dir);
        let raw = grit_lib::objects::serialize_commit(&commit);
        let commit_oid = odb.write(ObjectKind::Commit, &raw).unwrap();
        std::fs::create_dir_all(git_dir.join("refs/heads")).unwrap();
        std::fs::write(git_dir.join("refs/heads/main"), format!("{commit_oid}\n")).unwrap();
        std::fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();

        (git_dir, tmp.to_path_buf(), commit_oid.to_string())
    }

    #[test]
    fn current_branch_name_symbolic_and_detached() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, _, oid) = setup_repo(tmp.path());

        assert_eq!(
            current_branch_name(&git_dir).unwrap().as_deref(),
            Some("main")
        );

        std::fs::write(git_dir.join("HEAD"), format!("{oid}\n")).unwrap();
        assert_eq!(current_branch_name(&git_dir).unwrap(), None);
    }

    #[test]
    fn git_pull_without_origin_is_actionable_error() {
        let tmp = tempfile::tempdir().unwrap();
        let git_dir = tmp.path().join(".git");
        // HEAD only — no config, hence no origin remote.
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();

        let err = git_pull(&git_dir, Duration::from_secs(300), "main")
            .unwrap_err()
            .to_string();
        assert!(err.contains("origin"), "unexpected error: {err}");
    }

    /// The pull fetches the branch it is named and fast-forwards the local
    /// branch of that name, wherever HEAD points: the default branch is
    /// pulled by name, also when HEAD stays on the working branch. A
    /// `file://` remote stands in for origin, so the fetch is real.
    #[test]
    fn git_pull_fast_forwards_the_named_branch_wherever_head_points() {
        let tmp = tempfile::tempdir().unwrap();
        let remote = tmp.path().join("remote.git");
        let remote_url = format!("file://{}", remote.display());
        init_repo(&remote, tmp.path(), &remote_url).unwrap();
        let (git_dir, _, oid) = setup_repo(tmp.path());
        // HEAD detached: the pull does not depend on it.
        std::fs::write(git_dir.join("HEAD"), format!("{oid}\n")).unwrap();
        std::fs::write(
            git_dir.join("config"),
            format!("[remote \"origin\"]\n\turl = {remote_url}\n"),
        )
        .unwrap();

        // The remote gains a commit on top of the local one.
        let local_odb = open_odb(&git_dir);
        let local = grit_lib::objects::ObjectId::from_hex(&oid).unwrap();
        let odb = open_odb(&remote);
        odb.write(
            grit_lib::objects::ObjectKind::Commit,
            &local_odb.read(&local).unwrap().data,
        )
        .unwrap();
        let rule = tmp.path().join("a.yml");
        std::fs::write(&rule, "a\n").unwrap();
        let mut index = grit_lib::index::Index::new();
        add_file_to_index(&remote, &rule, tmp.path(), &mut index).unwrap();
        let tree = grit_lib::index::write_tree::write_tree_from_index(&odb, &index, "").unwrap();
        let remote_tip =
            crate::plumbing::write_commit(&odb, tree, &[local], "remote\n", "t", "t@e", None)
                .unwrap();
        std::fs::create_dir_all(remote.join("refs/heads")).unwrap();
        std::fs::write(remote.join("refs/heads/main"), format!("{remote_tip}\n")).unwrap();

        git_pull(&git_dir, Duration::from_secs(30), "main").unwrap();

        let expected = remote_tip.to_string();
        assert_eq!(
            crate::plumbing::read_loose_or_packed_ref(&git_dir, "refs/heads/main").as_deref(),
            Some(expected.as_str()),
            "the local default branch follows the remote"
        );
        assert_eq!(
            crate::plumbing::resolve_head(&git_dir).unwrap(),
            grit_lib::objects::ObjectId::from_hex(&oid).unwrap(),
            "a detached HEAD is left alone"
        );
    }

    /// A pre-existing `.git` short-circuits the SSH clone without touching ssh.
    #[test]
    fn git_clone_skips_when_git_dir_exists() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join(".git")).unwrap();

        git_clone(
            "git@github.com:u/r.git",
            tmp.path(),
            Duration::from_secs(600),
        )
        .unwrap();
    }

    /// A failed fetch must remove the half-initialized `.git`: otherwise the
    /// next run short-circuits on "Repository already exists" and works on a
    /// repository with no refs. Shallow is the default path, so pin it there.
    #[test]
    fn git_clone_shallow_removes_git_dir_when_fetch_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("sigma");

        // A local git daemon port that nothing listens on: refused at once,
        // without spawning ssh or reading the user's ssh config.
        let result = git_clone_shallow(
            "git://127.0.0.1:1/u/r.git",
            &dest,
            true,
            Duration::from_secs(600),
        );

        let err = result.unwrap_err().to_string();
        assert!(!err.is_empty(), "a failed fetch must surface an error");
        assert!(
            !dest.join(".git").exists(),
            "half-initialized .git must be removed after a failed fetch"
        );
    }

    /// Run real git in `dir` and return its stdout.
    fn git(dir: &std::path::Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git must be available");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn add_and_commit(git_dir: &std::path::Path, work_tree: &std::path::Path, file: &str) {
        let path = work_tree.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, format!("{file}\n")).unwrap();
        let staged = git_add(git_dir, work_tree, &[file]).unwrap();
        git_commit(git_dir, &staged, "m", "a", "e@example.com", None).unwrap();
    }

    #[test]
    fn git_add_skips_a_missing_path_and_leaves_the_index_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, work_tree, _) = setup_repo(tmp.path());

        let staged = git_add(&git_dir, &work_tree, &["does-not-exist.txt"]).unwrap();
        assert!(staged.entries().is_empty());
        assert!(!git_dir.join("index").exists());
    }

    /// Issue #226: after each commit the index lists the whole new tree, so
    /// git sees a clean clone instead of every other file staged for
    /// deletion.
    #[test]
    fn git_commit_leaves_an_index_matching_the_new_head() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, work_tree, _) = setup_repo(tmp.path());

        add_and_commit(&git_dir, &work_tree, "regression_data/a/info.yml");
        add_and_commit(&git_dir, &work_tree, "regression_data/b/info.yml");

        assert_eq!(
            git(&work_tree, &["ls-files"]),
            "regression_data/a/info.yml\nregression_data/b/info.yml\n"
        );
        assert_eq!(git(&work_tree, &["status", "--porcelain"]), "");
    }

    #[test]
    fn git_commit_with_nothing_new_keeps_the_index() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, work_tree, _) = setup_repo(tmp.path());
        add_and_commit(&git_dir, &work_tree, "a.txt");
        std::fs::write(work_tree.join("b.txt"), "b\n").unwrap();
        add_and_commit(&git_dir, &work_tree, "b.txt");

        let staged = git_add(&git_dir, &work_tree, &["b.txt"]).unwrap();
        let err = git_commit(&git_dir, &staged, "m", "a", "e@example.com", None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Nothing to commit"), "unexpected error: {err}");
        assert_eq!(git(&work_tree, &["ls-files"]), "a.txt\nb.txt\n");
    }
}
