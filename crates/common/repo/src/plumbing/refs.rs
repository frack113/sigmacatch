// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Reference and HEAD management: resolution, HEAD switching, remote tracking,
//! and fast-forward updates — all delegated to `grit_lib::refs` (loose/packed/
//! reftable, atomic lock writes, reflogs).

use crate::{RepoError, Result};
use grit_lib::objects::ObjectId;
use grit_lib::refs::store::{
    Expected, FilesRefStore, RawRef, RefName, RefNameRef, RefStore, RefUpdate, RefUpdateFlags,
};
use grit_lib::refs::{self, RawRefLookup};
use grit_lib::repo::Repository;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;
use tracing::{info, warn};

/// Bridge grit-lib's `error::Error` into [`RepoError`] (no blanket `From` exists).
pub(crate) fn map_grit<T, E: std::fmt::Display>(r: std::result::Result<T, E>) -> Result<T> {
    r.map_err(|e| RepoError::Grit(e.to_string()))
}

fn open_store(git_dir: &Path) -> Result<Arc<dyn RefStore>> {
    let store = map_grit(FilesRefStore::from_git_dir(git_dir))?;
    Ok(Arc::new(store))
}

/// Resolve a ref name (or `"HEAD"`) to its object id, following symbolic refs.
pub(crate) fn resolve_head(git_dir: &Path) -> Result<ObjectId> {
    let store = open_store(git_dir)?;
    map_grit(store.resolve(RefNameRef::from_trusted("HEAD")))
}

/// List every remote tracking ref under `refs/remotes/origin/sigmacatch/`
/// (loose + packed, deduplicated, sorted) — the pending-PR branches on the fork.
pub(crate) fn list_sigmacatch_remote_refs(git_dir: &Path) -> Result<Vec<(String, ObjectId)>> {
    let store = open_store(git_dir)?;
    let mut out = Vec::new();
    map_grit(
        store.for_each_ref("refs/remotes/origin/sigmacatch/", &mut |entry| {
            let oid = match &entry.value {
                RawRef::Direct(oid) => *oid,
                RawRef::Symbolic(target) => match store.resolve(RefNameRef::from_trusted(target)) {
                    Ok(oid) => oid,
                    Err(_) => return ControlFlow::Continue(()),
                },
            };
            out.push((entry.name.as_str().to_string(), oid));
            ControlFlow::Continue(())
        }),
    )?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Resolve a ref name to its oid, returning `None` when absent (packed or loose).
/// Mirrors grit-lib's `resolve_ref` but as an `Option` for callers that treat a
/// missing ref as a valid "first run" case.
pub fn read_loose_or_packed_ref(git_dir: &Path, ref_name: &str) -> Option<String> {
    let store = FilesRefStore::from_git_dir(git_dir).ok()?;
    store
        .resolve(RefNameRef::from_trusted(ref_name))
        .ok()
        .map(|oid| oid.to_string())
}

/// Read a symbolic ref's target (e.g. HEAD -> "refs/heads/main"), or `None` for a
/// direct/detached ref.
pub(crate) fn symbolic_ref_target(git_dir: &Path, refname: &str) -> Result<Option<String>> {
    let store = open_store(git_dir)?;
    match map_grit(store.read_raw(RefNameRef::from_trusted(refname)))? {
        Some(RawRef::Symbolic(target)) => Ok(Some(target)),
        _ => Ok(None),
    }
}

/// Read raw ref existence (replaces `grit_lib::refs::read_raw_ref` removed in 0.5.31).
pub(crate) fn read_raw_ref_lookup(git_dir: &Path, refname: &str) -> Result<RawRefLookup> {
    let store = open_store(git_dir)?;
    match map_grit(store.read_raw(RefNameRef::from_trusted(refname)))? {
        Some(_) => Ok(RawRefLookup::Exists),
        None => Ok(RawRefLookup::NotFound),
    }
}

/// Write a direct ref to `oid`.
pub(crate) fn write_direct_ref(git_dir: &Path, refname: &str, oid: &ObjectId) -> Result<()> {
    let store = open_store(git_dir)?;
    map_grit(refs::update_direct_ref_on_store(
        &*store, git_dir, refname, oid,
    ))
}

/// Write a symbolic ref (e.g. HEAD -> `refs/heads/main`).
pub(crate) fn write_symbolic_ref(git_dir: &Path, refname: &str, target: &str) -> Result<()> {
    let store = open_store(git_dir)?;
    let update = RefUpdate {
        name: RefName::from_trusted(refname.to_owned()),
        new_value: Some(RawRef::Symbolic(target.to_owned())),
        expected: Expected::Any,
        reflog: None,
        flags: RefUpdateFlags::default(),
    };
    map_grit(refs::commit_ref_update_on_store(&*store, update))
}

/// Parse remote URL from `.git/config` for a given remote name.
pub(crate) fn read_remote_url_from_config(git_dir: &Path, remote: &str) -> Result<String> {
    let config_path = git_dir.join("config");
    let content = std::fs::read_to_string(&config_path).map_err(|e| {
        RepoError::State(format!(
            "cannot read git config at {} (expected remote '{}'): {e}",
            config_path.display(),
            remote
        ))
    })?;
    let target = format!("[remote \"{}\"]", remote);
    let mut in_remote = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_remote = trimmed == target;
        } else if in_remote && let Some(url) = trimmed.strip_prefix("url = ") {
            return Ok(crate::plumbing::init::git_config_unescape(url));
        }
    }
    Err(RepoError::Grit(format!(
        "Remote '{}' not found in git config at {:?}",
        remote, config_path
    )))
}

/// Configure HEAD and create the local tracking ref after a fetch.
/// Resolves the default branch from `refs/remotes/origin/<branch>`; when no
/// branch name is given, falls back to `main` then `master`.
pub(crate) fn set_head_after_fetch(git_dir: &Path, default_branch: Option<&str>) {
    let candidates: Vec<String> = default_branch
        .map(|b| vec![b.to_string()])
        .unwrap_or_else(|| vec!["main".to_string(), "master".to_string()]);

    let head_file = git_dir.join("HEAD");
    for branch in &candidates {
        let remote_ref = format!("refs/remotes/origin/{}", branch);
        if let Some(oid_str) = read_loose_or_packed_ref(git_dir, &remote_ref) {
            let local_ref = format!("refs/heads/{}", branch);
            if let Err(e) = write_symbolic_ref(git_dir, "HEAD", &local_ref) {
                warn!("Failed to set HEAD symbolic ref: {}", e);
                return;
            }
            let oid = match ObjectId::from_hex(&oid_str) {
                Ok(o) => o,
                Err(e) => {
                    warn!("Invalid OID for '{}': {}", remote_ref, e);
                    return;
                }
            };
            let _ = write_direct_ref(git_dir, &local_ref, &oid);
            info!(
                "HEAD set to {} (→ {})",
                local_ref,
                &oid_str[..12.min(oid_str.len())]
            );
            return;
        }
    }
    if !head_file.exists() {
        warn!("No default branch found — HEAD not set");
    }
}

/// Where a local branch tip stands relative to its remote tracking ref.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Divergence {
    /// Both point at the same commit.
    Equal,
    /// The local branch holds commits the remote does not have: commits that
    /// were never pushed, or that stay local (contrib disabled).
    LocalAhead,
    /// The remote moved on and the local branch is one of its ancestors: a
    /// fast-forward is possible.
    LocalBehind,
    /// Neither history contains the other.
    Diverged,
}

/// Compare the tips of a local branch and of a ref it tracks.
///
/// The answer decides whether replacing the local branch with the remote ref
/// would drop a commit (issue #317: a commit the fork never received). The
/// histories are walked through grit-lib; a parent missing from the object
/// store ends its line of history, so two tips that cannot be connected are
/// `Diverged`.
pub(crate) fn compare_tips(
    git_dir: &Path,
    local: ObjectId,
    remote: ObjectId,
) -> Result<Divergence> {
    if local == remote {
        return Ok(Divergence::Equal);
    }
    let repo = map_grit(Repository::open(git_dir, &crate::plumbing::repo_options()))?;
    let walk = repo.revwalk();
    if map_grit(walk.is_ancestor(remote, local))? {
        return Ok(Divergence::LocalAhead);
    }
    if map_grit(walk.is_ancestor(local, remote))? {
        return Ok(Divergence::LocalBehind);
    }
    Ok(Divergence::Diverged)
}

/// After a fetch, fast-forward the local branch `local_branch` to its remote
/// tracking ref (`refs/remotes/origin/<local_branch>`), whether or not HEAD
/// is on it.
///
/// The local ref moves only when the remote ref is one of its descendants or
/// the same commit. A local branch ahead of the remote keeps its commits (they
/// were never pushed, or stay local), and a branch that diverged is left
/// alone with a warning: replacing either would drop commits.
pub(crate) fn fast_forward_local_branch(git_dir: &Path, remote_branch: &str) -> Result<()> {
    let remote_ref = format!("refs/remotes/origin/{}", remote_branch);
    let Some(remote_oid) = read_loose_or_packed_ref(git_dir, &remote_ref) else {
        warn!(
            "Remote tracking ref '{}' not found — cannot fast-forward",
            remote_ref
        );
        return Ok(());
    };
    let local_ref = format!("refs/heads/{}", remote_branch);
    let remote_oid = ObjectId::from_hex(&remote_oid)
        .map_err(|e| RepoError::InvalidRef(format!("Invalid OID for '{}': {}", remote_ref, e)))?;
    let local_oid = read_loose_or_packed_ref(git_dir, &local_ref);
    let local_oid = local_oid
        .as_deref()
        .and_then(|oid| match ObjectId::from_hex(oid) {
            Ok(oid) => Some(oid),
            Err(e) => {
                warn!(
                    "Invalid OID for local ref '{}' ({}) — it is replaced with the remote ref",
                    local_ref, e
                );
                None
            }
        });
    if let Some(local_oid) = local_oid {
        match compare_tips(git_dir, local_oid, remote_oid)? {
            Divergence::Equal => return Ok(()),
            Divergence::LocalAhead => {
                info!(
                    "Branch '{}' has commits its remote tracking ref does not have (tip {}) — \
                     kept",
                    remote_branch, local_oid
                );
                return Ok(());
            }
            Divergence::Diverged => {
                warn!(
                    "Branch '{}' and its remote tracking ref '{}' have diverged — the local \
                     branch is kept (tip {}). To take the remote version: \
                     git reset --hard {}",
                    remote_branch, remote_ref, local_oid, remote_ref
                );
                return Ok(());
            }
            Divergence::LocalBehind => {}
        }
    }
    write_direct_ref(git_dir, &local_ref, &remote_oid)?;
    info!("Fast-forwarded '{}' to {}", remote_branch, remote_oid);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plumbing::init::init_repo;
    use grit_lib::objects::{CommitData, ObjectKind};

    /// Minimal repo: one commit on `main`, HEAD symbolic.
    /// Returns `(git_dir, work_dir, head_oid)`.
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
        let odb = crate::plumbing::checkout::open_odb(&git_dir);
        let raw = grit_lib::objects::serialize_commit(&commit);
        let commit_oid = odb.write(ObjectKind::Commit, &raw).unwrap();
        std::fs::create_dir_all(git_dir.join("refs/heads")).unwrap();
        std::fs::write(git_dir.join("refs/heads/main"), format!("{commit_oid}\n")).unwrap();
        std::fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();

        (git_dir, tmp.to_path_buf(), commit_oid.to_string())
    }

    /// Write an extra commit into the repo and return its oid as a hex string.
    fn write_commit(git_dir: &std::path::Path, message: &str) -> String {
        let commit = CommitData {
            tree: grit_lib::objects::ObjectId::from_hex("4b825dc642cb6eb9a060e54bf8d69288fbee4904")
                .unwrap(),
            parents: Vec::new(),
            author: "test <t@example.com> 0 +0000".to_string(),
            committer: "test <t@example.com> 0 +0000".to_string(),
            message: message.to_string(),
            encoding: None,
            author_raw: Vec::new(),
            committer_raw: Vec::new(),
            raw_message: None,
            extra_headers: Vec::new(),
        };
        let odb = crate::plumbing::checkout::open_odb(git_dir);
        let raw = grit_lib::objects::serialize_commit(&commit);
        odb.write(ObjectKind::Commit, &raw).unwrap().to_string()
    }

    /// Write a child of `parent` into the repo and return its oid as a hex
    /// string: the commit a remote branch gains.
    fn write_child_commit(git_dir: &std::path::Path, parent: &str, message: &str) -> String {
        let commit = CommitData {
            tree: grit_lib::objects::ObjectId::from_hex("4b825dc642cb6eb9a060e54bf8d69288fbee4904")
                .unwrap(),
            parents: vec![grit_lib::objects::ObjectId::from_hex(parent).unwrap()],
            author: "test <t@example.com> 0 +0000".to_string(),
            committer: "test <t@example.com> 0 +0000".to_string(),
            message: message.to_string(),
            encoding: None,
            author_raw: Vec::new(),
            committer_raw: Vec::new(),
            raw_message: None,
            extra_headers: Vec::new(),
        };
        let odb = crate::plumbing::checkout::open_odb(git_dir);
        let raw = grit_lib::objects::serialize_commit(&commit);
        odb.write(ObjectKind::Commit, &raw).unwrap().to_string()
    }

    fn write_loose_ref(git_dir: &std::path::Path, name: &str, oid: &str) {
        let path = git_dir.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, format!("{oid}\n")).unwrap();
    }

    #[test]
    fn missing_config_yields_actionable_error() {
        let tmp = tempfile::tempdir().unwrap();
        let git_dir = tmp.path().join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();

        let err = read_remote_url_from_config(&git_dir, "origin")
            .unwrap_err()
            .to_string()
            .to_lowercase();
        assert!(err.contains("git config"), "unexpected error: {err}");
        assert!(err.contains("origin"), "unexpected error: {err}");
    }

    #[test]
    fn read_remote_url_picks_up_origin() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, _, _) = setup_repo(tmp.path());
        assert_eq!(
            read_remote_url_from_config(&git_dir, "origin").unwrap(),
            "https://example.com/sigma.git"
        );
        let err = read_remote_url_from_config(&git_dir, "upstream")
            .unwrap_err()
            .to_string();
        assert!(err.contains("upstream"), "unexpected error: {err}");
    }

    /// Windows paths carry backslashes, so `init_repo` writes the remote URL
    /// quoted and escaped (`git_config_escape`). The reader must hand back the
    /// plain URL — grit-lib rejects the quoted form with
    /// "unsupported remote URL scheme".
    #[test]
    fn read_remote_url_unquotes_escaped_windows_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let git_dir = tmp.path().join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();
        let url = format!("file://{}", r"C:\Users\runner\AppData\Local\Temp\sigma");
        std::fs::write(
            git_dir.join("config"),
            format!(
                "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = {}\n",
                crate::plumbing::init::git_config_escape(&url)
            ),
        )
        .unwrap();

        let read = read_remote_url_from_config(&git_dir, "origin").unwrap();
        assert_eq!(read, url);
        // The unquoted form is what grit-lib accepts.
        grit_lib::remote::Remote::from_url(&read).unwrap();
    }

    #[test]
    fn read_loose_or_packed_ref_returns_none_when_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, _, oid) = setup_repo(tmp.path());
        assert_eq!(
            read_loose_or_packed_ref(&git_dir, "refs/heads/main").as_deref(),
            Some(oid.as_str())
        );
        assert_eq!(read_loose_or_packed_ref(&git_dir, "refs/heads/other"), None);
    }

    #[test]
    fn symbolic_ref_target_symbolic_and_detached() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, _, oid) = setup_repo(tmp.path());
        assert_eq!(
            symbolic_ref_target(&git_dir, "HEAD").unwrap().as_deref(),
            Some("refs/heads/main")
        );
        std::fs::write(git_dir.join("HEAD"), format!("{oid}\n")).unwrap();
        assert_eq!(symbolic_ref_target(&git_dir, "HEAD").unwrap(), None);
    }

    #[test]
    fn set_head_after_fetch_picks_main_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, _, _) = setup_repo(tmp.path());
        let remote_oid = write_commit(&git_dir, "second\n");
        write_loose_ref(&git_dir, "refs/remotes/origin/main", &remote_oid);

        set_head_after_fetch(&git_dir, None);

        assert_eq!(
            symbolic_ref_target(&git_dir, "HEAD").unwrap().as_deref(),
            Some("refs/heads/main")
        );
        assert_eq!(
            read_loose_or_packed_ref(&git_dir, "refs/heads/main").as_deref(),
            Some(remote_oid.as_str())
        );
    }

    #[test]
    fn set_head_after_fetch_falls_back_to_master() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, _, _) = setup_repo(tmp.path());
        let remote_oid = write_commit(&git_dir, "second\n");
        write_loose_ref(&git_dir, "refs/remotes/origin/master", &remote_oid);

        set_head_after_fetch(&git_dir, None);

        assert_eq!(
            symbolic_ref_target(&git_dir, "HEAD").unwrap().as_deref(),
            Some("refs/heads/master")
        );
    }

    #[test]
    fn set_head_after_fetch_explicit_branch_ignores_other_candidates() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, _, oid) = setup_repo(tmp.path());
        write_loose_ref(
            &git_dir,
            "refs/remotes/origin/master",
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
        );

        set_head_after_fetch(&git_dir, Some("main"));

        assert_eq!(
            symbolic_ref_target(&git_dir, "HEAD").unwrap().as_deref(),
            Some("refs/heads/main")
        );
        assert_eq!(
            read_loose_or_packed_ref(&git_dir, "refs/heads/main").as_deref(),
            Some(oid.as_str())
        );
    }

    #[test]
    fn fast_forward_local_branch_moves_the_branch_to_its_remote_ref() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, _, old_oid) = setup_repo(tmp.path());
        let remote_oid = write_child_commit(&git_dir, &old_oid, "second\n");
        assert_ne!(old_oid, remote_oid);
        write_loose_ref(&git_dir, "refs/remotes/origin/main", &remote_oid);

        fast_forward_local_branch(&git_dir, "main").unwrap();

        assert_eq!(
            read_loose_or_packed_ref(&git_dir, "refs/heads/main").as_deref(),
            Some(remote_oid.as_str())
        );
    }

    /// Issue #317: a local commit the remote never received survives the pull
    /// of the next start; the local branch is not reset on the remote ref.
    #[test]
    fn fast_forward_local_branch_keeps_a_local_branch_ahead() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, _, remote_oid) = setup_repo(tmp.path());
        let unpushed = write_child_commit(&git_dir, &remote_oid, "never pushed\n");
        write_loose_ref(&git_dir, "refs/heads/main", &unpushed);
        write_loose_ref(&git_dir, "refs/remotes/origin/main", &remote_oid);

        fast_forward_local_branch(&git_dir, "main").unwrap();

        assert_eq!(
            read_loose_or_packed_ref(&git_dir, "refs/heads/main").as_deref(),
            Some(unpushed.as_str()),
            "a local branch ahead of its remote ref must keep its commits"
        );
    }

    /// Two histories that do not contain each other are reported as diverged:
    /// neither ref may be replaced by the other.
    #[test]
    fn compare_tips_reports_diverged_histories() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, _, local_oid) = setup_repo(tmp.path());
        let unrelated = write_commit(&git_dir, "unrelated\n");
        let local = ObjectId::from_hex(&local_oid).unwrap();
        let remote = ObjectId::from_hex(&unrelated).unwrap();

        assert_eq!(
            compare_tips(&git_dir, local, local).unwrap(),
            Divergence::Equal
        );
        assert_eq!(
            compare_tips(&git_dir, local, remote).unwrap(),
            Divergence::Diverged
        );
        let child =
            ObjectId::from_hex(&write_child_commit(&git_dir, &local_oid, "child\n")).unwrap();
        assert_eq!(
            compare_tips(&git_dir, child, local).unwrap(),
            Divergence::LocalAhead
        );
        assert_eq!(
            compare_tips(&git_dir, local, child).unwrap(),
            Divergence::LocalBehind
        );
    }

    #[test]
    fn fast_forward_local_branch_without_tracking_ref_is_noop() {
        let tmp = tempfile::tempdir().unwrap();
        let (git_dir, _, oid) = setup_repo(tmp.path());

        fast_forward_local_branch(&git_dir, "main").unwrap();

        assert_eq!(
            read_loose_or_packed_ref(&git_dir, "refs/heads/main").as_deref(),
            Some(oid.as_str())
        );
    }
}
