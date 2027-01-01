// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Working-tree checkout from a commit tree.

use crate::{RepoError, Result};
use grit_lib::objects::ObjectId;
use grit_lib::objects::odb::Odb;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use tracing::{info, warn};

use crate::plumbing::refs::read_loose_or_packed_ref;

/// Name of the file, in the git dir, that lists the regression files kept out
/// of every commit (the correlation entries): one path per line, relative to
/// the work tree and separated by `/`. The reconcile keeps exactly these
/// untracked files.
const LOCAL_FILES_FILE: &str = "sigmacatch-local-files";

/// The directory the reconcile and the branch merge treat as sigmacatch's
/// own output.
pub(super) const REGRESSION_DATA_DIR: &str = "regression_data";

pub(crate) fn open_odb(git_dir: &Path) -> Odb {
    Odb::new(&git_dir.join("objects")).with_config_git_dir(git_dir.to_path_buf())
}

/// Check out the HEAD commit's tree into `work_tree`, then reconcile the
/// worktree with the checked-out commit and rewrite the index to the same
/// tree. `.git` is never touched.
///
/// The reconcile removes only what sigmacatch would otherwise mistake for
/// committed data (see [`remove_untracked`]): a file of the previous tree
/// that the new tree no longer has, and an untracked file under
/// `regression_data/` that is not listed in [`record_local_files`]. A file
/// the user keeps untracked, and a correlation entry kept out of the pull
/// requests, stay on disk.
pub(crate) fn checkout_main_branch(git_dir: &Path, work_tree: &Path) -> Result<()> {
    let head_path = git_dir.join("HEAD");
    let head_content = std::fs::read_to_string(&head_path)?;
    let head_ref = head_content.trim().to_string();

    let oid_str = if let Some(ref_str) = head_ref.strip_prefix("ref: ") {
        let ref_name = ref_str.trim();
        read_loose_or_packed_ref(git_dir, ref_name).ok_or_else(|| {
            RepoError::State(format!(
                "Cannot resolve HEAD ref '{}' — branch not found locally",
                ref_name
            ))
        })?
    } else {
        head_ref
    };

    let head_oid = ObjectId::from_hex(&oid_str)
        .map_err(|e| RepoError::Grit(format!("Invalid HEAD OID '{}': {}", oid_str, e)))?;

    let odb = open_odb(git_dir);
    let commit_obj = odb
        .read(&head_oid)
        .map_err(|e| RepoError::Grit(format!("Failed to read HEAD commit {}: {}", head_oid, e)))?;
    let commit = grit_lib::objects::parse_commit(&commit_obj.data)
        .map_err(|e| RepoError::Grit(format!("Failed to parse HEAD commit: {}", e)))?;

    checkout_tree(&odb, commit.tree, work_tree, "")?;
    reconcile_worktree(git_dir, &odb, commit.tree, work_tree)?;
    crate::plumbing::write_index_for_tree(git_dir, &odb, commit.tree)?;
    info!("Checked out working tree at {:?}", work_tree);
    Ok(())
}

fn checkout_tree(odb: &Odb, tree_oid: ObjectId, base_path: &Path, prefix: &str) -> Result<()> {
    let obj = odb
        .read(&tree_oid)
        .map_err(|e| RepoError::Grit(format!("Failed to read tree {}: {}", tree_oid, e)))?;
    let entries = grit_lib::objects::parse_tree(&obj.data)
        .map_err(|e| RepoError::Grit(format!("Failed to parse tree: {}", e)))?;

    for entry in entries {
        let entry_name = match std::str::from_utf8(&entry.name) {
            Ok(s) => s.to_string(),
            Err(e) => {
                warn!("Skipping tree entry with invalid UTF-8 name: {}", e);
                continue;
            }
        };
        let rel_path = if prefix.is_empty() {
            entry_name.clone()
        } else {
            format!("{}/{}", prefix, entry_name)
        };
        if rel_path.contains("..") || rel_path.starts_with('/') {
            return Err(RepoError::Grit(format!(
                "Path traversal detected in tree entry: '{}'",
                rel_path
            )));
        }
        let full_path = base_path.join(&rel_path);

        let full_path = crate::plumbing::long_path(&full_path);
        if entry.mode == 0o040000 {
            std::fs::create_dir_all(&full_path)?;
            checkout_tree(odb, entry.oid, base_path, &rel_path)?;
        } else if entry.mode == 0o120000 {
            let blob = odb
                .read(&entry.oid)
                .map_err(|e| RepoError::Grit(format!("Failed to read symlink blob: {}", e)))?;
            let target = String::from_utf8_lossy(&blob.data);
            #[cfg(unix)]
            std::os::unix::fs::symlink(target.as_ref(), &full_path)?;
            #[cfg(not(unix))]
            std::fs::write(&full_path, target.as_ref())?;
        } else {
            if let Some(parent) = full_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let blob = odb.read(&entry.oid).map_err(|e| {
                RepoError::Grit(format!("Failed to read blob {}: {}", entry.oid, e))
            })?;
            // Re-checkouts mostly find the file already in place: skip the
            // write (create + truncate + write) when the bytes already match.
            let up_to_date = std::fs::read(&full_path).is_ok_and(|on_disk| on_disk == blob.data);
            if !up_to_date {
                std::fs::write(&full_path, &blob.data)?;
            }
            if cfg!(unix) {
                set_executable(&full_path, entry.mode)?;
            }
        }
    }
    Ok(())
}

/// Collect every blob path reachable from `tree_oid` as forward-slash separated
/// relative paths (directories are recursed, not recorded).
pub(crate) fn collect_tree_paths(
    odb: &Odb,
    tree_oid: ObjectId,
    prefix: &str,
    out: &mut HashSet<String>,
) -> Result<()> {
    let obj = odb
        .read(&tree_oid)
        .map_err(|e| RepoError::Grit(format!("Failed to read tree {}: {}", tree_oid, e)))?;
    let entries = grit_lib::objects::parse_tree(&obj.data)
        .map_err(|e| RepoError::Grit(format!("Failed to parse tree: {}", e)))?;
    for entry in entries {
        let name = match std::str::from_utf8(&entry.name) {
            Ok(s) => s.to_string(),
            Err(_) => continue,
        };
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{}/{}", prefix, name)
        };
        if entry.mode == 0o040000 {
            collect_tree_paths(odb, entry.oid, &rel, out)?;
        } else {
            out.insert(rel);
        }
    }
    Ok(())
}

/// A path the reconcile may act on: relative to the work tree, `/`-separated,
/// without a NUL byte, a `..` component or a leading slash.
fn is_safe_rel_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains('\0')
        && !path.contains('\\')
        && !path.starts_with('/')
        && !path.split('/').any(|component| component == "..")
}

fn local_files_path(git_dir: &Path) -> PathBuf {
    git_dir.join(LOCAL_FILES_FILE)
}

/// The paths listed in the local-files file of `git_dir`. A missing or
/// unreadable file, or a line that is not a safe relative path, yields
/// nothing for that line.
fn load_local_files(git_dir: &Path) -> HashSet<String> {
    let content = match std::fs::read_to_string(local_files_path(git_dir)) {
        Ok(content) => content,
        Err(_) => return HashSet::new(),
    };
    content
        .lines()
        .map(str::trim)
        .filter(|line| is_safe_rel_path(line))
        .map(String::from)
        .collect()
}

/// Add `files` to the list of regression files the reconcile keeps on disk
/// although they are in no commit. The runner records the correlation entries
/// with it as soon as a cycle writes them; without the record the next
/// start-up would take them for the files of a batch that could not be
/// committed, and remove them. Paths that are not safe relative paths are
/// skipped with a warning. The list is rewritten whole, through a temporary
/// file, sorted and without duplicates.
pub(crate) fn record_local_files(git_dir: &Path, files: &[String]) -> Result<()> {
    let mut recorded = load_local_files(git_dir);
    for file in files {
        if is_safe_rel_path(file) {
            recorded.insert(file.clone());
        } else {
            warn!("Not recorded as a local file, invalid path: {:?}", file);
        }
    }
    let mut lines: Vec<String> = recorded.into_iter().collect();
    lines.sort();
    let mut content = lines.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    crate::plumbing::replace_file(&local_files_path(git_dir), content.as_bytes())
}

/// Paths of the previous tree: the entries of the index as it was before this
/// checkout (the index is rewritten to the tree after every checkout and
/// commit). Empty when no index can be read, which keeps every untracked file
/// outside `regression_data/`.
fn previous_tree_paths(git_dir: &Path) -> HashSet<String> {
    let index = match grit_lib::index::Index::load(&git_dir.join("index")) {
        Ok(index) => index,
        Err(_) => return HashSet::new(),
    };
    index
        .entries()
        .iter()
        .filter(|entry| entry.stage() == 0)
        .map(|entry| String::from_utf8_lossy(&entry.path).into_owned())
        .collect()
}

/// Remove the files that would pass for committed regression data but are
/// not in the checked-out tree:
///
/// - under `regression_data/`, every untracked file that is not in
///   `local_files`: the files of a batch whose commit failed or whose branch
///   was rolled back after a failed push. Left in place, their `info.yml`
///   would make the next run skip rules whose data was never sent;
/// - elsewhere, a file of the previous tree (`previous`) that the new tree
///   does not have, so a rule file removed upstream does not outlive its
///   removal.
///
/// Every other untracked file stays: the user's own files, and the
/// correlation entries that are written and checked locally. `.git` is
/// skipped, and a directory left empty is removed. Returns the numbers of
/// files removed and of untracked files kept.
fn remove_untracked(
    dir: &Path,
    prefix: &str,
    under_regression_data: bool,
    tracked: &HashSet<String>,
    previous: &HashSet<String>,
    local_files: &HashSet<String>,
) -> Result<(usize, usize)> {
    let mut removed = 0usize;
    let mut kept = 0usize;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if prefix.is_empty() && name == ".git" {
            continue;
        }
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{}/{}", prefix, name)
        };
        let under_regression_data =
            under_regression_data || (prefix.is_empty() && name == REGRESSION_DATA_DIR);
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            let (dir_removed, dir_kept) = remove_untracked(
                &path,
                &rel,
                under_regression_data,
                tracked,
                previous,
                local_files,
            )?;
            removed += dir_removed;
            kept += dir_kept;
            // Only an empty directory goes: one that keeps untracked files stays.
            if std::fs::read_dir(&path)?.next().is_none() {
                std::fs::remove_dir(&path)?;
            }
        } else if tracked.contains(&rel) {
            // Checked out by the tree walk: nothing to reconcile.
        } else if under_regression_data {
            if local_files.contains(&rel) {
                kept += 1;
            } else {
                std::fs::remove_file(&path)?;
                removed += 1;
            }
        } else if previous.contains(&rel) {
            std::fs::remove_file(&path)?;
            removed += 1;
        } else {
            kept += 1;
        }
    }
    Ok((removed, kept))
}

fn reconcile_worktree(
    git_dir: &Path,
    odb: &Odb,
    tree_oid: ObjectId,
    work_tree: &Path,
) -> Result<()> {
    let mut tracked = HashSet::new();
    collect_tree_paths(odb, tree_oid, "", &mut tracked)?;
    let previous = previous_tree_paths(git_dir);
    let mut local_files = load_local_files(git_dir);
    let (removed, kept) =
        remove_untracked(work_tree, "", false, &tracked, &previous, &local_files)?;

    // A listed file the user removed is forgotten, so the list does not grow
    // with every capture.
    let before = local_files.len();
    local_files.retain(|path| work_tree.join(path).exists());
    if local_files.len() != before {
        let mut lines: Vec<String> = local_files.into_iter().collect();
        lines.sort();
        let mut content = lines.join("\n");
        if !content.is_empty() {
            content.push('\n');
        }
        crate::plumbing::replace_file(&local_files_path(git_dir), content.as_bytes())?;
    }

    if removed > 0 || kept > 0 {
        info!(
            "Reconciled worktree at {:?}: removed {} file(s) not in the checked-out tree, \
             kept {} untracked file(s)",
            work_tree, removed, kept
        );
    }
    Ok(())
}

#[cfg(unix)]
fn set_executable(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = std::fs::metadata(path)?;
    let mut perms = metadata.permissions();
    let wanted = if mode == 0o100755 { 0o755 } else { 0o644 };
    // Only touch the inode when the permission bits actually differ.
    if perms.mode() & 0o7777 != wanted {
        perms.set_mode(wanted);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_executable(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn is_exec_file(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
pub(crate) fn is_exec_file(_metadata: &std::fs::Metadata) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use grit_lib::index::Index;
    use grit_lib::index::write_tree::write_tree_from_index;
    use grit_lib::objects::{CommitData, ObjectKind};

    /// Init a repo whose HEAD commit contains `rules/a.yml` and `keep.txt`.
    fn build_committed_repo(tmp: &tempfile::TempDir) {
        let git_dir = tmp.path().join(".git");
        crate::plumbing::init::init_repo(&git_dir, tmp.path(), "https://example.com/sigma.git")
            .unwrap();
        std::fs::create_dir_all(tmp.path().join("rules")).unwrap();
        std::fs::write(tmp.path().join("rules/a.yml"), "title: a\n").unwrap();
        std::fs::write(tmp.path().join("keep.txt"), "keep\n").unwrap();
        let odb = open_odb(&git_dir);
        let mut index = Index::new();
        crate::plumbing::add_file_to_index(
            &git_dir,
            &tmp.path().join("rules/a.yml"),
            tmp.path(),
            &mut index,
        )
        .unwrap();
        crate::plumbing::add_file_to_index(
            &git_dir,
            &tmp.path().join("keep.txt"),
            tmp.path(),
            &mut index,
        )
        .unwrap();
        let tree = write_tree_from_index(&odb, &index, "").unwrap();
        let commit = CommitData {
            tree,
            parents: Vec::new(),
            author: "t <t@example.com> 0 +0000".to_string(),
            committer: "t <t@example.com> 0 +0000".to_string(),
            message: "init\n".to_string(),
            encoding: None,
            author_raw: Vec::new(),
            committer_raw: Vec::new(),
            raw_message: None,
            extra_headers: Vec::new(),
        };
        let raw = grit_lib::objects::serialize_commit(&commit);
        let cid = odb.write(ObjectKind::Commit, &raw).unwrap();
        std::fs::create_dir_all(git_dir.join("refs/heads")).unwrap();
        std::fs::write(git_dir.join("refs/heads/main"), format!("{cid}\n")).unwrap();
        std::fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    }

    /// Move `main` to a child commit whose tree holds `rules/a.yml` only:
    /// `keep.txt` is gone from the tree, as a rule removed upstream would be.
    fn commit_without_keep_txt(tmp: &tempfile::TempDir) {
        let git_dir = tmp.path().join(".git");
        let odb = open_odb(&git_dir);
        let mut index = Index::new();
        crate::plumbing::add_file_to_index(
            &git_dir,
            &tmp.path().join("rules/a.yml"),
            tmp.path(),
            &mut index,
        )
        .unwrap();
        let tree = write_tree_from_index(&odb, &index, "").unwrap();
        let parent = ObjectId::from_hex(
            std::fs::read_to_string(git_dir.join("refs/heads/main"))
                .unwrap()
                .trim(),
        )
        .unwrap();
        let commit = CommitData {
            tree,
            parents: vec![parent],
            author: "t <t@example.com> 0 +0000".to_string(),
            committer: "t <t@example.com> 0 +0000".to_string(),
            message: "drop keep.txt\n".to_string(),
            encoding: None,
            author_raw: Vec::new(),
            committer_raw: Vec::new(),
            raw_message: None,
            extra_headers: Vec::new(),
        };
        let cid = odb
            .write(
                ObjectKind::Commit,
                &grit_lib::objects::serialize_commit(&commit),
            )
            .unwrap();
        std::fs::write(git_dir.join("refs/heads/main"), format!("{cid}\n")).unwrap();
    }

    /// The index is rewritten to the checked-out tree: real git sees a clean
    /// clone, whatever index was there before.
    #[test]
    fn test_checkout_writes_the_index_of_the_tree() {
        let tmp = tempfile::tempdir().unwrap();
        build_committed_repo(&tmp);
        let git_dir = tmp.path().join(".git");
        std::fs::write(git_dir.join("index"), b"not an index").unwrap();

        checkout_main_branch(&git_dir, tmp.path()).unwrap();

        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(tmp.path())
                .output()
                .expect("git must be available");
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        };
        assert_eq!(git(&["ls-files"]), "keep.txt\nrules/a.yml\n");
        assert_eq!(git(&["status", "--porcelain"]), "");
    }

    /// Issue #316: a file the user keeps untracked is not sigmacatch's to
    /// remove. It survives a checkout, with its directory, while the tracked
    /// files are checked out and `.git` is never touched.
    #[test]
    fn test_checkout_keeps_untracked_files() {
        let tmp = tempfile::tempdir().unwrap();
        build_committed_repo(&tmp);
        let git_dir = tmp.path().join(".git");
        std::fs::write(tmp.path().join("notes.txt"), "mine\n").unwrap();
        std::fs::create_dir_all(tmp.path().join("my_dir")).unwrap();
        std::fs::write(tmp.path().join("my_dir/x.txt"), "x\n").unwrap();

        checkout_main_branch(&git_dir, tmp.path()).unwrap();

        assert!(tmp.path().join("rules/a.yml").exists());
        assert!(tmp.path().join("keep.txt").exists());
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("notes.txt")).unwrap(),
            "mine\n",
            "an untracked file must be kept"
        );
        assert!(
            tmp.path().join("my_dir/x.txt").exists(),
            "a directory holding only untracked files must be kept"
        );
        assert!(git_dir.exists(), ".git must never be touched");
    }

    /// A file of the previous tree that the new tree no longer has is
    /// removed: the index of the previous checkout tells it apart from an
    /// untracked file.
    #[test]
    fn test_checkout_removes_files_gone_from_the_tree() {
        let tmp = tempfile::tempdir().unwrap();
        build_committed_repo(&tmp);
        let git_dir = tmp.path().join(".git");
        checkout_main_branch(&git_dir, tmp.path()).unwrap();
        std::fs::write(tmp.path().join("notes.txt"), "mine\n").unwrap();
        commit_without_keep_txt(&tmp);

        checkout_main_branch(&git_dir, tmp.path()).unwrap();

        assert!(tmp.path().join("rules/a.yml").exists());
        assert!(
            !tmp.path().join("keep.txt").exists(),
            "a file dropped from the tree must be removed"
        );
        assert!(
            tmp.path().join("notes.txt").exists(),
            "the untracked file must outlive the change of tree"
        );
    }

    /// Issue #316: an untracked regression file that was not recorded as
    /// local is the file of a batch sigmacatch could not commit; it is
    /// removed, so its `info.yml` does not make the next run skip a rule whose
    /// data was never sent.
    #[test]
    fn test_checkout_removes_untracked_regression_files() {
        let tmp = tempfile::tempdir().unwrap();
        build_committed_repo(&tmp);
        let git_dir = tmp.path().join(".git");
        let entry = tmp.path().join("regression_data/rules/win/a");
        std::fs::create_dir_all(&entry).unwrap();
        std::fs::write(entry.join("info.yml"), "rules: []\n").unwrap();
        std::fs::write(entry.join("0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b.evtx"), "x").unwrap();

        checkout_main_branch(&git_dir, tmp.path()).unwrap();

        assert!(
            !tmp.path().join("regression_data").exists(),
            "the uncommitted batch files and their empty directory must be removed"
        );
    }

    /// Issue #316: a correlation entry recorded as a local file survives a
    /// checkout: it is written and checked locally and never committed.
    #[test]
    fn test_checkout_keeps_recorded_local_regression_files() {
        let tmp = tempfile::tempdir().unwrap();
        build_committed_repo(&tmp);
        let git_dir = tmp.path().join(".git");
        let dir = "regression_data/rules/win/c";
        let entry = tmp.path().join(dir);
        std::fs::create_dir_all(&entry).unwrap();
        std::fs::write(entry.join("info.yml"), "rules: []\n").unwrap();
        std::fs::write(entry.join("Security.evtx"), "x").unwrap();
        record_local_files(
            &git_dir,
            &[
                format!("{dir}/info.yml"),
                format!("{dir}/Security.evtx"),
                "regression_data/rules/win/gone/info.yml".to_string(),
                "../outside.yml".to_string(),
            ],
        )
        .unwrap();

        checkout_main_branch(&git_dir, tmp.path()).unwrap();
        checkout_main_branch(&git_dir, tmp.path()).unwrap();

        assert!(entry.join("info.yml").exists(), "a local file must be kept");
        assert!(entry.join("Security.evtx").exists());
        let recorded = std::fs::read_to_string(local_files_path(&git_dir)).unwrap();
        assert_eq!(
            recorded,
            format!("{dir}/Security.evtx\n{dir}/info.yml\n"),
            "the list is sorted, without duplicates or a path that is gone or unsafe"
        );
        assert!(!tmp.path().join("outside.yml").exists());
    }

    /// A re-checkout leaves an up-to-date file untouched (same inode content,
    /// same mtime) and restores a modified one.
    #[test]
    fn test_recheckout_skips_unchanged_and_restores_modified() {
        let tmp = tempfile::tempdir().unwrap();
        build_committed_repo(&tmp);
        let git_dir = tmp.path().join(".git");
        checkout_main_branch(&git_dir, tmp.path()).unwrap();

        let keep = tmp.path().join("keep.txt");
        let a = tmp.path().join("rules/a.yml");
        // Age the files, so an unwanted rewrite would show in the mtime.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        for path in [&keep, &a] {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        std::fs::write(&a, "title: locally edited\n").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&a)
            .unwrap()
            .set_modified(old)
            .unwrap();

        checkout_main_branch(&git_dir, tmp.path()).unwrap();

        assert_eq!(std::fs::read_to_string(&keep).unwrap(), "keep\n");
        assert_eq!(
            std::fs::metadata(&keep).unwrap().modified().unwrap(),
            old,
            "an up-to-date file must not be rewritten"
        );
        assert_eq!(
            std::fs::read_to_string(&a).unwrap(),
            "title: a\n",
            "a modified file must be restored from the tree"
        );
    }

    /// A tracked file whose permission bits drifted is put back to 0644.
    #[cfg(unix)]
    #[test]
    fn test_recheckout_fixes_drifted_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        build_committed_repo(&tmp);
        let git_dir = tmp.path().join(".git");
        checkout_main_branch(&git_dir, tmp.path()).unwrap();
        let keep = tmp.path().join("keep.txt");
        std::fs::set_permissions(&keep, std::fs::Permissions::from_mode(0o755)).unwrap();

        checkout_main_branch(&git_dir, tmp.path()).unwrap();

        let mode = std::fs::metadata(&keep).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o644);
    }

    /// On a nested tree, a re-checkout over a dirty worktree (edited, deleted
    /// and stray files) ends with exactly the committed bytes and paths; the
    /// stray file, untracked, is the user's and stays.
    #[test]
    fn test_recheckout_mirrors_nested_tree_exactly() {
        let tmp = tempfile::tempdir().unwrap();
        let git_dir = tmp.path().join(".git");
        crate::plumbing::init::init_repo(&git_dir, tmp.path(), "https://example.com/s.git")
            .unwrap();
        let odb = open_odb(&git_dir);
        let mut index = Index::new();
        let mut expected = std::collections::BTreeMap::new();
        for i in 0..120 {
            let rel = format!("d{}/e{}/f{i}.yml", i % 5, i % 7);
            let body = format!("title: rule {i}\n{}", "x".repeat(i * 7));
            let full = tmp.path().join(&rel);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(&full, &body).unwrap();
            crate::plumbing::add_file_to_index(&git_dir, &full, tmp.path(), &mut index).unwrap();
            expected.insert(rel, body);
        }
        let tree = write_tree_from_index(&odb, &index, "").unwrap();
        let commit = CommitData {
            tree,
            parents: Vec::new(),
            author: "t <t@example.com> 0 +0000".to_string(),
            committer: "t <t@example.com> 0 +0000".to_string(),
            message: "init\n".to_string(),
            encoding: None,
            author_raw: Vec::new(),
            committer_raw: Vec::new(),
            raw_message: None,
            extra_headers: Vec::new(),
        };
        let cid = odb
            .write(
                ObjectKind::Commit,
                &grit_lib::objects::serialize_commit(&commit),
            )
            .unwrap();
        std::fs::create_dir_all(git_dir.join("refs/heads")).unwrap();
        std::fs::write(git_dir.join("refs/heads/main"), format!("{cid}\n")).unwrap();
        std::fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();

        // Dirty the worktree: edit some files, delete some, add strays.
        for (n, rel) in expected.keys().enumerate() {
            match n % 4 {
                0 => std::fs::write(tmp.path().join(rel), "edited").unwrap(),
                1 => std::fs::remove_file(tmp.path().join(rel)).unwrap(),
                _ => {}
            }
        }
        std::fs::write(tmp.path().join("d0/stray.txt"), "stray").unwrap();

        checkout_main_branch(&git_dir, tmp.path()).unwrap();

        fn collect(dir: &Path, root: &Path, out: &mut std::collections::BTreeMap<String, String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                if entry.file_name() == ".git" {
                    continue;
                }
                let path = entry.path();
                if path.is_dir() {
                    collect(&path, root, out);
                } else {
                    let rel = path
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    out.insert(rel, std::fs::read_to_string(&path).unwrap());
                }
            }
        }
        let mut on_disk = std::collections::BTreeMap::new();
        collect(tmp.path(), tmp.path(), &mut on_disk);
        expected.insert("d0/stray.txt".to_string(), "stray".to_string());
        assert_eq!(on_disk, expected);
    }

    /// Reconciliation is a no-op on a clean mirror.
    #[test]
    fn test_checkout_clean_mirror_stays_intact() {
        let tmp = tempfile::tempdir().unwrap();
        build_committed_repo(&tmp);
        let git_dir = tmp.path().join(".git");
        checkout_main_branch(&git_dir, tmp.path()).unwrap();
        checkout_main_branch(&git_dir, tmp.path()).unwrap();
        assert!(tmp.path().join("rules/a.yml").exists());
        assert!(tmp.path().join("keep.txt").exists());
    }
}
