// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Merge the default branch (`master`/`main`) into the local working branch,
//! for the runs whose commits stay local (contrib disabled).
//!
//! The work tree mirrors the working branch's tree, so a local branch left on
//! the commit it was created from would freeze the rules of that day. The
//! merge brings the current default branch in and keeps what the local
//! commits added (issue #322). It is a three-way merge on the trees, with the
//! merge base as the common ancestor: a path changed by one side takes that
//! side's version. A path changed by both sides takes the default branch's
//! version when it is under `regression_data/` (the data merged upstream is
//! the reference), and refuses the merge otherwise — a local edit of a rule
//! is never silently overwritten.

use crate::plumbing::checkout::REGRESSION_DATA_DIR;
use crate::{RepoError, Result};
use grit_lib::index::write_tree::write_tree_from_index;
use grit_lib::objects::ObjectId;
use grit_lib::objects::odb::Odb;
use grit_lib::repo::Repository;
use std::collections::BTreeMap;
use std::path::Path;
use tracing::{info, warn};

/// What merging the default branch into a local branch did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Merge {
    /// The local branch already contains the default branch: nothing to do.
    Contains,
    /// The local branch holds no commit of its own: it moved to the default
    /// branch's tip, like a fast-forward.
    FastForwarded,
    /// The local branch points at a merge commit (both tips as parents) whose
    /// tree is the default branch's tree with `carried` paths of the local
    /// commits over it.
    Merged { tip: ObjectId, carried: usize },
    /// Both sides changed a path outside `regression_data/`: the local
    /// branch is left as it is. The string names the first path in conflict.
    Conflict(String),
}

/// The files of a tree: path (forward slashes) to object id and mode.
type TreeFiles = BTreeMap<String, (ObjectId, u32)>;

fn commit_tree_of(odb: &Odb, commit_oid: ObjectId) -> Result<ObjectId> {
    let obj = odb
        .read(&commit_oid)
        .map_err(|e| RepoError::Grit(format!("Failed to read commit {commit_oid}: {e}")))?;
    let commit = grit_lib::objects::parse_commit(&obj.data)
        .map_err(|e| RepoError::Grit(format!("Failed to parse commit {commit_oid}: {e}")))?;
    Ok(commit.tree)
}

/// List the files of the tree `tree_oid`, as [`add_tree_to_index`] stages
/// them (modes normalised to 100644, 100755 and 120000).
fn tree_files(odb: &Odb, tree_oid: ObjectId) -> Result<TreeFiles> {
    let mut index = grit_lib::index::Index::new();
    crate::plumbing::add_tree_to_index(odb, tree_oid, "", &mut index)?;
    Ok(index
        .entries()
        .iter()
        .map(|entry| {
            (
                String::from_utf8_lossy(&entry.path).into_owned(),
                (entry.oid, entry.mode),
            )
        })
        .collect())
}

fn is_under_regression_data(path: &str) -> bool {
    path == REGRESSION_DATA_DIR || path.starts_with(&format!("{REGRESSION_DATA_DIR}/"))
}

/// Merge the default branch's tip `default_tip` into the local branch
/// `branch`, whose tip is `local_tip`, and make the branch point at the
/// result. `git_dir` is only opened to find the merge base.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Committer<'a> {
    pub(crate) author: &'a str,
    pub(crate) email: &'a str,
    pub(crate) signing_key: Option<&'a Path>,
}

pub(crate) fn merge_default_branch(
    git_dir: &Path,
    odb: &Odb,
    branch: &str,
    local_tip: ObjectId,
    default: (&str, ObjectId),
    committer: Committer<'_>,
) -> Result<Merge> {
    let (default_branch, default_tip) = default;
    let Committer {
        author,
        email,
        signing_key,
    } = committer;
    let repo = crate::plumbing::refs::map_grit(Repository::open(
        git_dir,
        &crate::plumbing::repo_options(),
    ))?;
    let walk = repo.revwalk();
    let is_ancestor = |ancestor, descendant| {
        crate::plumbing::refs::map_grit(walk.is_ancestor(ancestor, descendant))
    };
    if is_ancestor(default_tip, local_tip)? {
        return Ok(Merge::Contains);
    }
    if is_ancestor(local_tip, default_tip)? {
        return Ok(Merge::FastForwarded);
    }
    let base_tip =
        crate::plumbing::refs::map_grit(walk.merge_base_for_diff(local_tip, default_tip))?;

    let base = tree_files(odb, commit_tree_of(odb, base_tip)?)?;
    let default_tree = commit_tree_of(odb, default_tip)?;
    let theirs = tree_files(odb, default_tree)?;
    let ours = tree_files(odb, commit_tree_of(odb, local_tip)?)?;

    // The paths the local commits changed, to lay over the default tree.
    let mut carried = grit_lib::index::Index::new();
    let mut paths: Vec<&String> = ours
        .keys()
        .chain(theirs.keys())
        .chain(base.keys())
        .collect();
    paths.sort();
    paths.dedup();
    for path in paths {
        let base_entry = base.get(path).copied();
        let ours_entry = ours.get(path).copied();
        let theirs_entry = theirs.get(path).copied();
        let ours_changed = ours_entry != base_entry;
        let theirs_changed = theirs_entry != base_entry;
        // Both sides agree, or ours did not touch the path: the default tree
        // already holds the result.
        if !ours_changed || ours_entry == theirs_entry {
            continue;
        }
        let Some((oid, mode)) = ours_entry else {
            // Removed by the local commits: the merge would remove it.
            return Ok(Merge::Conflict(path.clone()));
        };
        if theirs_changed {
            if !is_under_regression_data(path) {
                return Ok(Merge::Conflict(path.clone()));
            }
            // Regression data the default branch also received: its copy is
            // the reference.
            continue;
        }
        let path_bytes = path.as_bytes().to_vec();
        carried.add_or_replace(grit_lib::index::IndexEntry {
            ctime_sec: 0,
            ctime_nsec: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            dev: 0,
            ino: 0,
            mode,
            uid: 0,
            gid: 0,
            size: 0,
            oid,
            flags: (path_bytes.len().min(0xfff)) as u16,
            flags_extended: None,
            path: path_bytes,
            base_index_pos: 0,
        });
    }
    let carried_count = carried.entries().len();

    let mut merged = grit_lib::index::Index::new();
    crate::plumbing::add_tree_to_index(odb, default_tree, "", &mut merged)?;
    for entry in carried.entries() {
        merged.add_or_replace(grit_lib::index::IndexEntry { ..entry.clone() });
    }
    let tree = write_tree_from_index(odb, &merged, "")
        .map_err(|e| RepoError::Grit(format!("Failed to write the merged tree: {e}")))?;
    let message = format!(
        "Merge branch '{default_branch}' into {branch}: keep the local regression data over the \
         current rules"
    );
    let tip = crate::plumbing::write_commit(
        odb,
        tree,
        &[default_tip, local_tip],
        &message,
        author,
        email,
        signing_key,
    )?;
    let local_ref = format!("refs/heads/{branch}");
    crate::plumbing::refs::write_direct_ref(git_dir, &local_ref, &tip)?;
    info!(
        "Merged '{}' into local branch '{}': {} file(s) of the local commits kept over the \
         current rules (merge commit {})",
        default_branch, branch, carried_count, tip
    );
    Ok(Merge::Merged {
        tip,
        carried: carried_count,
    })
}

/// Report a refused merge: the local branch keeps its commits and its rules.
pub(crate) fn warn_merge_refused(branch: &str, default_branch: &str, reason: &str) {
    warn!(
        "The default branch '{default_branch}' was not merged into local branch '{branch}': both \
         changed '{reason}'. The branch keeps its commits and the rules of its base commit; \
         resolve the file by hand (git -C <sigma clone> merge {default_branch}) and re-run."
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plumbing::commit::write_commit;
    use crate::plumbing::init::init_repo;

    /// A repository whose history is driven by hand: `main` and a file per
    /// commit, with explicit parents.
    struct History {
        git_dir: std::path::PathBuf,
        odb: Odb,
    }

    impl History {
        fn new(tmp: &tempfile::TempDir) -> Self {
            let git_dir = tmp.path().join(".git");
            init_repo(&git_dir, tmp.path(), "https://example.com/sigma.git").unwrap();
            let odb = crate::plumbing::open_odb(&git_dir);
            Self { git_dir, odb }
        }

        fn blob(&self, content: &str) -> ObjectId {
            self.odb
                .write(grit_lib::objects::ObjectKind::Blob, content.as_bytes())
                .unwrap()
        }

        fn commit_index(&self, files: &[(&str, ObjectId)], parents: &[ObjectId]) -> ObjectId {
            let mut index = grit_lib::index::Index::new();
            for (path, oid) in files {
                let path_bytes = path.as_bytes().to_vec();
                index.add_or_replace(grit_lib::index::IndexEntry {
                    ctime_sec: 0,
                    ctime_nsec: 0,
                    mtime_sec: 0,
                    mtime_nsec: 0,
                    dev: 0,
                    ino: 0,
                    mode: 0o100644,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    oid: *oid,
                    flags: (path_bytes.len().min(0xfff)) as u16,
                    flags_extended: None,
                    path: path_bytes,
                    base_index_pos: 0,
                });
            }
            let tree = write_tree_from_index(&self.odb, &index, "").unwrap();
            write_commit(
                &self.odb,
                tree,
                parents,
                "history\n",
                "t",
                "t@example.com",
                None,
            )
            .unwrap()
        }

        /// A commit whose tree holds `files` (path to content), over `parents`.
        fn commit(&self, files: &[(&str, &str)], parents: &[ObjectId]) -> ObjectId {
            let files: Vec<(&str, ObjectId)> = files
                .iter()
                .map(|(path, content)| (*path, self.blob(content)))
                .collect();
            self.commit_index(&files, parents)
        }

        /// A commit whose tree is `parent`'s tree with `files` added or
        /// replaced.
        fn commit_over(&self, parent: ObjectId, files: &[(&str, &str)]) -> ObjectId {
            let mut files_in_tree: Vec<(String, (ObjectId, u32))> =
                tree_files(&self.odb, commit_tree_of(&self.odb, parent).unwrap())
                    .unwrap()
                    .into_iter()
                    .collect();
            files_in_tree.sort();
            let mut staged: Vec<(&str, ObjectId)> = files_in_tree
                .iter()
                .map(|(path, (oid, _))| (path.as_str(), *oid))
                .collect();
            // The entries of the tree, without the paths `files` replace.
            staged.retain(|(path, _)| !files.iter().any(|(p, _)| p == path));
            let mut new: Vec<(&str, ObjectId)> = files
                .iter()
                .map(|(path, content)| (*path, self.blob(content)))
                .collect();
            staged.append(&mut new);
            staged.sort();
            self.commit_index(&staged, &[parent])
        }

        fn files_of(&self, oid: ObjectId) -> BTreeMap<String, String> {
            let mut out = BTreeMap::new();
            for (path, (oid, _)) in
                tree_files(&self.odb, commit_tree_of(&self.odb, oid).unwrap()).unwrap()
            {
                let blob = self.odb.read(&oid).unwrap();
                out.insert(path, String::from_utf8_lossy(&blob.data).into_owned());
            }
            out
        }
    }

    const TEST_COMMITTER: Committer<'static> = Committer {
        author: "t",
        email: "t@example.com",
        signing_key: None,
    };

    fn local_ref(git_dir: &std::path::Path, branch: &str) -> std::path::PathBuf {
        git_dir.join("refs/heads").join(branch)
    }

    /// Issue #322: the default branch moved on (a rule changed) and the local
    /// branch holds a regression commit. The merge commit has both tips as
    /// parents and its tree has the current rules and the local data.
    #[test]
    fn merge_carries_the_local_data_over_the_current_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let history = History::new(&tmp);
        let root = history.commit(&[("rules/a.yml", "v1")], &[]);
        let default_tip = history.commit_over(root, &[("rules/a.yml", "v2")]);
        let local_tip =
            history.commit_over(root, &[("regression_data/rules/win/a/info.yml", "local")]);
        std::fs::create_dir_all(
            local_ref(&history.git_dir, "sigmacatch/local")
                .parent()
                .unwrap(),
        )
        .unwrap();
        std::fs::write(
            local_ref(&history.git_dir, "sigmacatch/local"),
            format!("{local_tip}\n"),
        )
        .unwrap();

        let merge = merge_default_branch(
            &history.git_dir,
            &history.odb,
            "sigmacatch/local",
            local_tip,
            ("main", default_tip),
            TEST_COMMITTER,
        )
        .unwrap();

        let Merge::Merged { tip, carried } = merge else {
            panic!("expected a merge, got {merge:?}");
        };
        assert_eq!(carried, 1);
        assert_eq!(
            std::fs::read_to_string(local_ref(&history.git_dir, "sigmacatch/local"))
                .unwrap()
                .trim(),
            tip.to_string(),
            "the local branch points at the merge commit"
        );
        assert_eq!(
            history.files_of(tip),
            BTreeMap::from([
                ("rules/a.yml".to_string(), "v2".to_string()),
                (
                    "regression_data/rules/win/a/info.yml".to_string(),
                    "local".to_string()
                ),
            ])
        );
        let commit =
            grit_lib::objects::parse_commit(&history.odb.read(&tip).unwrap().data).unwrap();
        assert_eq!(commit.parents, vec![default_tip, local_tip]);
    }

    /// Data the default branch also received wins over the local copy, and a
    /// rule file edited on both sides refuses the merge.
    #[test]
    fn merge_takes_upstream_data_and_refuses_an_edited_rule() {
        let tmp = tempfile::tempdir().unwrap();
        let history = History::new(&tmp);
        let root = history.commit(&[("rules/a.yml", "v1")], &[]);
        let data = "regression_data/rules/win/a/info.yml";
        let default_tip = history.commit_over(root, &[(data, "upstream")]);
        let local_tip = history.commit_over(root, &[(data, "local")]);
        let merge = merge_default_branch(
            &history.git_dir,
            &history.odb,
            "sigmacatch/local",
            local_tip,
            ("main", default_tip),
            TEST_COMMITTER,
        )
        .unwrap();
        let Merge::Merged { tip, carried } = merge else {
            panic!("expected a merge, got {merge:?}");
        };
        assert_eq!(carried, 0, "the upstream data wins over the local copy");
        assert_eq!(
            history.files_of(tip).get(data).map(String::as_str),
            Some("upstream")
        );

        let default_tip = history.commit_over(root, &[("rules/a.yml", "v2")]);
        let local_tip = history.commit_over(root, &[("rules/a.yml", "mine")]);
        let merge = merge_default_branch(
            &history.git_dir,
            &history.odb,
            "sigmacatch/local",
            local_tip,
            ("main", default_tip),
            TEST_COMMITTER,
        )
        .unwrap();
        assert_eq!(merge, Merge::Conflict("rules/a.yml".to_string()));
    }

    /// A local branch that contains the default branch needs no merge, and one
    /// with no commit of its own moves to the default tip.
    #[test]
    fn merge_reports_the_simple_cases() {
        let tmp = tempfile::tempdir().unwrap();
        let history = History::new(&tmp);
        let root = history.commit(&[("rules/a.yml", "v1")], &[]);
        let ahead = history.commit_over(root, &[("b.txt", "b")]);
        let args = |local, default| {
            merge_default_branch(
                &history.git_dir,
                &history.odb,
                "sigmacatch/local",
                local,
                ("main", default),
                TEST_COMMITTER,
            )
        };
        assert_eq!(args(ahead, root).unwrap(), Merge::Contains);
        assert_eq!(args(root, ahead).unwrap(), Merge::FastForwarded);
    }
}
