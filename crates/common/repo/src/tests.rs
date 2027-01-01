// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

use super::*;
use crate::plumbing::init_repo;
use grit_lib::index::write_tree::write_tree_from_index;
use grit_lib::objects::{CommitData, ObjectKind};

/// EVTX validation is injected by callers; this stand-in recognises the
/// file header so tree-walk tests can tell a real blob from the broken
/// `b"x"` one.
fn has_evtx_header(data: &[u8]) -> bool {
    data.starts_with(b"ElfFile")
}

/// Serializes every test that mutates process-wide environment variables
/// (`HOME`, `USERPROFILE`, …): Rust test threads share one
/// environment, and the transport reads it while other tests run.
pub(crate) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Build a `.git` with HEAD → refs/heads/main and one committed file
/// (loose objects only — what local commits produce between runs).
fn make_committed_repo(tmp: &tempfile::TempDir) {
    let git_dir = tmp.path().join(".git");
    let work_tree = tmp.path();
    init_repo(&git_dir, work_tree, "https://example.com/sigma.git").unwrap();
    let file = work_tree.join("a.txt");
    std::fs::write(&file, "hello\n").unwrap();
    let odb = crate::plumbing::open_odb(&git_dir);
    let mut index = grit_lib::index::Index::new();
    crate::plumbing::add_file_to_index(&git_dir, &file, work_tree, &mut index).unwrap();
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

#[test]
fn test_is_repo_complete_with_loose_objects() {
    let tmp = tempfile::tempdir().unwrap();
    make_committed_repo(&tmp);
    assert!(is_repo_complete(&tmp.path().join(".git")));
}

#[test]
fn test_is_repo_complete_after_init_only() {
    let tmp = tempfile::tempdir().unwrap();
    let git_dir = tmp.path().join(".git");
    init_repo(&git_dir, tmp.path(), "https://example.com/sigma.git").unwrap();
    assert!(!is_repo_complete(&git_dir));
}

fn write_commit(
    odb: &grit_lib::objects::odb::Odb,
    tree: ObjectId,
    parents: Vec<ObjectId>,
) -> ObjectId {
    let commit = CommitData {
        tree,
        parents,
        author: "t <t@example.com> 0 +0000".to_string(),
        committer: "t <t@example.com> 0 +0000".to_string(),
        message: "remote\n".to_string(),
        encoding: None,
        author_raw: Vec::new(),
        committer_raw: Vec::new(),
        raw_message: None,
        extra_headers: Vec::new(),
    };
    let raw = grit_lib::objects::serialize_commit(&commit);
    odb.write(ObjectKind::Commit, &raw).unwrap()
}

/// Set up a committed repo whose remote tracking ref `sigmacatch/20260803`
/// points at a commit with (`has_parent`) / (`has_rules`) characteristics.
/// Returns a SigmaRepo configured on that working branch.
fn setup_remote_branch(tmp: &tempfile::TempDir, has_parent: bool, has_rules: bool) -> SigmaRepo {
    make_committed_repo(tmp);
    let git_dir = tmp.path().join(".git");
    let odb = crate::plumbing::open_odb(&git_dir);
    let mut index = grit_lib::index::Index::new();
    if has_rules {
        std::fs::create_dir_all(tmp.path().join("rules")).unwrap();
        let f = tmp.path().join("rules/x.yml");
        std::fs::write(&f, "title: x\n").unwrap();
        crate::plumbing::add_file_to_index(&git_dir, &f, tmp.path(), &mut index).unwrap();
    } else {
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, "a\n").unwrap();
        crate::plumbing::add_file_to_index(&git_dir, &f, tmp.path(), &mut index).unwrap();
    }
    let tree = write_tree_from_index(&odb, &index, "").unwrap();
    let parent = crate::plumbing::resolve_head(&git_dir).unwrap();
    let parents = if has_parent { vec![parent] } else { Vec::new() };
    let remote_oid = write_commit(&odb, tree, parents);
    let remote_ref = git_dir.join("refs/remotes/origin/sigmacatch/20260803");
    std::fs::create_dir_all(remote_ref.parent().unwrap()).unwrap();
    std::fs::write(&remote_ref, format!("{remote_oid}\n")).unwrap();

    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.working_branch = Some("sigmacatch/20260803".to_string());
    repo
}

#[test]
fn test_check_remote_working_branch_absent_is_ok() {
    let tmp = tempfile::tempdir().unwrap();
    make_committed_repo(&tmp);
    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.working_branch = Some("sigmacatch/20260803".to_string());
    assert!(repo.check_remote_working_branch().is_ok());
}

#[test]
fn test_check_remote_working_branch_valid_is_ok() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = setup_remote_branch(&tmp, true, true);
    assert!(repo.check_remote_working_branch().is_ok());
}

#[test]
fn test_check_remote_working_branch_orphan_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = setup_remote_branch(&tmp, false, true);
    let err = repo.check_remote_working_branch().unwrap_err();
    assert!(
        err.to_string().to_lowercase().contains("parent"),
        "orphan commit must be rejected: {err}"
    );
}

#[test]
fn test_check_remote_working_branch_missing_rules_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = setup_remote_branch(&tmp, true, false);
    let err = repo.check_remote_working_branch().unwrap_err();
    assert!(
        err.to_string().to_lowercase().contains("rules"),
        "amputated tree must be rejected: {err}"
    );
}

/// Issue #316: a correlation entry is written and checked locally and never
/// committed. The run records its files as local ones, and the checkout of the
/// next non-offline start keeps them; an untracked regression file that was
/// not recorded (the file of a batch that could not be committed) is removed
/// by the same start.
#[test]
fn test_local_regression_entry_survives_the_next_start() {
    let tmp = tempfile::tempdir().unwrap();
    make_committed_repo(&tmp);
    let git_dir = tmp.path().join(".git");

    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.working_branch = Some("sigmacatch/20260101".to_string());
    crate::branch::create_branch(&git_dir, "sigmacatch/20260101").unwrap();

    let correlation = "regression_data/rules/win/c";
    let batch = "regression_data/rules/win/d";
    for (dir, sample) in [(correlation, "Security.evtx"), (batch, "info.yml")] {
        std::fs::create_dir_all(tmp.path().join(dir)).unwrap();
        std::fs::write(tmp.path().join(dir).join("info.yml"), "rules: []\n").unwrap();
        if sample != "info.yml" {
            std::fs::write(tmp.path().join(dir).join(sample), "sample").unwrap();
        }
    }
    repo.keep_local_files(&[
        format!("{correlation}/info.yml"),
        format!("{correlation}/Security.evtx"),
    ])
    .unwrap();

    // The next start: the working branch is created again and checked out.
    crate::branch::create_branch(&git_dir, "sigmacatch/20260101").unwrap();
    crate::plumbing::checkout_main_branch(&git_dir, tmp.path()).unwrap();

    assert!(
        tmp.path().join(correlation).join("info.yml").exists(),
        "the correlation entry must survive the next start"
    );
    assert!(tmp.path().join(correlation).join("Security.evtx").exists());
    assert!(
        !tmp.path().join(batch).exists(),
        "the files of a batch that was not committed are removed"
    );
}

/// `working_branch_oid` must reflect the local branch tip and
/// `reset_working_branch_to_commit` must move it (rollback after a failed
/// push).
#[test]
fn test_working_branch_oid_and_reset() {
    let tmp = tempfile::tempdir().unwrap();
    make_committed_repo(&tmp);
    let git_dir = tmp.path().join(".git");
    let head_oid = crate::plumbing::resolve_head(&git_dir).unwrap();

    crate::branch::create_branch(&git_dir, "sigmacatch/20260803").unwrap();
    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.working_branch = Some("sigmacatch/20260803".to_string());

    assert_eq!(
        repo.working_branch_oid().unwrap(),
        head_oid,
        "branch tip must match HEAD after creation"
    );

    let odb = crate::plumbing::open_odb(&git_dir);
    let empty_tree = write_tree_from_index(&odb, &grit_lib::index::Index::new(), "").unwrap();
    let other_oid = write_commit(&odb, empty_tree, vec![head_oid]);

    repo.reset_working_branch_to_commit(other_oid).unwrap();
    assert_eq!(
        repo.working_branch_oid().unwrap(),
        other_oid,
        "reset must move the local branch ref"
    );

    // Roll back to the original tip (simulating a failed-push rollback).
    repo.reset_working_branch_to_commit(head_oid).unwrap();
    assert_eq!(repo.working_branch_oid().unwrap(), head_oid);
}

/// A run with contrib disabled must still commit locally — only the push is
/// gated. `upload_rule_batches` produces a commit per rule with the
/// rule-specific message.
#[test]
fn test_upload_rule_batches_commits_locally_when_contrib_disabled() {
    let tmp = tempfile::tempdir().unwrap();
    make_committed_repo(&tmp);
    let git_dir = tmp.path().join(".git");
    crate::branch::create_branch(&git_dir, "sigmacatch/20260803").unwrap();

    let rel = "regression_data/rules/win/a.json";
    std::fs::create_dir_all(tmp.path().join("regression_data/rules/win")).unwrap();
    std::fs::write(tmp.path().join(rel), "{}").unwrap();

    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.working_branch = Some("sigmacatch/20260803".to_string());
    repo.set_info_user("testuser", "test@example.com");
    repo.contrib = false;

    let before = repo.working_branch_oid().unwrap();
    let rule_id = Uuid::new_v4();
    repo.upload_rule_batches(vec![(rule_id, vec![rel.to_string()])], &|| false)
        .unwrap();
    let after = repo.working_branch_oid().unwrap();
    assert_ne!(
        before, after,
        "contrib-disabled run must still commit locally"
    );
}

/// Empty file lists must not produce a commit (`git_commit` would bail with
/// "Nothing to commit" on an unchanged tree).
#[test]
fn test_upload_rule_batches_skips_empty_batches() {
    let tmp = tempfile::tempdir().unwrap();
    make_committed_repo(&tmp);
    let git_dir = tmp.path().join(".git");
    crate::branch::create_branch(&git_dir, "sigmacatch/20260803").unwrap();

    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.working_branch = Some("sigmacatch/20260803".to_string());
    repo.contrib = false;

    let before = repo.working_branch_oid().unwrap();
    let rule_id = Uuid::new_v4();
    repo.upload_rule_batches(vec![(rule_id, vec![])], &|| false)
        .unwrap();
    let after = repo.working_branch_oid().unwrap();
    assert_eq!(before, after, "empty batches must not create a commit");
}

/// A `should_abort` closure that fires must stop the batch loop after the
/// first commit: the loop polls before each subsequent commit, keeps what
/// landed, and returns Ok (the local branch is simply ahead of the remote).
#[test]
fn test_upload_rule_batches_aborts_between_commits() {
    let tmp = tempfile::tempdir().unwrap();
    make_committed_repo(&tmp);
    let git_dir = tmp.path().join(".git");
    crate::branch::create_branch(&git_dir, "sigmacatch/20260803").unwrap();

    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.working_branch = Some("sigmacatch/20260803".to_string());
    repo.contrib = false;

    let file_a = tmp.path().join("a.txt");
    std::fs::write(&file_a, b"a").unwrap();
    let file_b = tmp.path().join("b.txt");
    std::fs::write(&file_b, b"b").unwrap();

    let before = repo.working_branch_oid().unwrap();
    let rule_a = Uuid::new_v4();
    let rule_b = Uuid::new_v4();

    // Always-abort: guarded by `committed > 0`, so the first rule still
    // lands and the second is skipped.
    repo.upload_rule_batches(
        vec![
            (rule_a, vec![file_a.to_string_lossy().into()]),
            (rule_b, vec![file_b.to_string_lossy().into()]),
        ],
        &|| true,
    )
    .unwrap();

    let after = repo.working_branch_oid().unwrap();
    assert_ne!(
        before, after,
        "the first commit must have landed before the abort"
    );
}

/// `push()` must no-op (Ok) when contrib is disabled — no working branch,
/// no network needed.
#[test]
fn test_push_noop_when_contrib_disabled() {
    let mut repo = SigmaRepo::new();
    repo.contrib = false;
    assert!(repo.push().is_ok(), "contrib-disabled push must no-op");
}

#[test]
fn test_set_git_operations_enables_contrib() {
    let mut repo = SigmaRepo::new();
    repo.set_git_operations(true, true);
    assert!(repo.contrib_enabled());
}

/// In offline mode `switch_to_working_branch` must leave the worktree
/// untouched: a tracked file deleted locally for testing is not restored at
/// startup (the tree checkout/reconcile step is skipped).
#[test]
fn test_switch_to_working_branch_offline_keeps_deleted_files_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    make_committed_repo(&tmp);

    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.offline = true;
    repo.set_working_branch("sigmacatch/20260803".to_string())
        .unwrap();
    std::fs::remove_file(tmp.path().join("a.txt")).unwrap();

    repo.set_working_branch("sigmacatch/20260803".to_string())
        .unwrap();
    assert!(
        !tmp.path().join("a.txt").exists(),
        "offline startup must not restore locally deleted tracked files"
    );
}

/// Offline `init()` must be a no-op even when the repo path has no `.git`
/// at all (e.g. an extracted sigma zip): no bail, no clone, no directory
/// created — the on-disk files are used as-is.
#[test]
fn test_init_offline_noop_without_git() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("rules")).unwrap();

    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.offline = true;

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(repo.init())
        .unwrap();

    assert!(
        !tmp.path().join(".git").exists(),
        "offline init must not create a .git directory"
    );
}

/// Offline `check_remote_working_branch()` must no-op without a working
/// branch or `.git`.
#[test]
fn test_check_remote_working_branch_offline_noop() {
    let tmp = tempfile::tempdir().unwrap();
    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.offline = true;
    assert!(
        repo.check_remote_working_branch().is_ok(),
        "offline remote check must no-op even without .git or working branch"
    );
}

/// Offline `upload_rule_batches()` must no-op (data stays on disk, no
/// commit) even when no `.git` exists.
#[test]
fn test_upload_rule_batches_offline_noop_without_git() {
    let tmp = tempfile::tempdir().unwrap();
    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.offline = true;

    let rule_id = Uuid::new_v4();
    repo.upload_rule_batches(
        vec![(rule_id, vec!["regression_data/a.json".to_string()])],
        &|| false,
    )
    .unwrap();

    assert!(
        !tmp.path().join(".git").exists(),
        "offline upload must not create a .git directory"
    );
}

/// A commit failure mid-batch must roll the local branch back to its
/// pre-batch tip so no orphaned commits remain. We stage two batches:
/// the first commits a real file; the second references a path that resolves
/// to no on-disk file, so `git_add` stages nothing and `git_commit` bails
/// "Nothing to commit". The failure must roll back the first commit.
#[test]
fn test_upload_rule_batches_rolls_back_on_commit_failure() {
    let tmp = tempfile::tempdir().unwrap();
    make_committed_repo(&tmp);
    let git_dir = tmp.path().join(".git");
    crate::branch::create_branch(&git_dir, "sigmacatch/20260803").unwrap();

    let good = "regression_data/rules/win/good.json";
    std::fs::create_dir_all(tmp.path().join("regression_data/rules/win")).unwrap();
    std::fs::write(tmp.path().join(good), "{}").unwrap();
    // bad path: syntactically valid (no NUL/..) but absent on disk
    let bad = "regression_data/rules/win/missing.json".to_string();

    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.working_branch = Some("sigmacatch/20260803".to_string());
    repo.set_info_user("testuser", "test@example.com");
    repo.contrib = true;

    let before = repo.working_branch_oid().unwrap();
    let rule_a = Uuid::new_v4();
    let rule_b = Uuid::new_v4();
    let result = repo.upload_rule_batches(
        vec![(rule_a, vec![good.to_string()]), (rule_b, vec![bad])],
        &|| false,
    );

    assert!(
        result.is_err(),
        "second batch must fail (Nothing to commit)"
    );
    let after = repo.working_branch_oid().unwrap();
    assert_eq!(
        before, after,
        "first commit must be rolled back on the second batch's failure"
    );
}

#[test]
fn test_is_repo_complete_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let git_dir = tmp.path().join(".git");
    std::fs::create_dir(&git_dir).unwrap();
    assert!(!is_repo_complete(&git_dir));
}

#[test]
fn test_set_info_user() {
    let mut repo = SigmaRepo::new();
    repo.set_info_user("testuser", "test@example.com");
    assert_eq!(repo.author, "testuser");
    assert_eq!(repo.email, "test@example.com");
}

#[test]
fn test_set_info_user_empty() {
    let mut repo = SigmaRepo::new();
    repo.set_info_user("", "");
    assert_eq!(repo.author, "");
    assert_eq!(repo.email, "");
}

#[test]
fn test_set_fork_url() {
    let mut repo = SigmaRepo::new();
    assert_eq!(repo.fork_url, None);
    repo.set_fork_url("git@github.com:user/sigma.git".to_string());
    assert_eq!(
        repo.fork_url.as_deref(),
        Some("git@github.com:user/sigma.git")
    );
}

/// Build a remote ref `sigmacatch/<date>` whose commit tree contains the
/// given `regression_data` files, and return the `SigmaRepo` configured on
/// the next working branch.
fn setup_pending_branch(tmp: &tempfile::TempDir, rel_files: &[(&str, &[u8])]) -> SigmaRepo {
    make_committed_repo(tmp);
    let git_dir = tmp.path().join(".git");
    let odb = crate::plumbing::open_odb(&git_dir);
    for (rel, content) in rel_files {
        let path = tmp.path().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
    }
    let mut index = grit_lib::index::Index::new();
    crate::plumbing::add_directory_to_index(
        &git_dir,
        &tmp.path().join("regression_data"),
        tmp.path(),
        &mut index,
    )
    .unwrap();
    let tree = write_tree_from_index(&odb, &index, "").unwrap();
    let parent = crate::plumbing::resolve_head(&git_dir).unwrap();
    let remote_oid = write_commit(&odb, tree, vec![parent]);
    let remote_ref = git_dir.join("refs/remotes/origin/sigmacatch/20260807");
    std::fs::create_dir_all(remote_ref.parent().unwrap()).unwrap();
    std::fs::write(&remote_ref, format!("{remote_oid}\n")).unwrap();

    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.working_branch = Some("sigmacatch/20260808".to_string());
    repo
}

/// Rule ids committed on a pending-PR branch (not merged into main) must be
/// returned, so a fresh VM's skip set covers them. Non-`<uuid>` files are
/// ignored. Rules whose committed `.evtx` has no records (empty-export bug)
/// are excluded so they are re-captured with valid data.
#[test]
fn test_pending_regression_rule_ids_from_remote_branch() {
    let tmp = tempfile::tempdir().unwrap();
    let id1 = Uuid::new_v4();
    let id2 = Uuid::new_v4();
    let id3 = Uuid::new_v4();
    let repo = setup_pending_branch(
        &tmp,
        &[
            (
                &format!("regression_data/rules/win/a/{id1}.json"),
                b"{}".as_slice(),
            ),
            (
                &format!("regression_data/rules/win/a/{id1}.evtx"),
                include_bytes!("../../../common/core/tests/fixtures/valid-single.evtx").as_slice(),
            ),
            (
                "regression_data/rules/win/a/info.yml",
                b"test: x\n".as_slice(),
            ),
            (
                &format!("regression_data/rules/win/b/{id2}.json"),
                b"{}".as_slice(),
            ),
            (
                "regression_data/rules/win/b/info.yml",
                b"test: x\n".as_slice(),
            ),
            (
                "regression_data/rules/win/b/not-a-rule.txt",
                b"x".as_slice(),
            ),
            (
                &format!("regression_data/rules/win/c/{id3}.json"),
                b"{}".as_slice(),
            ),
            (
                &format!("regression_data/rules/win/c/{id3}.evtx"),
                b"x".as_slice(),
            ),
            (
                "regression_data/rules/win/c/info.yml",
                b"test: x\n".as_slice(),
            ),
        ],
    );

    let mut ids = repo.pending_regression_rule_ids(has_evtx_header).unwrap();
    ids.sort();
    let mut expected = vec![id1, id2];
    expected.sort();
    assert_eq!(ids, expected);
}

/// No `sigmacatch/*` remote refs → empty skip source (fresh fork, fresh day).
#[test]
fn test_pending_regression_rule_ids_empty_without_branches() {
    let tmp = tempfile::tempdir().unwrap();
    make_committed_repo(&tmp);
    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.working_branch = Some("sigmacatch/20260808".to_string());

    assert!(
        repo.pending_regression_rule_ids(has_evtx_header)
            .unwrap()
            .is_empty(),
        "no remote sigmacatch/* branches must yield no pending ids"
    );
}

/// Two pending branches that share a rule id must dedupe (HashSet union).
#[test]
fn test_pending_regression_rule_ids_dedupes_across_branches() {
    let tmp = tempfile::tempdir().unwrap();
    let id = Uuid::new_v4();
    let rel = format!("regression_data/rules/win/a/{id}.json");
    setup_pending_branch(
        &tmp,
        &[
            (&rel, b"{}".as_slice()),
            ("regression_data/rules/win/a/info.yml", b"x".as_slice()),
        ],
    );

    let git_dir = tmp.path().join(".git");
    let first_ref = git_dir.join("refs/remotes/origin/sigmacatch/20260807");
    let oid = std::fs::read_to_string(&first_ref).unwrap();
    let second_ref = git_dir.join("refs/remotes/origin/sigmacatch/20260806");
    std::fs::create_dir_all(second_ref.parent().unwrap()).unwrap();
    std::fs::write(&second_ref, oid).unwrap();

    let mut repo = SigmaRepo::new();
    repo.repo_path = tmp.path().to_path_buf();
    repo.working_branch = Some("sigmacatch/20260808".to_string());

    let ids = repo.pending_regression_rule_ids(has_evtx_header).unwrap();
    assert_eq!(
        ids.len(),
        1,
        "shared rule id across branches must dedupe, got: {ids:?}"
    );
    assert!(ids.contains(&id));
}
