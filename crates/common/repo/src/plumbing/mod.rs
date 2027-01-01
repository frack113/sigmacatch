// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Plumbing layer — raw git operations on top of grit-lib.
//!
//! Mirrors the architecture documented in the crate root:
//!   Plumbing → Raw git ops: Odb, Index, commit, checkout, refs

mod atomic;
pub(crate) mod checkout;
pub(crate) mod clone;
pub(crate) mod commit;
pub(crate) mod deadline;
pub(crate) mod fetch;
pub(crate) mod index;
pub(crate) mod init;
mod long_path;
pub(crate) mod merge;
pub(crate) mod pack;
pub(crate) mod push;
pub(crate) mod refs;

/// Repository options for every grit-lib `Repository::open` in sigmacatch.
///
/// The environment is explicit: empty (no `GIT_SSH`/`GIT_SSH_COMMAND` from the
/// user's process reaches grit-lib) with `GIT_SSH` pinned to `ssh`. grit-lib's
/// `SshCommand::Auto` therefore resolves to the `ssh` program from `PATH` even
/// if its defaults change; an explicit `core.sshCommand` in the clone's
/// `.git/config` still wins, as Git's own precedence and the transport
/// warning promise.
pub(crate) fn repo_options() -> grit_lib::prelude::RepositoryOptions {
    use grit_lib::prelude::{Environment, RepositoryOptions};
    let environment = Environment::empty().with_var("GIT_SSH", "ssh");
    RepositoryOptions::with_environment(environment)
}

pub(crate) use atomic::StagedFile;
pub(crate) use atomic::replace_file;
pub(crate) use checkout::{checkout_main_branch, open_odb, record_local_files};
pub(crate) use clone::setup_sparse_checkout;
pub(crate) use commit::{commit_tree, write_commit};
pub(crate) use fetch::{
    discover_and_fetch, fetch_options_for_branches, fetch_options_for_shallow_clone,
    fetch_options_for_sigmacatch_namespace, fetch_options_for_unshallow, fetch_remote,
};
pub(crate) use index::{
    PatchTreeError, add_directory_to_index, add_file_to_index, add_tree_to_index, patch_tree,
    write_index_for_tree,
};
pub(crate) use init::init_repo;
pub(crate) use long_path::long_path;
pub(crate) use pack::pack_loose_objects;
pub(crate) use push::push_branch;
pub(crate) use refs::{
    compare_tips, fast_forward_local_branch, list_sigmacatch_remote_refs, read_loose_or_packed_ref,
    read_remote_url_from_config, resolve_head, set_head_after_fetch, symbolic_ref_target,
};

#[cfg(test)]
mod tests {
    use super::repo_options;

    #[test]
    fn repo_options_pin_the_ssh_program() {
        let env = repo_options().environment;
        assert_eq!(
            env.var_os("GIT_SSH").as_deref(),
            Some(std::ffi::OsStr::new("ssh"))
        );
        assert_eq!(env.var_os("GIT_SSH_COMMAND"), None);
    }
}
