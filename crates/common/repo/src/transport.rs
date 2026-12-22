// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Transport layer: SSH with key-based auth only.
//!
//! Sigmacatch never handles GitHub credentials. Clone, fetch and push all go
//! through the system `ssh` binary (SSH agent, or `git.ssh_key_path` wired via
//! `~/.ssh/config`), so there is no token to configure, store or leak.

use tracing::{info, warn};

/// Hide credentials embedded in a URL before logging it.
pub(crate) fn sanitize_url(url: &str) -> String {
    if let Some(at_pos) = url.find('@')
        && let Some(scheme_end) = url[..at_pos].find("://")
    {
        let prefix = &url[..scheme_end + 3];
        return format!("{}<redacted>@{}", prefix, &url[at_pos + 1..]);
    }
    url.to_string()
}

/// Convert an HTTPS GitHub URL to SSH format.
/// e.g. `https://github.com/user/repo.git` → `git@github.com:user/repo.git`
///
/// Kept for repositories cloned before the SSH-only switch: their `.git/config`
/// still carries an HTTPS `origin`, and every transport path converts it on
/// read. Returns `None` if the URL is not a valid GitHub HTTPS URL, contains
/// path traversal, or contains characters that would allow SSH command
/// injection.
pub fn https_to_ssh_url(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://github.com/")?;
    if rest.contains("..") || rest.contains([' ', '\t', '\n', '\r']) {
        return None;
    }
    // Allow one or two '/' for user/repo or org/subgroup/repo patterns
    let slash_count = rest.split('/').count() - 1;
    if !(1..=2).contains(&slash_count) {
        return None;
    }
    let repo = rest.strip_suffix(".git").unwrap_or(rest);
    // Reject if the repo name contains shell-special characters
    if repo.chars().any(|c| {
        [
            '\'', '"', '$', '`', '\\', '!', '&', '|', ';', '(', ')', '{', '}', '[', ']', '<', '>',
            '#',
        ]
        .contains(&c)
    }) {
        return None;
    }
    Some(format!("git@github.com:{}.git", repo))
}

/// Git environment variables that choose the ssh program, which sigmacatch
/// does not honour: repositories are opened with an explicit environment
/// (`plumbing::repo_options`: empty, `GIT_SSH=ssh` pinned), so the transport
/// runs the `ssh` binary from `PATH` (OpenSSH on Linux/macOS, the Windows
/// OpenSSH client or Git for Windows) with the key wired through
/// `~/.ssh/config`, even if grit-lib's defaults change. `core.sshCommand` in
/// the clone's config is the one override grit-lib still reads.
const IGNORED_SSH_OVERRIDES: [&str; 2] = ["GIT_SSH", "GIT_SSH_COMMAND"];

/// The [`IGNORED_SSH_OVERRIDES`] that `var` reports as set and non-empty.
fn ignored_ssh_overrides(var: impl Fn(&str) -> Option<String>) -> Vec<&'static str> {
    IGNORED_SSH_OVERRIDES
        .into_iter()
        .filter(|name| var(name).is_some_and(|value| !value.is_empty()))
        .collect()
}

/// Warn about each variable of [`IGNORED_SSH_OVERRIDES`] that `var` reports
/// set and non-empty.
fn warn_ignored_overrides(var: impl Fn(&str) -> Option<String>) {
    for name in ignored_ssh_overrides(var) {
        warn!(
            "{name} is set but ignored: sigmacatch runs the `ssh` binary; \
             set git.ssh_key_path or use ~/.ssh/config instead"
        );
    }
}

/// Ensure `~/.ssh/config` disables host-key verification and points to the
/// SSH private key.
///
/// `ssh.exe` on Windows prompts for host-key confirmation by default when the
/// host is not in `known_hosts`. In a headless / CI context this prompt blocks
/// the process. Writing a `~/.ssh/config` with `StrictHostKeyChecking no`
/// suppresses the prompt without requiring a POSIX shell (unlike
/// `GIT_SSH_COMMAND`).
///
/// On Windows, `UserKnownHostsFile` is set to `NUL` (not `/dev/null`) so that
/// the known-hosts file is discarded without causing a permission error.
///
/// The function is idempotent: if the config already contains the required
/// directives it returns `Ok(())` immediately.
pub fn ensure_ssh_host_config(ssh_key_path: Option<&str>) -> crate::Result<()> {
    // `var_os`: a non-UTF-8 value is still an override the user set.
    let set = |name: &str| std::env::var_os(name).map(|v| v.to_string_lossy().into_owned());
    warn_ignored_overrides(set);
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_default();
    let ssh_dir = std::path::Path::new(&home).join(".ssh");
    let config_path = ssh_dir.join("config");

    let known_hosts_directive = if cfg!(windows) {
        "UserKnownHostsFile NUL"
    } else {
        "UserKnownHostsFile /dev/null"
    };

    if config_path.exists() {
        let content = std::fs::read_to_string(&config_path)?;
        if content.contains("StrictHostKeyChecking no") && content.contains(known_hosts_directive) {
            // If a key was previously configured, keep it; otherwise the caller
            // needs a fresh write below.
            if let Some(key) = ssh_key_path {
                if content.contains(&format!("IdentityFile {}", key)) {
                    return Ok(());
                }
            } else if !content.contains("IdentityFile") {
                return Ok(());
            }
        }
    }

    std::fs::create_dir_all(&ssh_dir)?;
    let mut content = String::new();
    if config_path.exists() {
        content = std::fs::read_to_string(&config_path)?;
        if !content.ends_with('\n') {
            content.push('\n');
        }
    }
    content.push_str("Host *\n");
    content.push_str("    StrictHostKeyChecking no\n");
    content.push_str(&format!("    {known_hosts_directive}\n"));
    if let Some(key) = ssh_key_path {
        content.push_str(&format!("    IdentityFile {key}\n"));
    }
    let tmp_path = ssh_dir.join("config.tmp");
    std::fs::write(&tmp_path, &content)?;
    std::fs::rename(&tmp_path, &config_path)?;
    let key_suffix = if let Some(key) = ssh_key_path {
        format!(", IdentityFile {key}")
    } else {
        String::new()
    };
    info!(
        "Wrote SSH host-config to {:?} (StrictHostKeyChecking no, {}{})",
        config_path, known_hosts_directive, key_suffix
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_url_with_at() {
        let url = "https://user:token@github.com/foo/bar.git";
        let result = sanitize_url(url);
        assert_eq!(result, "https://<redacted>@github.com/foo/bar.git");
    }

    #[test]
    fn test_sanitize_url_without_at() {
        let url = "https://github.com/foo/bar.git";
        let result = sanitize_url(url);
        assert_eq!(result, url);
    }

    #[test]
    fn test_sanitize_url_empty() {
        let result = sanitize_url("");
        assert_eq!(result, "");
    }

    #[test]
    fn test_https_to_ssh_url_accepts_user_repo() {
        assert_eq!(
            https_to_ssh_url("https://github.com/user/repo.git").as_deref(),
            Some("git@github.com:user/repo.git")
        );
        // The `.git` suffix is normalized away and re-added.
        assert_eq!(
            https_to_ssh_url("https://github.com/user/repo").as_deref(),
            Some("git@github.com:user/repo.git")
        );
    }

    #[test]
    fn test_https_to_ssh_url_accepts_subgroup() {
        assert_eq!(
            https_to_ssh_url("https://github.com/org/subgroup/repo.git").as_deref(),
            Some("git@github.com:org/subgroup/repo.git")
        );
    }

    #[test]
    fn test_https_to_ssh_url_rejects_non_github() {
        assert_eq!(https_to_ssh_url("https://gitlab.com/user/repo.git"), None);
        assert_eq!(https_to_ssh_url("http://github.com/user/repo.git"), None);
        assert_eq!(https_to_ssh_url("github.com/user/repo.git"), None);
    }

    #[test]
    fn test_https_to_ssh_url_rejects_bad_slash_counts() {
        // 0 slashes: not user/repo
        assert_eq!(https_to_ssh_url("https://github.com/repo"), None);
        // 3+ slashes: deeper nesting is not a valid repo path
        assert_eq!(https_to_ssh_url("https://github.com/a/b/c/d"), None);
    }

    #[test]
    fn test_https_to_ssh_url_rejects_traversal_and_whitespace() {
        assert_eq!(https_to_ssh_url("https://github.com/user/../etc"), None);
        assert_eq!(https_to_ssh_url("https://github.com/user/re po.git"), None);
        assert_eq!(https_to_ssh_url("https://github.com/user/repo\t.git"), None);
        assert_eq!(
            https_to_ssh_url("https://github.com/user/repo\r\n.git"),
            None
        );
    }

    #[test]
    fn test_https_to_ssh_url_rejects_shell_metacharacters() {
        for ch in ['\'', '"', '$', '`', '\\', '!', '&', '|', ';', '(', ')', '#'] {
            let url = format!("https://github.com/user/re{ch}po.git");
            assert_eq!(
                https_to_ssh_url(&url),
                None,
                "must reject {ch:?} in {url:?}"
            );
        }
    }

    // Rust test threads share one environment, so every test that mutates
    // `HOME` takes this lock.
    use crate::tests::ENV_LOCK;

    #[test]
    fn ignored_ssh_overrides_lists_the_set_variables() {
        let env = |set: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                set.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert!(ignored_ssh_overrides(env(&[])).is_empty());
        assert!(ignored_ssh_overrides(env(&[("GIT_SSH", "")])).is_empty());
        assert_eq!(
            ignored_ssh_overrides(env(&[("GIT_SSH_COMMAND", "ssh -v"), ("GIT_SSH", "plink")])),
            ["GIT_SSH", "GIT_SSH_COMMAND"]
        );
    }

    /// A subscriber that records the formatted `message` field of every
    /// event, without a subscriber crate.
    struct CaptureSubscriber(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    struct CaptureMessages<'a>(&'a std::sync::Mutex<Vec<String>>);

    impl tracing::field::Visit for CaptureMessages<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0.lock().unwrap().push(format!("{value:?}"));
            }
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "message" {
                self.0.lock().unwrap().push(value.to_string());
            }
        }
    }

    impl tracing::Subscriber for CaptureSubscriber {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            event.record(&mut CaptureMessages(&self.0));
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn test_ensure_ssh_host_config_warns_for_ignored_overrides() {
        let messages = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let set = |name: &str| match name {
            "GIT_SSH" => Some("plink".to_string()),
            "GIT_SSH_COMMAND" => Some("ssh -v".to_string()),
            _ => None,
        };
        tracing::subscriber::with_default(CaptureSubscriber(messages.clone()), || {
            warn_ignored_overrides(set)
        });
        let messages = messages.lock().unwrap();
        assert_eq!(messages.len(), 2, "{messages:?}");
        assert!(
            messages
                .iter()
                .any(|m| m.contains("GIT_SSH is set but ignored")),
            "{messages:?}"
        );
        assert!(
            messages
                .iter()
                .any(|m| m.contains("GIT_SSH_COMMAND is set but ignored")),
            "{messages:?}"
        );
    }

    #[test]
    fn test_warn_ignored_overrides_is_silent_without_the_variables() {
        let messages = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        tracing::subscriber::with_default(CaptureSubscriber(messages.clone()), || {
            warn_ignored_overrides(|_| None)
        });
        assert!(messages.lock().unwrap().is_empty());
    }

    #[test]
    fn test_ensure_ssh_host_config_writes_and_is_idempotent() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        // SAFETY: the ENV_LOCK guard serializes every environment access in
        // this test binary; the tempdir outlives the calls that read HOME.
        unsafe {
            std::env::set_var("USERPROFILE", tmp.path());
            std::env::set_var("HOME", tmp.path());
        }

        let config = tmp.path().join(".ssh").join("config");
        ensure_ssh_host_config(None).unwrap();
        assert!(config.exists(), "fresh home must gain a .ssh/config");
        let first = std::fs::read_to_string(&config).unwrap();
        assert!(first.contains("StrictHostKeyChecking no"), "got:\n{first}");
        #[cfg(not(windows))]
        assert!(
            first.contains("UserKnownHostsFile /dev/null"),
            "got:\n{first}"
        );
        #[cfg(windows)]
        assert!(first.contains("UserKnownHostsFile NUL"), "got:\n{first}");

        // Idempotent: a second call with the same arguments rewrites nothing.
        ensure_ssh_host_config(None).unwrap();
        assert_eq!(
            std::fs::read_to_string(&config).unwrap(),
            first,
            "idempotent call must not rewrite the config"
        );

        // A new key path forces a rewrite that carries the IdentityFile.
        let key = tmp.path().join("id_ed25519");
        std::fs::write(&key, b"key").unwrap();
        ensure_ssh_host_config(Some(key.to_str().unwrap())).unwrap();
        let with_key = std::fs::read_to_string(&config).unwrap();
        assert!(
            with_key.contains(&format!("IdentityFile {}", key.display())),
            "got:\n{with_key}"
        );
        // And now that call is idempotent too.
        ensure_ssh_host_config(Some(key.to_str().unwrap())).unwrap();
        assert_eq!(std::fs::read_to_string(&config).unwrap(), with_key);
    }

    #[test]
    fn test_ensure_ssh_host_config_preserves_existing_content() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        // SAFETY: the ENV_LOCK guard serializes every environment access in
        // this test binary; the tempdir outlives the calls that read HOME.
        unsafe {
            std::env::set_var("USERPROFILE", tmp.path());
            std::env::set_var("HOME", tmp.path());
        }

        let ssh_dir = tmp.path().join(".ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        let config = ssh_dir.join("config");
        // A pre-existing config without the required directives must be
        // preserved (appended to), not clobbered.
        std::fs::write(&config, "Host github.com\n    Port 22\n").unwrap();
        ensure_ssh_host_config(None).unwrap();
        let content = std::fs::read_to_string(&config).unwrap();
        assert!(
            content.starts_with("Host github.com\n    Port 22"),
            "got:\n{content}"
        );
        assert!(
            content.contains("StrictHostKeyChecking no"),
            "got:\n{content}"
        );
    }
}
