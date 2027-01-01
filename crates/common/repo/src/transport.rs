// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Transport layer: SSH with key-based auth only.
//!
//! Sigmacatch never handles GitHub credentials. Clone, fetch and push all go
//! through the system `ssh` binary (SSH agent, or `git.ssh_key_path` wired via
//! `~/.ssh/config`), so there is no token to configure, store or leak.

use std::collections::HashMap;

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

/// Host of the SSH URL of a git remote, `git@host:owner/repo.git`,
/// `host:owner/repo.git` or `ssh://[user@]host[:port]/owner/repo.git`; `None`
/// for anything else (a local path, an HTTPS URL, an empty host).
fn ssh_url_host(url: &str) -> Option<&str> {
    let url = url.trim();
    let host = match url.strip_prefix("ssh://") {
        // `ssh:///path` names a local path: no authority.
        Some(rest) if !rest.starts_with('/') => {
            rest.split(['/', ':']).next()?.rsplit('@').next()?
        }
        Some(_) => return None,
        // scp-like `host:path` or `user@host:path`: no slash before the colon
        // (a path such as `/srv/git/sigma` or `C:\repo` is not a remote).
        None => {
            let (authority, _) = url.split_once(':')?;
            if url.contains("://") || authority.contains('/') || url.contains('\\') {
                return None;
            }
            authority.rsplit('@').next()?
        }
    };
    (!host.is_empty() && !host.contains('@')).then_some(host)
}

/// First line of the block sigmacatch owns in the user's `~/.ssh/config`.
const BLOCK_BEGIN: &str = "# sigmacatch: begin — applies to the hosts named below only; delete up to the end marker to undo";
/// Last line of the block sigmacatch owns.
const BLOCK_END: &str = "# sigmacatch: end";

/// One `Host` or `Match` block of an ssh config file.
#[derive(Debug, PartialEq, Eq)]
struct HostBlock {
    /// `Host` patterns; empty for a `Match` block, whose condition is not
    /// evaluated here.
    patterns: Vec<String>,
    /// Options, lowercased name → value.
    options: HashMap<String, String>,
}

impl HostBlock {
    /// Whether the block applies to `host`. A `Match` block may, so it does.
    fn applies_to(&self, host: &str) -> bool {
        if self.patterns.is_empty() {
            return true;
        }
        let host = host.to_ascii_lowercase();
        let matches = |pattern: &str| {
            let (negated, pattern) = match pattern.strip_prefix('!') {
                Some(pattern) => (true, pattern),
                None => (false, pattern),
            };
            (negated, glob(&pattern.to_ascii_lowercase(), &host))
        };
        let mut applies = false;
        for (negated, matched) in self.patterns.iter().map(|p| matches(p)) {
            // A matching negated pattern excludes the host, whatever the
            // other patterns say.
            if matched && negated {
                return false;
            }
            applies |= matched;
        }
        applies
    }
}

/// `pattern` against `text`, with the ssh wildcards `*` (any run of
/// characters) and `?` (one character); both lowercased.
fn glob(pattern: &str, text: &str) -> bool {
    fn glob(pattern: &[u8], text: &[u8]) -> bool {
        match pattern {
            [] => text.is_empty(),
            [b'*', rest @ ..] => {
                glob(rest, text) || (!text.is_empty() && glob(pattern, &text[1..]))
            }
            [b'?', rest @ ..] => !text.is_empty() && glob(rest, &text[1..]),
            [byte, rest @ ..] => text.first() == Some(byte) && glob(rest, &text[1..]),
        }
    }
    glob(pattern.as_bytes(), text.as_bytes())
}

/// The `Host`/`Match` blocks of an ssh config file, in order. A keyword that
/// starts a line opens a block; an indented line is one of its options.
fn host_blocks(content: &str) -> Vec<HostBlock> {
    let mut blocks: Vec<HostBlock> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (keyword, value) = match trimmed.split_once(char::is_whitespace) {
            Some((keyword, value)) => (keyword.to_ascii_lowercase(), value.trim()),
            None => (trimmed.to_ascii_lowercase(), ""),
        };
        let opens_block =
            !line.starts_with([' ', '\t']) && matches!(keyword.as_str(), "host" | "match");
        if opens_block {
            blocks.push(HostBlock {
                patterns: if keyword == "host" {
                    value.split_whitespace().map(str::to_string).collect()
                } else {
                    Vec::new()
                },
                options: HashMap::new(),
            });
        } else if let Some(block) = blocks.last_mut() {
            block.options.insert(keyword, value.to_string());
        }
    }
    blocks
}

/// Position of the first line of `content`, from `from` on, that starts with
/// `marker`.
fn line_starting_with(content: &str, from: usize, marker: &str) -> Option<usize> {
    (from..content.len())
        .filter(|&at| at == 0 || content.as_bytes()[at - 1] == b'\n')
        .find(|&at| content[at..].starts_with(marker))
}

/// `content` without the block sigmacatch owns: both markers, and the blank
/// line that separated it from the user's lines. `None` when the file holds
/// no complete block of sigmacatch.
fn without_own_block(content: &str) -> Option<String> {
    let begin = line_starting_with(content, 0, BLOCK_BEGIN)?;
    let end = line_starting_with(content, begin + BLOCK_BEGIN.len(), BLOCK_END)? + BLOCK_END.len();
    let mut kept = content[..begin].to_string();
    // The blank line before the marker separated the block from the user's
    // lines; it is not the user's.
    if kept.ends_with("\n\n") {
        kept.pop();
    }
    kept.push_str(content[end..].strip_prefix('\n').unwrap_or(&content[end..]));
    Some(kept)
}

/// The block sigmacatch appends to the user's `~/.ssh/config`: the hosts of
/// its remotes only. `hosts` must not be empty.
fn own_block(hosts: &[&str], key: Option<&str>, disable_host_key_checking: bool) -> String {
    let discarded = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut block = format!("{BLOCK_BEGIN}\nHost {}\n", hosts.join(" "));
    if disable_host_key_checking {
        block.push_str("    StrictHostKeyChecking no\n");
        block.push_str(&format!("    UserKnownHostsFile {discarded}\n"));
    }
    if let Some(key) = key {
        block.push_str(&format!("    IdentityFile {key}\n"));
    }
    block.push_str(BLOCK_END);
    block
}

/// Add to the user's `~/.ssh/config` what the SSH connections to the hosts of
/// `urls` need: `ssh_key_path` as an identity, and no host-key prompt for a
/// run without a terminal.
///
/// One delimited block is written, for the hosts of `urls` and nothing else;
/// the rest of the file is left byte-exact. The block is the last one of the
/// file: ssh keeps the first value of an option for a host, so the user's
/// blocks always decide before it, and the check below only holds while
/// nothing of the user's follows it. Host-key checking is turned off there
/// because `ssh` asks to confirm an unknown host key, which a run without a
/// terminal cannot answer. When an earlier block of the file already decides
/// host-key checking for a host, nothing is written for it and a warning says
/// that the connection may still ask. A `Host *` block that turns host-key
/// checking off for every host, which sigmacatch 0.13 and earlier wrote, is
/// reported and left alone.
pub fn ensure_ssh_host_config(ssh_key_path: Option<&str>, urls: &[String]) -> crate::Result<()> {
    // `var_os`: a non-UTF-8 value is still an override the user set.
    let set = |name: &str| std::env::var_os(name).map(|v| v.to_string_lossy().into_owned());
    warn_ignored_overrides(set);
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_default();
    let ssh_dir = std::path::Path::new(&home).join(".ssh");
    let config_path = ssh_dir.join("config");

    let mut hosts: Vec<&str> = Vec::new();
    for url in urls {
        if let Some(host) = ssh_url_host(url)
            && !hosts.contains(&host)
        {
            hosts.push(host);
        }
    }
    let existing = match std::fs::read_to_string(&config_path) {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };
    let users = without_own_block(&existing).unwrap_or_else(|| existing.clone());
    let blocks = host_blocks(&users);

    let mut unchecked = Vec::new();
    for host in &hosts {
        let checking = blocks
            .iter()
            .filter(|block| block.applies_to(host))
            .find_map(|block| block.options.get("stricthostkeychecking"))
            .map(|setting| setting.to_ascii_lowercase());
        match checking.as_deref() {
            // Already off: nothing to add for this host.
            Some("no" | "off") => {}
            Some(setting) => warn!(
                "~/.ssh/config sets StrictHostKeyChecking {setting} for {host}: sigmacatch leaves \
                 it, and the first connection may ask to confirm the host key"
            ),
            None => unchecked.push(*host),
        }
    }
    if let Some(patterns) = blocks
        .iter()
        .filter(|block| {
            matches!(
                block
                    .options
                    .get("stricthostkeychecking")
                    .map(String::as_str),
                Some("no" | "off")
            )
        })
        .find(|block| block.patterns.iter().any(|pattern| pattern == "*"))
        .map(|block| block.patterns.join(" "))
    {
        warn!(
            "~/.ssh/config turns host-key checking off for every host ({patterns} with \
             StrictHostKeyChecking no): sigmacatch 0.13 and earlier wrote such a block; \
             remove it unless you set it yourself"
        );
    }

    let block = if hosts.is_empty() || (unchecked.is_empty() && ssh_key_path.is_none()) {
        String::new()
    } else {
        own_block(&hosts, ssh_key_path, !unchecked.is_empty())
    };
    let mut content = users;
    if !block.is_empty() {
        if !content.is_empty() {
            if !content.ends_with('\n') {
                content.push('\n');
            }
            content.push('\n');
        }
        content.push_str(&block);
        content.push('\n');
    }
    if content == existing {
        return Ok(());
    }
    std::fs::create_dir_all(&ssh_dir)?;
    let tmp_path = ssh_dir.join("config.tmp");
    std::fs::write(&tmp_path, &content)?;
    std::fs::rename(&tmp_path, &config_path)?;
    let key = ssh_key_path
        .map(|key| format!(", IdentityFile {key}"))
        .unwrap_or_default();
    match (unchecked.is_empty(), hosts.is_empty()) {
        (true, true) => info!("Removed the sigmacatch block from {:?}", config_path),
        (_, false) => info!(
            "Wrote an SSH config block for {} to {:?} ({}{key})",
            hosts.join(" "),
            config_path,
            if unchecked.is_empty() {
                "host-key checking left as the user set it"
            } else {
                "StrictHostKeyChecking no"
            }
        ),
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const GITHUB: &str = "git@github.com:SigmaHQ/sigma.git";
    const SELF_HOSTED: &str = "ssh://git@git.example.com:2222/SigmaHQ/sigma.git";

    /// Point HOME at `dir` for the rest of the test. Rust test threads share
    /// one environment: the caller holds `ENV_LOCK`.
    fn use_home(dir: &std::path::Path) {
        // SAFETY: the ENV_LOCK guard serializes every environment access in
        // this test binary; the tempdir outlives the calls that read HOME.
        unsafe {
            std::env::set_var("USERPROFILE", dir);
            std::env::set_var("HOME", dir);
        }
    }

    fn read(dir: &std::path::Path) -> String {
        std::fs::read_to_string(dir.join(".ssh").join("config")).unwrap()
    }

    /// The warnings logged while `f` runs.
    /// Captured for other test modules of the crate too.
    pub(crate) fn warnings_while(f: impl FnOnce()) -> Vec<String> {
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        tracing::subscriber::with_default(CaptureSubscriber(events.clone()), f);
        let events = events.lock().unwrap();
        events
            .iter()
            .filter(|event| event.level == tracing::Level::WARN)
            .map(|event| event.message.clone())
            .collect()
    }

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

    #[test]
    fn test_ssh_url_host() {
        assert_eq!(ssh_url_host(GITHUB), Some("github.com"));
        assert_eq!(ssh_url_host(SELF_HOSTED), Some("git.example.com"));
        assert_eq!(
            ssh_url_host(" gitlab.com:SigmaHQ/sigma.git "),
            Some("gitlab.com")
        );
        assert_eq!(
            ssh_url_host("ssh://gitlab.com/SigmaHQ/sigma.git"),
            Some("gitlab.com")
        );
        assert_eq!(ssh_url_host("/srv/git/sigma"), None);
        assert_eq!(ssh_url_host("https://github.com/SigmaHQ/sigma"), None);
        assert_eq!(ssh_url_host("git@:SigmaHQ/sigma.git"), None);
        assert_eq!(ssh_url_host("ssh:///SigmaHQ/sigma.git"), None);
        assert_eq!(ssh_url_host("local.git"), None);
        assert_eq!(ssh_url_host("C:\\repo"), None);
        assert_eq!(ssh_url_host(""), None);
    }

    #[test]
    fn test_glob_matches_the_ssh_wildcards() {
        assert!(glob("github.com", "github.com"));
        assert!(glob("*.example.com", "git.example.com"));
        assert!(!glob("*.example.com", "example.com"));
        assert!(glob("g?t?ub.com", "github.com"));
        assert!(!glob("github.com", "git.github.com"));
        assert!(glob("*", "anything.example"));
        assert!(glob("git*com", "github.com"));
        assert!(!glob("git*org", "github.com"));
    }

    #[test]
    fn test_host_blocks_follow_the_file_structure() {
        let blocks = host_blocks(
            "# a comment\nHost github.com git.example.com\n    User git\n\nHost *.internal !bad.internal\n\tPort 22\nmatch host x\n    Port 2222\n",
        );
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0].patterns, ["github.com", "git.example.com"]);
        assert_eq!(blocks[0].options["user"], "git");
        assert!(blocks[0].applies_to("GIT.EXAMPLE.COM"));
        assert!(!blocks[0].applies_to("other.example"));
        assert_eq!(blocks[1].options["port"], "22");
        assert!(blocks[1].applies_to("good.internal"));
        assert!(
            !blocks[1].applies_to("bad.internal"),
            "a negated pattern excludes"
        );
        assert!(!blocks[1].applies_to("example.com"));
        assert!(blocks[2].applies_to("anything"), "a Match block may apply");
        assert_eq!(blocks[2].options["port"], "2222");
    }

    #[test]
    fn test_without_own_block_keeps_the_user_lines() {
        let users = "Host internal\n    Port 2222\n";
        let file = format!(
            "{users}\n{BLOCK_BEGIN}\nHost github.com\n    Port 443\n{BLOCK_END}\nHost after\n    Port 1\n"
        );
        // The block and its separating blank line go; what follows stays.
        assert_eq!(
            without_own_block(&file).as_deref(),
            Some("Host internal\n    Port 2222\nHost after\n    Port 1\n")
        );
        let unmarked = format!("{users}\nHost github.com\n    Port 443\n{BLOCK_END}\n");
        assert_eq!(
            without_own_block(&unmarked),
            None,
            "no begin marker: not ours"
        );
        assert_eq!(without_own_block(""), None);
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

    /// A subscriber that records the level and the formatted `message` field
    /// of every event, without a subscriber crate.
    pub(crate) struct Captured {
        pub(crate) level: tracing::Level,
        pub(crate) message: String,
    }

    pub(crate) struct CaptureSubscriber(std::sync::Arc<std::sync::Mutex<Vec<Captured>>>);

    struct CaptureMessages<'a>(&'a std::sync::Mutex<Vec<Captured>>, tracing::Level);

    impl tracing::field::Visit for CaptureMessages<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0.lock().unwrap().push(Captured {
                    level: self.1,
                    message: format!("{value:?}"),
                });
            }
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "message" {
                self.0.lock().unwrap().push(Captured {
                    level: self.1,
                    message: value.to_string(),
                });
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
            let mut visitor = CaptureMessages(&self.0, *event.metadata().level());
            event.record(&mut visitor);
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn test_ensure_ssh_host_config_warns_for_ignored_overrides() {
        let set = |name: &str| match name {
            "GIT_SSH" => Some("plink".to_string()),
            "GIT_SSH_COMMAND" => Some("ssh -v".to_string()),
            _ => None,
        };
        let warnings = warnings_while(|| warn_ignored_overrides(set));
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings
                .iter()
                .any(|m| m.contains("GIT_SSH is set but ignored")),
            "{warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|m| m.contains("GIT_SSH_COMMAND is set but ignored")),
            "{warnings:?}"
        );
    }

    #[test]
    fn test_warn_ignored_overrides_is_silent_without_the_variables() {
        assert!(warnings_while(|| warn_ignored_overrides(|_| None)).is_empty());
    }

    #[test]
    fn test_ensure_ssh_host_config_writes_and_is_idempotent() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        use_home(tmp.path());
        let urls = [GITHUB.to_string()];

        ensure_ssh_host_config(None, &urls).unwrap();
        let first = read(tmp.path());
        assert_eq!(
            first,
            format!(
                "{BLOCK_BEGIN}\nHost github.com\n    StrictHostKeyChecking no\n    {}\n{BLOCK_END}\n",
                if cfg!(windows) {
                    "UserKnownHostsFile NUL"
                } else {
                    "UserKnownHostsFile /dev/null"
                }
            )
        );
        assert!(!first.contains("Host *"));

        // Idempotent: a second call with the same arguments rewrites nothing.
        ensure_ssh_host_config(None, &urls).unwrap();
        assert_eq!(
            read(tmp.path()),
            first,
            "an idempotent call must not rewrite the file"
        );

        // A new key path replaces the block with one that carries the key.
        let key = tmp.path().join("id_ed25519");
        std::fs::write(&key, b"key").unwrap();
        let key = key.to_str().unwrap();
        ensure_ssh_host_config(Some(key), &urls).unwrap();
        let with_key = read(tmp.path());
        assert!(
            with_key.contains(&format!("    IdentityFile {key}\n")),
            "got:\n{with_key}"
        );
        assert_eq!(with_key.matches(BLOCK_BEGIN).count(), 1, "one block only");
        assert_eq!(
            read(tmp.path()),
            with_key,
            "a repeated call must not rewrite the file"
        );

        // A removed key goes back to the block without it, still one block.
        ensure_ssh_host_config(None, &urls).unwrap();
        assert_eq!(read(tmp.path()), first);
    }

    #[test]
    fn test_ensure_ssh_host_config_preserves_the_user_lines_byte_for_byte() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        use_home(tmp.path());
        let ssh_dir = tmp.path().join(".ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        let users = "Host internal\n    Port 2222\n    User admin\n\nHost github.com\n    User git";
        std::fs::write(ssh_dir.join("config"), users).unwrap();

        ensure_ssh_host_config(None, &[GITHUB.to_string()]).unwrap();
        let content = read(tmp.path());
        assert!(
            content.starts_with(&format!("{users}\n\n")),
            "the user's lines must stay first and unchanged, got:\n{content}"
        );
        assert_eq!(content.matches("Host github.com\n").count(), 2, "{content}");
        assert!(content.ends_with(&format!("{BLOCK_END}\n")), "{content}");
        // A second call leaves the file byte-exact.
        std::fs::write(ssh_dir.join("config"), &content).unwrap();
        ensure_ssh_host_config(None, &[GITHUB.to_string()]).unwrap();
        assert_eq!(read(tmp.path()), content);
    }

    #[test]
    fn test_ensure_ssh_host_config_limits_the_block_to_the_hosts_of_the_urls() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        use_home(tmp.path());
        let urls = [
            GITHUB.to_string(),
            SELF_HOSTED.to_string(),
            "/local/clone".to_string(),
        ];

        ensure_ssh_host_config(None, &urls).unwrap();
        let content = read(tmp.path());
        assert!(
            content.contains("Host github.com git.example.com\n"),
            "got:\n{content}"
        );
        assert!(!content.contains("Host *"), "got:\n{content}");

        // Only local paths: nothing to write, and no file is created.
        let empty = tempfile::tempdir().unwrap();
        use_home(empty.path());
        ensure_ssh_host_config(None, &["/local/clone".to_string()]).unwrap();
        assert!(
            !empty.path().join(".ssh").exists(),
            "nothing to write must not create ~/.ssh"
        );
    }

    #[test]
    fn test_the_users_setting_on_host_key_checking_wins() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        use_home(tmp.path());
        let ssh_dir = tmp.path().join(".ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        let users = "Host github.com\n    StrictHostKeyChecking yes\n";
        std::fs::write(ssh_dir.join("config"), users).unwrap();

        // Nothing is needed: the file is left alone and the reason is logged.
        let warnings =
            warnings_while(|| ensure_ssh_host_config(None, &[GITHUB.to_string()]).unwrap());
        assert_eq!(read(tmp.path()), users, "{warnings:?}");
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("StrictHostKeyChecking yes for github.com")),
            "{warnings:?}"
        );

        // A key is still written, in a block without the host-key directives.
        ensure_ssh_host_config(Some("/keys/id_sigmacatch"), &[GITHUB.to_string()]).unwrap();
        let content = read(tmp.path());
        // `users` already ends with a newline: one blank line separates.
        assert!(content.starts_with(&format!("{users}\n")), "{content}");
        assert!(
            content.ends_with(&format!(
                "Host github.com\n    IdentityFile /keys/id_sigmacatch\n{BLOCK_END}\n"
            )),
            "{content}"
        );
        assert_eq!(
            content.matches("StrictHostKeyChecking").count(),
            1,
            "only the user's own line: {content}"
        );
    }

    #[test]
    fn test_a_wildcard_block_left_by_an_earlier_version_is_reported_not_changed() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        use_home(tmp.path());
        let ssh_dir = tmp.path().join(".ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        let legacy = "Host *\n    StrictHostKeyChecking no\n    UserKnownHostsFile /dev/null\n";
        std::fs::write(ssh_dir.join("config"), legacy).unwrap();

        let warnings =
            warnings_while(|| ensure_ssh_host_config(None, &[GITHUB.to_string()]).unwrap());
        assert_eq!(read(tmp.path()), legacy, "the user's file must not change");
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("host-key checking off for every host")),
            "{warnings:?}"
        );
    }

    #[test]
    fn test_only_the_block_of_sigmacatch_is_replaced() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        use_home(tmp.path());
        let config = tmp.path().join(".ssh").join("config");
        let urls = [GITHUB.to_string()];

        ensure_ssh_host_config(Some("/keys/old"), &urls).unwrap();
        // The user adds lines after the block, as an editor would.
        let mut content = read(tmp.path());
        content.push_str("Host added-later\n    Port 2222\n");
        std::fs::write(&config, &content).unwrap();

        ensure_ssh_host_config(Some("/keys/new"), &urls).unwrap();
        let replaced = read(tmp.path());
        assert!(
            replaced.contains("    IdentityFile /keys/new\n"),
            "{replaced}"
        );
        assert!(!replaced.contains("/keys/old"), "{replaced}");
        // The user's lines stay, in order, before the block, which is
        // written last so that they keep deciding before it.
        assert!(
            replaced.starts_with("Host added-later\n    Port 2222\n\n"),
            "{replaced}"
        );
        assert!(
            replaced.ends_with(&format!("    IdentityFile /keys/new\n{BLOCK_END}\n")),
            "{replaced}"
        );
        assert_eq!(replaced.matches(BLOCK_BEGIN).count(), 1, "{replaced}");
        assert_eq!(
            replaced.matches("Host added-later").count(),
            1,
            "{replaced}"
        );
    }
}
