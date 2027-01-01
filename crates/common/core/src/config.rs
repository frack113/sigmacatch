// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Application configuration types and loading.
//!
//! # Example
//!
//! ```rust,no_run
//! use crate::config::Config;
//! use std::path::PathBuf;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let config = Config::load(&PathBuf::from("config.yaml"))?;
//! config.save(&PathBuf::from("config.yaml"))?;
//! # Ok(())
//! # }
//! ```

use crate::repo::DEFAULT_SIGMA_REPO_URL;
use crate::rule::{Level, MinLevel, MinStatus, Status};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ops::Deref;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

/// Errors produced by loading, saving or validating `config.yaml`.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Filesystem failure while reading, writing or chmod'ing config.yaml.
    #[error("config.yaml filesystem error: {0}")]
    Io(#[from] std::io::Error),
    /// YAML could not be parsed or serialized.
    #[error("config.yaml format error: {0}")]
    Format(String),
    /// A validation rule rejected the configuration.
    #[error("{0}")]
    Invalid(String),
}

/// Crate-local result alias over [`ConfigError`].
pub type Result<T> = std::result::Result<T, ConfigError>;

/// Git transport configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GitConfig {
    /// GitHub username for contrib workflow.
    pub author: String,
    /// Email address for git commits.
    pub email: String,
    /// SSH URL of your fork (push target, and source of pending `sigmacatch/*`
    /// branches). When unset, defaults to `git@github.com:<author>/sigma.git`.
    pub fork_repo_url: Option<String>,
    /// Path to SSH private key (optional). Unset or `null` uses the default SSH
    /// agent; an empty string is not normalized (it ends up as an empty
    /// `IdentityFile` in the generated ssh config).
    pub ssh_key_path: Option<String>,
    /// Sigma repository URL to clone/fetch from. SSH only.
    #[serde(default = "default_sigma_repo_url")]
    pub sigma_repo_url: String,
    /// Local path to store the sigma repository.
    #[serde(default = "default_sigma_repo_path")]
    pub sigma_repo_path: String,
    /// Enable offline mode: skip all git operations (no pull/fetch/checkout/
    /// commit/push). On-disk files are used as-is; `.git` is not required.
    /// Default: false (pull enabled). Set to true for air-gapped environments.
    #[serde(default)]
    pub offline: Option<bool>,
    /// Enable contrib workflow: push commits to remote fork.
    /// Default: false (no push, local commits only). Set to true to contribute.
    /// Neutralized (forced to false) when offline is enabled.
    #[serde(default)]
    pub contrib: Option<bool>,
    /// Optional working branch name (e.g. `sigmacatch/my-experiment`). When
    /// empty or absent, the default is `sigmacatch/<YYYYMMDD>` (today's date)
    /// with contrib on, and the single branch `sigmacatch/local` when the
    /// commits stay local.
    #[serde(default)]
    pub working_branch: Option<String>,
    /// Use shallow clone (depth=1) for initial clone, then unshallow before push.
    /// Default: true (fast first run). Set to false for full history clone.
    #[serde(default = "default_shallow_clone")]
    pub shallow_clone: bool,
    /// Use cone-mode sparse checkout (only rules/, rules-emerging-threats/, regression_data/).
    /// Default: true (minimal disk I/O). Set to false for full worktree checkout.
    #[serde(default = "default_sparse_checkout")]
    pub sparse_checkout: bool,
    /// Overall clone timeout in seconds.
    #[serde(default = "default_clone_timeout")]
    pub clone_timeout_secs: u64,
    /// Fetch/pull/push timeout in seconds (push reuses this budget).
    #[serde(default = "default_fetch_timeout")]
    pub fetch_timeout_secs: u64,
    /// Maximum retry attempts for transient network failures.
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
}

fn default_sigma_repo_url() -> String {
    DEFAULT_SIGMA_REPO_URL.to_string()
}

fn default_sigma_repo_path() -> String {
    "sigma".to_string()
}

fn default_shallow_clone() -> bool {
    true
}

fn default_sparse_checkout() -> bool {
    true
}

fn default_clone_timeout() -> u64 {
    600
}

fn default_fetch_timeout() -> u64 {
    300
}

fn default_max_retries() -> u32 {
    3
}

impl GitConfig {
    /// Returns true if offline mode is enabled (all git operations skipped).
    pub fn is_offline(&self) -> bool {
        self.offline.unwrap_or(false)
    }

    /// Returns true if contrib (push) is enabled.
    pub fn is_contrib(&self) -> bool {
        self.contrib.unwrap_or(false)
    }

    /// Returns true if any network operation is needed (pull or push).
    pub fn needs_network(&self) -> bool {
        !self.is_offline() || self.is_contrib()
    }
}

impl Default for GitConfig {
    fn default() -> Self {
        Self {
            author: "sigmacatch".to_string(),
            email: String::new(),
            fork_repo_url: None,
            ssh_key_path: None,
            sigma_repo_url: default_sigma_repo_url(),
            sigma_repo_path: default_sigma_repo_path(),
            offline: None,
            contrib: None,
            working_branch: None,
            shallow_clone: default_shallow_clone(),
            sparse_checkout: default_sparse_checkout(),
            clone_timeout_secs: default_clone_timeout(),
            fetch_timeout_secs: default_fetch_timeout(),
            max_retries: default_max_retries(),
        }
    }
}

/// Log verbosity levels accepted in `config.yaml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Verbose tracing output (file log level).
    Debug,
    /// Informational lifecycle messages.
    Info,
    /// Recoverable issues worth surfacing.
    Warn,
    /// Errors only (default stderr level).
    Error,
}

impl LogLevel {
    /// Lowercase config spelling of the level.
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
        }
    }
}

/// Re-export of [`Product`](crate::types::Product) for rule filtering.
pub use crate::types::Product;

/// Re-export of the rule filter config.
pub use crate::rule::SigmaFilterConfig;

/// Log configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    /// Log level for file output.
    #[serde(default = "default_level_file")]
    pub level_file: LogLevel,
}

fn default_level_file() -> LogLevel {
    LogLevel::Debug
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level_file: default_level_file(),
        }
    }
}

/// Regression generation configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegressionConfig {
    /// Number of consecutive failed cycles after which a rule is blocked
    /// (logged, removed from the skip-set, no more re-capture). Default: 3.
    #[serde(default = "default_max_failed_cycles")]
    pub max_failed_cycles: u32,
    /// Write the auxiliary `<rule_id>.json` next to the data file
    /// (`.evtx`/`.log`). The data file + info.yml are always written.
    /// Default: false.
    #[serde(default)]
    pub add_json_output: bool,
    /// Capture regression data for Sigma correlation rules. Off by default:
    /// correlation entries use a format extension (`path` as a list) that
    /// SigmaHQ does not accept yet, and are never included in automatic PRs.
    /// Default: false.
    #[serde(default)]
    pub correlation: bool,
    /// Largest `timespan` a correlation may have to be captured live
    /// (Sigma duration, e.g. `15m`, `30m`, `5s`). Bounds the correlation
    /// buffer and the sample size. Default: 15m.
    #[serde(default = "default_correlation_max_timespan")]
    pub correlation_max_timespan: String,
    /// Maximum number of contributing events a correlation sample may hold.
    /// A correlation whose condition needs more is skipped at load; a firing
    /// over a window that holds more is refused at capture (never written
    /// truncated). Also bounds the alerts retained per base rule. Default: 100.
    #[serde(default = "default_event_count_max")]
    pub event_count_max: usize,
}

fn default_max_failed_cycles() -> u32 {
    3
}

fn default_correlation_max_timespan() -> String {
    "15m".to_string()
}

fn default_event_count_max() -> usize {
    100
}

fn default_stop_file() -> String {
    ".sigmacatch.stop".to_string()
}

impl Default for RegressionConfig {
    fn default() -> Self {
        Self {
            max_failed_cycles: default_max_failed_cycles(),
            add_json_output: false,
            correlation: false,
            correlation_max_timespan: default_correlation_max_timespan(),
            event_count_max: default_event_count_max(),
        }
    }
}

impl RegressionConfig {
    /// Parsed value of `correlation_max_timespan`, in seconds. Falls back to
    /// the 15-minute default when the string is unparsable (a directly built
    /// config that skipped validation).
    pub fn correlation_max_timespan_secs(&self) -> u64 {
        rsigma_parser::Timespan::parse(&self.correlation_max_timespan)
            .map(|t| t.seconds)
            .unwrap_or(15 * 60)
    }
}

/// Detection-engine tuning (`engine:` block of `config.yaml`).
///
/// Both toggles are optional rsigma-eval prefilters that never change which
/// rules match, only how fast the engine builds and evaluates. They are off by
/// default because they cost more than they skip on the SigmaHQ ruleset.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EngineConfig {
    /// Cross-rule Aho-Corasick prefilter. Default: false.
    pub cross_rule_ac: bool,
    /// Bloom (trigram) prefilter for substring matchers. Default: false.
    pub bloom_prefilter: bool,
}

/// Placeholder variables for Sigma `|expand` modifiers (`placeholders:` block
/// of `config.yaml`).
///
/// Keys are placeholder names without the surrounding `%…%`; each value is a
/// non-empty list of replacement strings. A single string is accepted as a
/// one-element list, or as a comma-separated list of values; a `file:` mapping
/// reads the values from a CSV lookup table (see [`PlaceholderFile`]), resolved
/// by [`Self::resolve_files`]. Unconfigured placeholders stay unresolved, so a
/// rule that uses one is still rejected at load time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlaceholderConfig {
    values: BTreeMap<String, Vec<String>>,
    /// `file:` entries not yet read; [`Self::resolve_files`] empties it.
    files: BTreeMap<String, PlaceholderFile>,
}

/// A placeholder whose values come from one column of a CSV lookup table:
///
/// ```yaml
/// placeholders:
///   Administrators:
///     file: lookups/administrators.csv  # relative to config.yaml
///     column: account                   # optional: the first column
/// ```
///
/// The first row is the header. Cells follow RFC 4180 (a quoted cell may hold
/// commas and doubled quotes) and are trimmed; empty cells are skipped.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaceholderFile {
    /// CSV file, relative to the directory of `config.yaml`.
    pub file: PathBuf,
    /// Header of the column holding the values; the first column when unset.
    #[serde(default)]
    pub column: Option<String>,
}

impl PlaceholderConfig {
    /// The resolved variables, by placeholder name.
    pub fn into_inner(self) -> BTreeMap<String, Vec<String>> {
        self.values
    }

    /// Read the `file:` placeholders, relative to `base` (the directory of
    /// `config.yaml`), into their values.
    pub fn resolve_files(&mut self, base: &std::path::Path) -> Result<()> {
        for (name, source) in std::mem::take(&mut self.files) {
            let path = base.join(&source.file);
            let text = std::fs::read_to_string(&path).map_err(|e| {
                ConfigError::Invalid(format!(
                    "config: placeholder '{name}': cannot read {}: {e}",
                    path.display()
                ))
            })?;
            let values = csv_column(&text, source.column.as_deref()).map_err(|reason| {
                ConfigError::Invalid(format!(
                    "config: placeholder '{name}': {}: {reason}",
                    path.display()
                ))
            })?;
            self.values.insert(name, values);
        }
        Ok(())
    }

    /// Reject names and values the placeholder pipeline cannot use.
    pub fn validate(&self) -> Result<()> {
        if let Some(name) = self.files.keys().next() {
            return Err(ConfigError::Invalid(format!(
                "config: placeholder '{name}' reads a file that was never loaded"
            )));
        }
        for (name, values) in &self.values {
            if name.is_empty()
                || name.contains(['%', '*', '?', '\\'])
                || name.chars().any(char::is_whitespace)
            {
                return Err(ConfigError::Invalid(format!(
                    "config: placeholder name {name:?} must be non-empty and contain none of \
                     '%', '*', '?', '\\' or whitespace (write 'Servers', not '%Servers%')"
                )));
            }
            if values.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "config: placeholder '{name}' lists no values; give at least one replacement"
                )));
            }
            if values.iter().any(String::is_empty) {
                return Err(ConfigError::Invalid(format!(
                    "config: placeholder '{name}' has an empty replacement; an empty value matches \
                     every event"
                )));
            }
        }
        Ok(())
    }
}

/// The non-empty cells of one column of a CSV table whose first row is the
/// header: `column` names it, the first column when `None`.
fn csv_column(text: &str, column: Option<&str>) -> std::result::Result<Vec<String>, String> {
    let mut rows = csv_rows(text.trim_start_matches('\u{feff}'))?.into_iter();
    let header = rows.next().ok_or("empty file, no header row")?;
    let index = match column {
        None => 0,
        Some(column) => header
            .iter()
            .position(|cell| cell == column)
            .ok_or_else(|| format!("no column '{column}' in the header {header:?}"))?,
    };
    let values: Vec<String> = rows
        .filter_map(|row| row.into_iter().nth(index))
        .filter(|cell| !cell.is_empty())
        .collect();
    if values.is_empty() {
        return Err("the column holds no value".to_string());
    }
    Ok(values)
}

/// Split RFC 4180 CSV into rows of trimmed cells; blank lines are skipped.
fn csv_rows(text: &str) -> std::result::Result<Vec<Vec<String>>, String> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    let mut finish_row = |row: &mut Vec<String>, cell: &mut String| {
        row.push(std::mem::take(cell).trim().to_string());
        if !(row.len() == 1 && row[0].is_empty()) {
            rows.push(std::mem::take(row));
        }
        row.clear();
    };
    while let Some(c) = chars.next() {
        match (quoted, c) {
            (true, '"') if chars.peek() == Some(&'"') => {
                chars.next();
                cell.push('"');
            }
            (true, '"') => quoted = false,
            (true, c) => cell.push(c),
            (false, '"') if cell.trim().is_empty() => {
                cell.clear();
                quoted = true;
            }
            (false, ',') => row.push(std::mem::take(&mut cell).trim().to_string()),
            (false, '\r') if chars.peek() == Some(&'\n') => {}
            (false, '\n') => finish_row(&mut row, &mut cell),
            (false, c) => cell.push(c),
        }
    }
    if quoted {
        return Err("unterminated quoted cell".to_string());
    }
    finish_row(&mut row, &mut cell);
    Ok(rows)
}

impl Serialize for PlaceholderConfig {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.values.serialize(serializer)
    }
}

impl Deref for PlaceholderConfig {
    type Target = BTreeMap<String, Vec<String>>;

    fn deref(&self) -> &Self::Target {
        &self.values
    }
}

impl<'de> Deserialize<'de> for PlaceholderConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Value {
            One(String),
            Many(Vec<String>),
            File(PlaceholderFile),
        }

        let mut config = Self::default();
        for (name, value) in BTreeMap::<String, Value>::deserialize(deserializer)? {
            let values = match value {
                // A scalar is commonly a CSV list (`srv-01,srv-02`), the
                // same way SigmaHQ documents placeholder values; split on
                // commas and trim each item. A literal comma needs the list
                // form.
                Value::One(value) => value
                    .split(',')
                    .map(|item| item.trim().to_string())
                    .collect(),
                Value::Many(values) => values,
                Value::File(file) => {
                    config.files.insert(name, file);
                    continue;
                }
            };
            config.values.insert(name, values);
        }
        Ok(config)
    }
}

/// Main application configuration.
/// Root configuration document (`config.yaml`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Logging setup (file log level).
    pub log: LogConfig,
    /// Rule-loading filters.
    #[serde(default)]
    pub filter: SigmaFilterConfig,
    /// Git/fork/contrib behaviour.
    #[serde(default)]
    pub git: GitConfig,
    /// Regression data generation settings.
    #[serde(default)]
    pub regression: RegressionConfig,
    /// Detection-engine prefilter toggles.
    #[serde(default)]
    pub engine: EngineConfig,
    /// Variables substituted for `|expand` placeholders (`%name%`). Empty by
    /// default, which keeps the load-time rejection of every placeholder rule.
    #[serde(default)]
    pub placeholders: PlaceholderConfig,
    /// Stop-control file: while it exists, the runner triggers a graceful
    /// shutdown (drain + flush + commit) on the next poll, so a continuous
    /// (`-r 0`) run can be ended without a hard kill. Relative paths resolve
    /// against the working directory. Default: `.sigmacatch.stop`.
    #[serde(default = "default_stop_file")]
    pub stop_file: String,
    /// Optional path to a persistent HIR cache file. When set, the compiled
    /// detection engine is persisted after each rule change and warm-started
    /// on the next run, skipping rule recompilation. `None` compiles every run.
    #[serde(default)]
    pub hir_cache: Option<String>,
    /// Whether `filter.product` appeared in the YAML document. The collector
    /// product is only a default and must not override an explicit choice.
    #[serde(skip)]
    filter_product_explicit: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log: LogConfig::default(),
            filter: SigmaFilterConfig::default(),
            git: GitConfig::default(),
            regression: RegressionConfig::default(),
            engine: EngineConfig::default(),
            placeholders: PlaceholderConfig::default(),
            stop_file: default_stop_file(),
            hir_cache: None,
            filter_product_explicit: false,
        }
    }
}

/// The directory `config.yaml` lives in: the base of its relative paths.
fn config_dir(path: &std::path::Path) -> &std::path::Path {
    path.parent().unwrap_or(std::path::Path::new(""))
}

fn format_config_error(error: serde_yaml::Error) -> ConfigError {
    let mut msg = error.to_string();
    if msg.contains("unknown field")
        && [
            "github_token",
            "transport",
            "http_timeout_secs",
            "partial_clone",
        ]
        .iter()
        .any(|key| msg.contains(key))
    {
        msg.push_str(
            "\n  The HTTP + token transport was removed: sigmacatch uses SSH only.\n  \
             Delete 'github_token', 'transport', 'http_timeout_secs' and 'partial_clone' \
             from the 'git:' block.",
        );
    }
    ConfigError::Format(msg)
}

impl Config {
    fn load_unvalidated(path: &PathBuf) -> Result<Self> {
        if !path.exists() {
            let default = Config::default();
            default.save(path)?;
            eprintln!("── config.yaml created ──────────────────────");
            eprintln!("  Edit config.yaml with your settings,");
            eprintln!("  then run sigmacatch again.");
            eprintln!("──────────────────────────────────────────────");
            std::process::exit(1);
        }

        #[cfg(unix)]
        if let Ok(metadata) = std::fs::metadata(path) {
            let mode = metadata.permissions().mode() & 0o777;
            if mode != 0o600 {
                eprintln!(
                    "⚠️  config.yaml has open permissions (0{:o}), fixing to 0600",
                    mode
                );
                if let Err(e) = std::fs::set_permissions(path, PermissionsExt::from_mode(0o600)) {
                    eprintln!("⚠️  Failed to fix config.yaml permissions: {}", e);
                }
            }
        }

        Self::parse_file(path)
    }

    /// Read and parse `config.yaml`, then read the placeholder lookup files
    /// it names (relative to its directory).
    fn parse_file(path: &std::path::Path) -> Result<Self> {
        let yaml = std::fs::read_to_string(path)?;
        let mut config = Self::parse_yaml(&yaml)?;
        config.placeholders.resolve_files(config_dir(path))?;
        Ok(config)
    }

    /// Parse `config.yaml` from text, adding an actionable hint when a removed
    /// key is still present (the HTTP + token transport no longer exists).
    ///
    /// Does not look up placeholder files or validate the git settings; the
    /// file and CLI loaders build on it.
    pub fn parse_yaml(yaml: &str) -> Result<Self> {
        let document: serde_yaml::Value =
            serde_yaml::from_str(yaml).map_err(format_config_error)?;
        let filter_product_explicit = document
            .get("filter")
            .and_then(|filter| filter.get("product"))
            .is_some();
        let mut config: Self = serde_yaml::from_value(document).map_err(format_config_error)?;
        config.filter_product_explicit = filter_product_explicit;
        Ok(config)
    }

    /// Use the collector's product as the rule filter only when the user did
    /// not explicitly set `filter.product`.
    pub fn apply_collector_product_default(&mut self, product: &str) {
        if !self.filter_product_explicit {
            self.filter.product = product.to_string();
        }
    }

    /// Read only the `placeholders:` block of a config file, validated; every
    /// other key is ignored. `regressiondata-check` uses it to replay rules
    /// with `|expand` placeholders the way the collector captured them.
    pub fn load_placeholders(path: &std::path::Path) -> Result<PlaceholderConfig> {
        #[derive(Deserialize)]
        struct Placeholders {
            #[serde(default)]
            placeholders: PlaceholderConfig,
        }
        let text = std::fs::read_to_string(path)?;
        let mut parsed: Placeholders =
            serde_yaml::from_str(&text).map_err(|e| ConfigError::Format(e.to_string()))?;
        parsed.placeholders.resolve_files(config_dir(path))?;
        parsed.placeholders.validate()?;
        Ok(parsed.placeholders)
    }

    /// Load, normalize and validate a config file.
    pub fn load(path: &PathBuf) -> Result<Self> {
        let mut config = Self::load_unvalidated(path)?;
        config.normalize_git();
        config.validate()?;
        Ok(config)
    }

    /// Load with CLI overrides applied on top of file values.
    pub fn load_with_cli(path: &PathBuf, cli: &CliArgs) -> Result<Self> {
        let mut config = Self::load_unvalidated(path)?;
        if let Some(author) = &cli.author {
            config.git.author.clone_from(author);
        }
        if let Some(branch) = &cli.branch {
            config.git.working_branch = Some(branch.clone());
        }
        if cli.offline {
            config.git.offline = Some(true);
        }
        if cli.contrib {
            config.git.contrib = Some(true);
        }
        if let Some(cache) = &cli.hir_cache {
            config.hir_cache = Some(cache.to_string_lossy().to_string());
        }
        config.normalize_git();
        config.validate()?;
        Ok(config)
    }

    /// Load config for `--dry-run`: read `config.yaml` if present, otherwise
    /// fall back to defaults. Never creates the file and skips git validation
    /// (dry-run performs no git operations and must not require author/email),
    /// so the `./sigma` rules can be validated with zero on-disk modification.
    /// `--contrib` is intentionally not applied: dry-run never pushes, so there
    /// is no fork target to enable.
    pub fn load_for_dry_run(path: &std::path::Path, cli: &CliArgs) -> Result<Self> {
        let mut config = if path.exists() {
            Self::parse_file(path)?
        } else {
            Self::default()
        };
        if let Some(author) = &cli.author {
            config.git.author.clone_from(author);
        }
        if let Some(branch) = &cli.branch {
            config.git.working_branch = Some(branch.clone());
        }
        if cli.offline {
            config.git.offline = Some(true);
        }
        // `--hir-cache` is honoured, unlike on a bare dry-run it is an explicit
        // opt-in to writing the cache file, so the "zero on-disk modification"
        // promise still holds when the flag is absent. Honouring it lets a
        // dry-run exercise the cache — a stale or rejected cache is a real
        // problem, and it can only be observed through this path.
        if let Some(cache) = &cli.hir_cache {
            config.hir_cache = Some(cache.to_string_lossy().to_string());
        }
        config.normalize_git();
        config.filter.normalize();
        config.placeholders.validate()?;
        Ok(config)
    }

    /// Fully offline mode wins over contrib: force `contrib = false` so a run
    /// with `offline: true` can never attempt a network push. Emitted on stderr
    /// (not `tracing`) because this runs before the logger subscriber exists.
    fn normalize_git(&mut self) {
        if self.git.is_offline() && self.git.is_contrib() {
            eprintln!(
                "⚠️  config: 'git.contrib' is ignored because 'git.offline' is enabled — no push will be attempted"
            );
            self.git.contrib = Some(false);
        }
    }

    /// Write the config back as YAML with 0600 permissions.
    pub fn save(&self, path: &PathBuf) -> Result<()> {
        let yaml = serde_yaml::to_string(self).map_err(|e| ConfigError::Format(e.to_string()))?;

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        std::fs::write(path, yaml)?;

        #[cfg(unix)]
        std::fs::set_permissions(path, PermissionsExt::from_mode(0o600))?;

        Ok(())
    }

    /// Reject placeholder/inconsistent values before first run.
    pub fn validate(&self) -> Result<()> {
        self.validate_git_credentials()?;
        self.validate_ssh_key()?;
        self.validate_ssh_urls()?;
        self.validate_filter_settings()?;
        self.validate_regression_settings()?;
        self.validate_sigma_repo_path()?;
        self.validate_git_timeouts()?;
        self.placeholders.validate()?;
        self.warn_restrictive_filters();
        Ok(())
    }

    fn validate_git_credentials(&self) -> Result<()> {
        // Skip author/email validation in offline mode — no git operations needed
        if self.git.is_offline() {
            return Ok(());
        }
        if self.git.author == "sigmacatch" {
            return Err(ConfigError::Invalid(
                "config: 'git.author' is the placeholder 'sigmacatch'. \
                 Set 'author' to your GitHub username in config.yaml"
                    .to_string(),
            ));
        }
        // An empty author is not a GitHub username either: the commits would
        // be made without an author name.
        if self.git.author.is_empty() {
            return Err(ConfigError::Invalid(
                "config: 'git.author' is required. \
                 Set 'author' to your GitHub username in config.yaml or with --author <NAME>"
                    .to_string(),
            ));
        }
        if !self
            .git
            .author
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(ConfigError::Invalid(format!(
                "config: 'git.author' must be a valid GitHub username (alphanumeric + hyphens), got {:?}",
                self.git.author
            )));
        }
        if self.git.email.is_empty() {
            return Err(ConfigError::Invalid(
                "config: 'git.email' is required".to_string(),
            ));
        }
        if !self.git.email.contains('@') {
            return Err(ConfigError::Invalid(format!(
                "config: 'git.email' must contain '@', got {:?}",
                self.git.email
            )));
        }
        Ok(())
    }

    fn validate_ssh_key(&self) -> Result<()> {
        // Validate SSH key path if configured. Skipped offline: no network op
        // can use the key, so a stale path must not block an offline startup.
        if !self.git.needs_network() {
            return Ok(());
        }
        let Some(ref key_path) = self.git.ssh_key_path else {
            return Ok(());
        };
        if key_path.is_empty() {
            return Ok(());
        }
        let path = std::path::Path::new(key_path);
        if !path.is_absolute() {
            return Err(ConfigError::Invalid(format!(
                "config: SSH key path '{}' is not absolute; \
                 use a full path like /home/user/.ssh/id or C:\\Users\\user\\.ssh\\id",
                key_path
            )));
        }
        let meta = std::fs::metadata(key_path).map_err(|_| {
            ConfigError::Invalid(format!(
                "config: SSH key path '{}' does not exist; \
                 remove ssh_key_path from config to use the SSH agent instead",
                key_path
            ))
        })?;
        if !meta.is_file() {
            return Err(ConfigError::Invalid(format!(
                "config: SSH key path '{}' is not a file; \
                 remove ssh_key_path from config to use the SSH agent instead",
                key_path
            )));
        }
        #[cfg(unix)]
        {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                // Pre-logging warning: validate() runs before the runner
                // initialises tracing, so tracing events would be dropped here.
                eprintln!(
                    "WARNING: config: SSH key '{}' has overly permissive mode 0{:o} — should be 0600. \
                     SSH may refuse to use it. Run: chmod 600 {}",
                    key_path, mode, key_path
                );
            }
            // Also check that the key is readable by the current user
            if mode & 0o400 == 0 {
                eprintln!(
                    "WARNING: config: SSH key '{}' is not readable by the owner (mode 0{:o}). \
                     SSH will reject it. Run: chmod 400 {}",
                    key_path, mode, key_path
                );
            }
        }
        Ok(())
    }

    /// Reject an HTTPS URL with an actionable message: the HTTP + token
    /// transport was removed, so only SSH URLs are accepted.
    fn validate_ssh_urls(&self) -> Result<()> {
        Self::validate_ssh_url("sigma_repo_url", &self.git.sigma_repo_url)?;
        if let Some(url) = &self.git.fork_repo_url {
            Self::validate_ssh_url("fork_repo_url", url)?;
        }
        Ok(())
    }

    fn validate_ssh_url(key: &str, url: &str) -> Result<()> {
        let url = url.trim();
        if url.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "config: 'git.{key}' must not be empty"
            )));
        }
        if url.starts_with("http://") || url.starts_with("https://") {
            return Err(ConfigError::Invalid(format!(
                "config: 'git.{key}' must be an SSH URL \
                 (git@host:owner/repo.git or ssh://...), got {url:?}. \
                 HTTPS + token transport was removed: sigmacatch now uses SSH only."
            )));
        }
        Ok(())
    }

    fn validate_filter_settings(&self) -> Result<()> {
        if self.filter.max_rule_size < 1024 {
            return Err(ConfigError::Invalid(format!(
                "config: 'filter.max_rule_size' must be at least 1024 bytes, got {}",
                self.filter.max_rule_size
            )));
        }
        if self.filter.max_rule_size > 10 * 1024 * 1024 {
            return Err(ConfigError::Invalid(format!(
                "config: 'filter.max_rule_size' exceeds maximum allowed value (10MB), got {}",
                self.filter.max_rule_size
            )));
        }
        Ok(())
    }

    fn validate_regression_settings(&self) -> Result<()> {
        if self.regression.max_failed_cycles < 1 {
            return Err(ConfigError::Invalid(format!(
                "config: 'regression.max_failed_cycles' must be at least 1, got {}",
                self.regression.max_failed_cycles
            )));
        }
        match rsigma_parser::Timespan::parse(&self.regression.correlation_max_timespan) {
            Ok(t) if t.seconds > 0 => {}
            _ => {
                return Err(ConfigError::Invalid(format!(
                    "config: 'regression.correlation_max_timespan' must be a positive duration such as 15m, got {:?}",
                    self.regression.correlation_max_timespan
                )));
            }
        }
        if self.regression.event_count_max < 1 {
            return Err(ConfigError::Invalid(format!(
                "config: 'regression.event_count_max' must be at least 1, got {}",
                self.regression.event_count_max
            )));
        }
        Ok(())
    }

    fn validate_sigma_repo_path(&self) -> Result<()> {
        // Validate sigma_repo_path — reject empty and path traversal. Absolute
        // (full) paths are allowed; a relative path resolves against the
        // process working directory.
        if self.git.sigma_repo_path.trim().is_empty() {
            return Err(ConfigError::Invalid(format!(
                "config: 'git.sigma_repo_path' must not be empty, got {:?}",
                self.git.sigma_repo_path
            )));
        }
        if std::path::Path::new(&self.git.sigma_repo_path)
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(ConfigError::Invalid(format!(
                "config: 'git.sigma_repo_path' contains '..' path traversal, got {:?}",
                self.git.sigma_repo_path
            )));
        }
        Ok(())
    }

    fn validate_git_timeouts(&self) -> Result<()> {
        // Validate git timeout fields — must be positive and reasonable
        if self.git.clone_timeout_secs == 0 {
            return Err(ConfigError::Invalid(
                "config: 'git.clone_timeout_secs' must be > 0".to_string(),
            ));
        }
        if self.git.clone_timeout_secs > 3600 {
            return Err(ConfigError::Invalid(format!(
                "config: 'git.clone_timeout_secs' exceeds maximum (3600s), got {}",
                self.git.clone_timeout_secs
            )));
        }
        if self.git.fetch_timeout_secs == 0 {
            return Err(ConfigError::Invalid(
                "config: 'git.fetch_timeout_secs' must be > 0".to_string(),
            ));
        }
        if self.git.fetch_timeout_secs > 1800 {
            return Err(ConfigError::Invalid(format!(
                "config: 'git.fetch_timeout_secs' exceeds maximum (1800s), got {}",
                self.git.fetch_timeout_secs
            )));
        }
        if self.git.max_retries > 10 {
            return Err(ConfigError::Invalid(format!(
                "config: 'git.max_retries' exceeds maximum (10), got {}",
                self.git.max_retries
            )));
        }
        Ok(())
    }

    fn warn_restrictive_filters(&self) {
        if let Some(status) = self
            .filter
            .min_status
            .as_ref()
            .filter(|s| **s >= MinStatus(Status::Stable))
        {
            // Pre-logging warning: validate() runs before the runner initialises tracing.
            eprintln!(
                "WARNING: filter.min_status = {status} — very restrictive, only stable rules will be loaded"
            );
        }
        if let Some(level) = self
            .filter
            .min_level
            .as_ref()
            .filter(|l| **l >= MinLevel(Level::High))
        {
            eprintln!(
                "WARNING: filter.min_level = {level} — very restrictive, only {level} and higher rules will be loaded"
            );
        }
    }

    /// Ensure required directories exist.
    pub fn ensure_dirs(&self) -> Result<()> {
        let repo = std::path::Path::new(&self.git.sigma_repo_path);
        std::fs::create_dir_all(repo)?;
        std::fs::create_dir_all("logs")?;
        tracing::info!("directory structure ready");
        Ok(())
    }
}

/// Custom channel mappings from custom_channels.yaml.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct CustomChannels {
    /// channel name → custom channel override.
    pub channels: std::collections::HashMap<String, String>,
}

/// Parsed CLI arguments.
#[derive(Debug, Clone, Default)]
pub struct CliArgs {
    /// `--author`: override git author for this run.
    pub author: Option<String>,
    /// `-a/--all-rules`: skip nothing, even rules with existing data.
    pub all_rules: bool,
    /// `-o/--offline`: no git operations at all.
    pub offline: bool,
    /// `-c/--contrib`: enable push to the fork.
    pub contrib: bool,
    /// `-v/--verbose`: raise stderr log level to info.
    pub verbose: bool,
    /// Maximum number of collection cycles before auto-exit (0 = unlimited).
    pub max_runs: Option<u32>,
    /// `-n/--dry-run`: validate the loaded rules from `./sigma` without
    /// writing any regression data or performing any git operation.
    pub dry_run: bool,
    /// `--evtx <PATH>`: directory of EVTX files to process
    /// (one-shot `evtx` input; ignored otherwise).
    pub evtx_path: Option<PathBuf>,
    /// `--branch <NAME>`: override the working branch name for this run
    /// (empty → the default branch: `sigmacatch/<YYYYMMDD>` with contrib on,
    /// `sigmacatch/local` otherwise).
    pub branch: Option<String>,
    /// `--hir-cache <PATH>`: persistent HIR cache file to warm-start the
    /// detection engine on the next run (skips rule recompilation).
    pub hir_cache: Option<PathBuf>,
    /// `--inputs <LIST>`: Linux sources to run, comma-separated. `None` means
    /// every compiled and available source (the historical behaviour).
    pub inputs: Option<Vec<String>>,
    /// `--diagnostics`: write one JSONL diagnostics object per generation
    /// cycle to `logs/diagnostics.jsonl` (truncated at start).
    pub diagnostics: bool,
}

const HELP: &str = "\
sigmacatch — Sigma regression data generator

USAGE:
    sigmacatch [OPTIONS]

FLAGS:
    -a, --all-rules    Load all rules (skip those with existing regression data)
    -c, --contrib      Enable push to remote fork (neutralized by --offline)
    -o, --offline      Skip all git operations (use on-disk files as-is, no commit/push)
    -r, --max-runs <N> Exit after N collection cycles (0 = unlimited)
    -v, --verbose      Enable verbose logging (info level on stderr)
    -n, --dry-run      Read-only check: load ./sigma rules and build the engine,
                       no regression data written, no git/network operation
    --help             Print this help and exit

OPTIONS:
    --author <NAME>           Override GitHub username from config.yaml
    --evtx <PATH>             Directory of EVTX files to process (one-shot evtx input)
    --branch <NAME>           Working branch name (empty = sigmacatch/<today's date>
                              with contrib on, else sigmacatch/local)
    --hir-cache <PATH>        Persistent HIR cache file (warm-start: skip rule
                              recompilation on next run; None = compile every run)
    --inputs <LIST>           Linux sources to run, comma-separated
                              (auditd, syslog, sysmon, ebpf; default: all available)
    --diagnostics             Write one JSONL diagnostics object per cycle to
                              logs/diagnostics.jsonl (truncated at start)
";

/// Parse CLI arguments from the environment, exiting like a rejected
/// argument when one is: the reason on stderr, status 1.
pub fn parse_args() -> CliArgs {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    match parse_args_from(&args) {
        Ok(cli) => cli,
        Err(reason) => {
            eprintln!("Error: {reason}");
            std::process::exit(1);
        }
    }
}

/// Core argument parsing over an explicit argv (`args[0]` = program name).
/// `Err` carries the reason without the `Error: ` prefix.
///
/// An argument that is not valid UTF-8 is accepted as the path of `--evtx`
/// and `--hir-cache` only: a flag name, an author, a branch, an input list or
/// a number must be UTF-8. A value flag given twice is rejected, as an
/// unknown flag is: keeping the last value silently hides a mistake.
fn parse_args_from(args: &[std::ffi::OsString]) -> std::result::Result<CliArgs, String> {
    let args: Vec<&std::ffi::OsStr> = args.iter().map(std::ffi::OsString::as_os_str).collect();
    if args[1..].iter().any(|arg| *arg == "--help" || *arg == "-h") {
        print!("{HELP}");
        std::process::exit(0);
    }
    let mut cli = CliArgs::default();
    let mut max_runs_given = false;
    let mut i = 1;
    while i < args.len() {
        let flag = args[i].to_str().ok_or_else(|| {
            format!(
                "argument {} is not valid UTF-8 (only a --evtx or --hir-cache path may not be)",
                args[i].to_string_lossy()
            )
        })?;
        match flag {
            "--author" => {
                once(cli.author.is_some(), flag)?;
                cli.author = Some(text_value(&args, i + 1, flag)?);
                i += 1;
            }
            "-a" | "--all-rules" => cli.all_rules = true,
            "-c" | "--contrib" => cli.contrib = true,
            "-o" | "--offline" => cli.offline = true,
            "-r" | "--max-runs" => {
                once(max_runs_given, flag)?;
                max_runs_given = true;
                let value = text_value(&args, i + 1, flag)?;
                cli.max_runs = match value.parse::<u32>() {
                    // 0 = unlimited (documented in --help): mapped to no limit.
                    Ok(v) if v > 0 => Some(v),
                    Ok(_) => None,
                    Err(_) => return Err("--max-runs requires a numeric value".to_string()),
                };
                i += 1;
            }
            "-v" | "--verbose" => cli.verbose = true,
            "-n" | "--dry-run" => cli.dry_run = true,
            "--evtx" => {
                once(cli.evtx_path.is_some(), flag)?;
                cli.evtx_path = Some(PathBuf::from(value(&args, i + 1, flag)?));
                i += 1;
            }
            "--branch" => {
                once(cli.branch.is_some(), flag)?;
                cli.branch = Some(text_value(&args, i + 1, flag)?);
                i += 1;
            }
            "--hir-cache" => {
                once(cli.hir_cache.is_some(), flag)?;
                cli.hir_cache = Some(PathBuf::from(value(&args, i + 1, flag)?));
                i += 1;
            }
            "--inputs" => {
                once(cli.inputs.is_some(), flag)?;
                cli.inputs = Some(parse_input_list(&text_value(&args, i + 1, flag)?)?);
                i += 1;
            }
            "--diagnostics" => cli.diagnostics = true,
            unknown => return Err(format!("unknown flag `{unknown}`")),
        }
        i += 1;
    }
    Ok(cli)
}

/// Reject a second occurrence of the value flag `flag`; `given` says whether
/// it was already given.
fn once(given: bool, flag: &str) -> std::result::Result<(), String> {
    if given {
        return Err(format!("`{flag}` is given more than once"));
    }
    Ok(())
}

/// The value of the flag `flag` at `args[i]`: the next argument, which must
/// exist and not be a flag itself. Any bytes are accepted: it may be a path.
fn value<'a>(
    args: &[&'a std::ffi::OsStr],
    i: usize,
    flag: &str,
) -> std::result::Result<&'a std::ffi::OsStr, String> {
    match args.get(i) {
        Some(value) if !value.as_encoded_bytes().starts_with(b"-") => Ok(value),
        _ => Err(format!("{flag} requires a value")),
    }
}

/// [`value`] as text.
fn text_value(
    args: &[&std::ffi::OsStr],
    i: usize,
    flag: &str,
) -> std::result::Result<String, String> {
    value(args, i, flag)?
        .to_str()
        .map(str::to_string)
        .ok_or_else(|| format!("{flag} requires a UTF-8 value"))
}

/// Split a `--inputs` value into source names, dropping duplicates and
/// rejecting empty entries.
fn parse_input_list(value: &str) -> std::result::Result<Vec<String>, String> {
    let mut inputs = Vec::new();
    for raw in value.split(',') {
        let name = raw.trim();
        if name.is_empty() {
            return Err("--inputs contains an empty source name".to_string());
        }
        if !inputs.iter().any(|existing| existing == name) {
            inputs.push(name.to_string());
        }
    }
    if inputs.is_empty() {
        return Err("--inputs requires at least one source".to_string());
    }
    Ok(inputs)
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<std::ffi::OsString> {
        std::iter::once("sigmacatch")
            .chain(list.iter().copied())
            .map(std::ffi::OsString::from)
            .collect()
    }

    /// Parse `argv`, which must be valid.
    fn parse(argv: &[std::ffi::OsString]) -> CliArgs {
        parse_args_from(argv).expect("valid arguments")
    }

    #[test]
    fn test_parse_author_takes_next_token() {
        let parsed = parse(&args(&["--author", "frack113"]));
        assert_eq!(parsed.author.as_deref(), Some("frack113"));
    }

    #[test]
    fn test_parse_diagnostics_flag_is_opt_in() {
        assert!(!parse(&args(&[])).diagnostics);
        assert!(parse(&args(&["--diagnostics"])).diagnostics);
    }

    #[test]
    fn test_parse_max_runs_zero_means_unlimited() {
        let parsed = parse(&args(&["-r", "0"]));
        assert_eq!(parsed.max_runs, None);
    }

    #[test]
    fn test_parse_max_runs_positive() {
        let parsed = parse(&args(&["--max-runs", "3"]));
        assert_eq!(parsed.max_runs, Some(3));
    }

    #[test]
    fn test_parse_flags_combined() {
        let parsed = parse(&args(&["-a", "-c", "-o", "-v", "--author", "bob"]));
        assert!(parsed.all_rules);
        assert!(parsed.contrib);
        assert!(parsed.offline);
        assert!(parsed.verbose);
        assert_eq!(parsed.author.as_deref(), Some("bob"));
        assert_eq!(parsed.max_runs, None);
        assert!(!parsed.dry_run);
    }

    #[test]
    fn test_parse_dry_run() {
        let parsed = parse(&args(&["--dry-run"]));
        assert!(parsed.dry_run);
        let parsed = parse(&args(&["-n"]));
        assert!(parsed.dry_run);
    }

    #[test]
    fn test_parse_inputs_splits_and_dedupes() {
        let parsed = parse(&args(&["--inputs", "auditd, syslog,auditd"]));
        assert_eq!(
            parsed.inputs,
            Some(vec!["auditd".to_string(), "syslog".to_string()])
        );
    }

    #[test]
    fn test_parse_inputs_absent_by_default() {
        let parsed = parse(&args(&[]));
        assert_eq!(parsed.inputs, None);
    }

    #[test]
    fn test_parse_input_list_rejects_empty_names() {
        assert!(parse_input_list("auditd,").is_err());
        assert!(parse_input_list("").is_err());
        assert_eq!(
            parse_input_list("auditd,syslog"),
            Ok(vec!["auditd".to_string(), "syslog".to_string()])
        );
    }

    #[test]
    fn test_parse_evtx_path() {
        let parsed = parse(&args(&["--evtx", "/data/logs"]));
        assert_eq!(
            parsed.evtx_path.as_deref(),
            Some(std::path::Path::new("/data/logs"))
        );
    }

    #[test]
    fn test_parse_evtx_absent_is_none() {
        let parsed = parse(&args(&["--verbose"]));
        assert_eq!(parsed.evtx_path, None);
    }

    #[test]
    fn test_parse_branch_takes_next_token() {
        let parsed = parse(&args(&["--branch", "sigmacatch/my-experiment"]));
        assert_eq!(parsed.branch.as_deref(), Some("sigmacatch/my-experiment"));
    }

    #[test]
    fn test_parse_branch_empty_is_some_empty() {
        let parsed = parse(&args(&["--branch", ""]));
        assert_eq!(parsed.branch.as_deref(), Some(""));
    }

    #[test]
    fn test_parse_branch_absent_is_none() {
        let parsed = parse(&args(&["--author", "bob"]));
        assert_eq!(parsed.branch, None);
    }

    #[test]
    fn a_value_flag_given_twice_is_rejected() {
        let parsed = parse_args_from(&args(&["--evtx", "a", "--evtx", "b"]));
        assert_eq!(parsed.unwrap_err(), "`--evtx` is given more than once");
        // The reason names the flag as typed.
        let parsed = parse_args_from(&args(&["--max-runs", "0", "-r", "3"]));
        assert_eq!(parsed.unwrap_err(), "`-r` is given more than once");
    }

    #[test]
    fn a_value_flag_still_requires_its_value() {
        assert_eq!(
            parse_args_from(&args(&["--author"])).unwrap_err(),
            "--author requires a value"
        );
    }

    #[test]
    fn an_empty_author_value_is_parsed_and_left_to_the_config() {
        assert_eq!(parse(&args(&["--author", ""])).author.as_deref(), Some(""));
    }

    /// An OS-string argument that is not valid UTF-8.
    #[cfg(unix)]
    fn invalid_utf8() -> std::ffi::OsString {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(vec![b'/', 0xff, b'x'])
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_path_is_a_path_value() {
        let mut argv = args(&["--evtx"]);
        argv.push(invalid_utf8());
        assert_eq!(
            parse_args_from(&argv).unwrap().evtx_path,
            Some(PathBuf::from(invalid_utf8()))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_argument_in_flag_position_is_an_error_not_a_panic() {
        let mut argv = args(&["--verbose"]);
        argv.push(invalid_utf8());
        let reason = parse_args_from(&argv).unwrap_err();
        assert!(reason.contains("is not valid UTF-8"), "{reason}");
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_text_value_is_an_error() {
        let mut argv = args(&["--author"]);
        argv.push(invalid_utf8());
        assert_eq!(
            parse_args_from(&argv).unwrap_err(),
            "--author requires a UTF-8 value"
        );
    }

    #[test]
    fn an_empty_author_is_rejected_unless_offline() {
        let mut config = Config::default();
        config.git.author.clear();
        config.git.email = "user@example.com".to_string();
        let err = config.validate_git_credentials().unwrap_err();
        assert!(
            err.to_string().contains("'git.author' is required"),
            "{err}"
        );
        assert!(err.to_string().contains("GitHub username"), "{err}");

        config.git.offline = Some(true);
        assert!(config.validate_git_credentials().is_ok());
    }

    /// `--author ""` overrides a valid author of the file with an empty one,
    /// which the config validation then refuses.
    #[test]
    fn an_empty_author_flag_value_is_rejected_by_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(
            &path,
            "git:\n  author: my-user\n  email: user@example.com\n  sigma_repo_path: sigma\n",
        )
        .unwrap();
        let cli = CliArgs {
            author: Some(String::new()),
            ..Default::default()
        };

        let err = Config::load_with_cli(&path, &cli).unwrap_err();
        assert!(
            err.to_string().contains("'git.author' is required"),
            "{err}"
        );
    }
}
/// Load custom channel mappings from a YAML file.
/// Returns an empty HashMap if the file does not exist or cannot be parsed.
pub fn load_custom_channel_mapping(
    path: &std::path::Path,
) -> std::collections::HashMap<String, String> {
    if !path.exists() {
        return std::collections::HashMap::new();
    }
    match std::fs::read_to_string(path) {
        Ok(content) => {
            if content.trim().is_empty() {
                tracing::info!("Empty custom_channels.yaml at {:?}", path);
                return std::collections::HashMap::new();
            }
            match serde_yaml::from_str::<CustomChannels>(&content) {
                Ok(custom) => {
                    tracing::info!(
                        "Loaded {} custom channel mappings from {:?}",
                        custom.channels.len(),
                        path
                    );
                    custom.channels
                }
                Err(e) => {
                    tracing::warn!("Failed to parse custom_channels.yaml at {:?}: {}", path, e);
                    std::collections::HashMap::new()
                }
            }
        }
        Err(e) => {
            tracing::warn!("Failed to read custom_channels.yaml at {:?}: {}", path, e);
            std::collections::HashMap::new()
        }
    }
}

#[cfg(test)]
mod tests;
