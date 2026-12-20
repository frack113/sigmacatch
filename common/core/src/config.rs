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
    /// Path to SSH private key (optional). If empty, uses default SSH agent.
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
    /// empty or absent, the default `sigmacatch/<YYYYMMDD>` branch (today's
    /// date) is used.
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

/// Re-export Product from sigmacatch_types for rule filtering.
pub use crate::types::Product;

/// Re-export rule filter config from sigmacatch_rule.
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
    /// Logging setup (levels, file rotation).
    pub log: LogConfig,
    /// Rule-loading filters.
    #[serde(default)]
    pub filter: SigmaFilterConfig,
    /// Git/fork/contrib behaviour.
    #[serde(default)]
    pub git: GitConfig,
    /// Event collection backend: `winevt`.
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

    /// Parse `config.yaml`, adding an actionable hint when a removed key is
    /// still present (the HTTP + token transport no longer exists).
    fn parse_yaml(yaml: &str) -> Result<Self> {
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
        if !self.git.author.is_empty()
            && !self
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
        // (full) paths are allowed; consumers resolve relative paths against
        // the config file's directory.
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
    /// (empty → fall back to the default `sigmacatch/<YYYYMMDD>`).
    pub branch: Option<String>,
    /// `--hir-cache <PATH>`: persistent HIR cache file to warm-start the
    /// detection engine on the next run (skips rule recompilation).
    pub hir_cache: Option<PathBuf>,
    /// `--inputs <LIST>`: Linux sources to run, comma-separated. `None` means
    /// every compiled and available source (the historical behaviour).
    pub inputs: Option<Vec<String>>,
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
    --branch <NAME>           Working branch name (empty = sigmacatch/<today's date>)
    --hir-cache <PATH>        Persistent HIR cache file (warm-start: skip rule
                              recompilation on next run; None = compile every run)
    --inputs <LIST>           Linux sources to run, comma-separated
                              (auditd, syslog, sysmon, ebpf; default: all available)
";

/// Parse CLI arguments from environment.
pub fn parse_args() -> CliArgs {
    let args: Vec<String> = std::env::args().collect();
    parse_args_from(&args)
}

/// Core argument parsing over an explicit argv (`args[0]` = program name).
fn parse_args_from(args: &[String]) -> CliArgs {
    for arg in args {
        if arg == "--help" || arg == "-h" {
            print!("{HELP}");
            std::process::exit(0);
        }
    }
    let mut author = None;
    let mut all_rules = false;
    let mut offline = false;
    let mut contrib = false;
    let mut verbose = false;
    let mut max_runs: Option<u32> = None;
    let mut dry_run = false;
    let mut evtx_path: Option<PathBuf> = None;
    let mut branch = None;
    let mut hir_cache: Option<PathBuf> = None;
    let mut inputs: Option<Vec<String>> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--author" => {
                i += 1;
                match args.get(i) {
                    Some(v) if !v.starts_with('-') => author = Some(v.clone()),
                    _ => {
                        eprintln!("Error: --author requires a value");
                        std::process::exit(1);
                    }
                }
            }
            "-a" | "--all-rules" => all_rules = true,
            "-c" | "--contrib" => contrib = true,
            "-o" | "--offline" => offline = true,
            "-r" | "--max-runs" => {
                i += 1;
                if let Some(n) = args.get(i) {
                    match n.parse::<u32>() {
                        // 0 = unlimited (documented in --help): mapped to no limit.
                        Ok(v) if v > 0 => max_runs = Some(v),
                        Ok(_) => max_runs = None,
                        Err(_) => {
                            eprintln!("Error: --max-runs requires a numeric value");
                            std::process::exit(1);
                        }
                    }
                } else {
                    eprintln!("Error: --max-runs requires a value");
                    std::process::exit(1);
                }
            }
            "-v" | "--verbose" => verbose = true,
            "-n" | "--dry-run" => dry_run = true,
            "--evtx" => {
                i += 1;
                match args.get(i) {
                    Some(v) if !v.starts_with('-') => evtx_path = Some(PathBuf::from(v)),
                    _ => {
                        eprintln!("Error: --evtx requires a value");
                        std::process::exit(1);
                    }
                }
            }
            "--branch" => {
                i += 1;
                match args.get(i) {
                    Some(v) if !v.starts_with('-') => branch = Some(v.clone()),
                    _ => {
                        eprintln!("Error: --branch requires a value");
                        std::process::exit(1);
                    }
                }
            }
            "--hir-cache" => {
                i += 1;
                match args.get(i) {
                    Some(v) if !v.starts_with('-') => hir_cache = Some(PathBuf::from(v)),
                    _ => {
                        eprintln!("Error: --hir-cache requires a value");
                        std::process::exit(1);
                    }
                }
            }
            "--inputs" => {
                i += 1;
                match args.get(i) {
                    Some(v) if !v.starts_with('-') => match parse_input_list(v) {
                        Ok(list) => inputs = Some(list),
                        Err(message) => {
                            eprintln!("Error: {message}");
                            std::process::exit(1);
                        }
                    },
                    _ => {
                        eprintln!("Error: --inputs requires a value");
                        std::process::exit(1);
                    }
                }
            }
            unknown => {
                eprintln!("Error: unknown flag `{}`", unknown);
                std::process::exit(1);
            }
        }
        i += 1;
    }
    CliArgs {
        author,
        all_rules,
        offline,
        contrib,
        verbose,
        max_runs,
        dry_run,
        evtx_path,
        branch,
        hir_cache,
        inputs,
    }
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

    fn args(list: &[&str]) -> Vec<String> {
        std::iter::once("sigmacatch")
            .chain(list.iter().copied())
            .map(String::from)
            .collect()
    }

    #[test]
    fn test_parse_author_takes_next_token() {
        let parsed = parse_args_from(&args(&["--author", "frack113"]));
        assert_eq!(parsed.author.as_deref(), Some("frack113"));
    }

    #[test]
    fn test_parse_max_runs_zero_means_unlimited() {
        let parsed = parse_args_from(&args(&["-r", "0"]));
        assert_eq!(parsed.max_runs, None);
    }

    #[test]
    fn test_parse_max_runs_positive() {
        let parsed = parse_args_from(&args(&["--max-runs", "3"]));
        assert_eq!(parsed.max_runs, Some(3));
    }

    #[test]
    fn test_parse_flags_combined() {
        let parsed = parse_args_from(&args(&["-a", "-c", "-o", "-v", "--author", "bob"]));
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
        let parsed = parse_args_from(&args(&["--dry-run"]));
        assert!(parsed.dry_run);
        let parsed = parse_args_from(&args(&["-n"]));
        assert!(parsed.dry_run);
    }

    #[test]
    fn test_parse_inputs_splits_and_dedupes() {
        let parsed = parse_args_from(&args(&["--inputs", "auditd, syslog,auditd"]));
        assert_eq!(
            parsed.inputs,
            Some(vec!["auditd".to_string(), "syslog".to_string()])
        );
    }

    #[test]
    fn test_parse_inputs_absent_by_default() {
        let parsed = parse_args_from(&args(&[]));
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
        let parsed = parse_args_from(&args(&["--evtx", "/data/logs"]));
        assert_eq!(
            parsed.evtx_path.as_deref(),
            Some(std::path::Path::new("/data/logs"))
        );
    }

    #[test]
    fn test_parse_evtx_absent_is_none() {
        let parsed = parse_args_from(&args(&["--verbose"]));
        assert_eq!(parsed.evtx_path, None);
    }

    #[test]
    fn test_parse_branch_takes_next_token() {
        let parsed = parse_args_from(&args(&["--branch", "sigmacatch/my-experiment"]));
        assert_eq!(parsed.branch.as_deref(), Some("sigmacatch/my-experiment"));
    }

    #[test]
    fn test_parse_branch_empty_is_some_empty() {
        let parsed = parse_args_from(&args(&["--branch", ""]));
        assert_eq!(parsed.branch.as_deref(), Some(""));
    }

    #[test]
    fn test_parse_branch_absent_is_none() {
        let parsed = parse_args_from(&args(&["--author", "bob"]));
        assert_eq!(parsed.branch, None);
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
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_load_custom_mapping_missing_file() {
        let path = std::path::Path::new("/nonexistent/custom_channels_nonexistent.yaml");
        let result = load_custom_channel_mapping(path);
        assert!(
            result.is_empty(),
            "missing file should return empty HashMap"
        );
    }

    #[test]
    fn test_load_custom_mapping_valid_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("custom_channels.yaml");
        {
            let mut file = std::fs::File::create(&path).unwrap();
            writeln!(file, "channels:").unwrap();
            writeln!(file, "  'Custom-Channel/Operational': 'custom_service'").unwrap();
            writeln!(file, "  'Another-Channel': 'another_service'").unwrap();
        }
        let result = load_custom_channel_mapping(&path);
        assert_eq!(result.len(), 2);
        assert_eq!(
            result.get("Custom-Channel/Operational"),
            Some(&"custom_service".to_string())
        );
        assert_eq!(
            result.get("Another-Channel"),
            Some(&"another_service".to_string())
        );
    }

    #[test]
    fn test_load_custom_mapping_malformed_yaml() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("custom_channels.yaml");
        {
            let mut file = std::fs::File::create(&path).unwrap();
            writeln!(file, "channels: {{invalid yaml content<<<").unwrap();
        }
        let result = load_custom_channel_mapping(&path);
        assert!(
            result.is_empty(),
            "malformed YAML should return empty HashMap"
        );
    }

    #[test]
    fn test_load_custom_mapping_empty_yaml() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("custom_channels.yaml");
        std::fs::File::create(&path).unwrap();
        let result = load_custom_channel_mapping(&path);
        assert!(
            result.is_empty(),
            "empty YAML should return empty HashMap without warning"
        );
    }

    #[test]
    fn test_is_offline_default_false() {
        let cfg = GitConfig::default();
        assert!(!cfg.is_offline(), "offline must default to false");
    }

    #[test]
    fn test_is_contrib_default_false() {
        let cfg = GitConfig::default();
        assert!(!cfg.is_contrib(), "contrib must default to false");
    }

    #[test]
    fn test_is_offline_true_when_some_true() {
        let cfg = GitConfig {
            offline: Some(true),
            ..GitConfig::default()
        };
        assert!(cfg.is_offline());
    }

    #[test]
    fn test_is_contrib_true_when_some_true() {
        let cfg = GitConfig {
            contrib: Some(true),
            ..GitConfig::default()
        };
        assert!(cfg.is_contrib());
    }

    /// Fully offline + no contrib → no network needed (no token required).
    #[test]
    fn test_needs_network_false_fully_offline() {
        let cfg = GitConfig {
            offline: Some(true),
            contrib: Some(false),
            ..GitConfig::default()
        };
        assert!(!cfg.needs_network());
    }

    /// Default config pulls at startup → network needed.
    #[test]
    fn test_needs_network_true_default() {
        let cfg = GitConfig::default();
        assert!(cfg.needs_network());
    }

    /// The predicate stays defensive: if a raw `GitConfig` somehow carries both
    /// flags (normalization already forces `contrib = false` at `Config` level),
    /// the push would still need the network.
    #[test]
    fn test_needs_network_true_offline_with_contrib() {
        let cfg = GitConfig {
            offline: Some(true),
            contrib: Some(true),
            ..GitConfig::default()
        };
        assert!(cfg.needs_network());
    }

    /// `--offline` / `--contrib` flags must override the parsed config, and
    /// offline wins over contrib (normalized to `false`).
    #[test]
    fn test_load_with_cli_applies_offline_and_contrib() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        {
            let mut file = std::fs::File::create(&path).unwrap();
            writeln!(file, "git:").unwrap();
            writeln!(file, "  author: my-user").unwrap();
            writeln!(file, "  email: me@example.com").unwrap();
        }
        let cli = CliArgs {
            offline: true,
            contrib: true,
            ..CliArgs::default()
        };
        let config = Config::load_with_cli(&path, &cli).unwrap();
        assert!(config.git.is_offline(), "CLI --offline must enable offline");
        assert!(
            !config.git.is_contrib(),
            "offline must normalize contrib to false"
        );
    }

    /// `--contrib` alone (no `--offline`) must enable contrib.
    #[test]
    fn test_load_with_cli_contrib_only_enables_contrib() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        {
            let mut file = std::fs::File::create(&path).unwrap();
            writeln!(file, "git:").unwrap();
            writeln!(file, "  author: my-user").unwrap();
            writeln!(file, "  email: me@example.com").unwrap();
        }
        let cli = CliArgs {
            offline: false,
            contrib: true,
            ..CliArgs::default()
        };
        let config = Config::load_with_cli(&path, &cli).unwrap();
        assert!(!config.git.is_offline());
        assert!(config.git.is_contrib(), "CLI --contrib must enable contrib");
    }

    /// `offline: true` + `contrib: true` in config.yaml is accepted but contrib
    /// is normalized to `false` (offline wins).
    #[test]
    fn test_load_offline_and_contrib_from_yaml_normalizes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        {
            let mut file = std::fs::File::create(&path).unwrap();
            writeln!(file, "git:").unwrap();
            writeln!(file, "  author: my-user").unwrap();
            writeln!(file, "  email: me@example.com").unwrap();
            writeln!(file, "  offline: true").unwrap();
            writeln!(file, "  contrib: true").unwrap();
        }
        let config = Config::load(&path).unwrap();
        assert!(config.git.is_offline());
        assert!(
            !config.git.is_contrib(),
            "offline must normalize contrib to false"
        );
        assert!(
            !config.git.needs_network(),
            "normalized offline config must not need the network"
        );
    }

    /// Dry-run without `config.yaml` must fall back to defaults and succeed even
    /// though the default author is the placeholder that `validate()` rejects —
    /// this pins the deliberate omission of `config.validate()`.
    #[test]
    fn test_load_for_dry_run_missing_file_uses_defaults_without_validation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let config = Config::load_for_dry_run(&path, &CliArgs::default()).unwrap();
        assert!(!path.exists(), "dry-run must never create config.yaml");
        assert_eq!(
            config.git.author, "sigmacatch",
            "default placeholder author must be tolerated (validate() is skipped)"
        );
    }

    /// `--author` / `--offline` overrides apply in dry-run exactly like
    /// `load_with_cli`, minus `--contrib` and validation: a placeholder author
    /// in the file must not abort the run.
    #[test]
    fn test_load_for_dry_run_applies_cli_overrides_without_validation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        {
            let mut file = std::fs::File::create(&path).unwrap();
            writeln!(file, "git:").unwrap();
            writeln!(file, "  author: sigmacatch").unwrap();
            writeln!(file, "  contrib: true").unwrap();
        }
        let cli = CliArgs {
            author: Some("cli-user".to_string()),
            offline: true,
            contrib: true,
            ..CliArgs::default()
        };
        let config = Config::load_for_dry_run(&path, &cli).unwrap();
        assert_eq!(config.git.author.as_str(), "cli-user");
        assert!(config.git.is_offline(), "CLI --offline must enable offline");
        assert!(
            !config.git.is_contrib(),
            "offline must normalize contrib to false"
        );
    }

    /// `--hir-cache` was silently dropped in dry-run mode: `load_for_dry_run`
    /// applied `--author`, `--branch` and `--offline` but not this one, so a
    /// dry-run always recompiled and the cache could never be exercised.
    #[test]
    fn test_load_for_dry_run_honours_hir_cache_flag() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::File::create(&path).unwrap();

        // Absent by default: a bare dry-run still writes nothing on disk.
        let plain = Config::load_for_dry_run(&path, &CliArgs::default()).unwrap();
        assert!(
            plain.hir_cache.is_none(),
            "a dry-run without --hir-cache must not touch the cache"
        );

        // Explicit opt-in is honoured.
        let cli = CliArgs {
            hir_cache: Some(PathBuf::from("hir.bin")),
            ..CliArgs::default()
        };
        let config = Config::load_for_dry_run(&path, &cli).unwrap();
        assert_eq!(config.hir_cache.as_deref(), Some("hir.bin"));
    }

    /// The cross-rule Aho-Corasick and bloom prefilters are opt-in, and the
    /// `engine:` block toggles them independently.
    #[test]
    fn test_engine_prefilters_default_off_and_configurable() {
        assert!(!EngineConfig::default().cross_rule_ac);
        assert!(!EngineConfig::default().bloom_prefilter);
        assert!(!Config::default().engine.cross_rule_ac);

        let parsed = Config::parse_yaml("engine:\n  bloom_prefilter: true\n").unwrap();
        assert!(parsed.engine.bloom_prefilter);
        assert!(!parsed.engine.cross_rule_ac);

        let err = Config::parse_yaml("engine:\n  nope: true\n").unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    #[test]
    fn test_collector_product_is_only_a_default() {
        let mut implicit = Config::parse_yaml("git:\n  author: test\n").unwrap();
        implicit.apply_collector_product_default("linux");
        assert_eq!(implicit.filter.product, "linux");

        let mut explicit = Config::parse_yaml("filter:\n  product: macos\n").unwrap();
        explicit.apply_collector_product_default("linux");
        assert_eq!(explicit.filter.product, "macos");
    }

    /// A cache declared in the file, with no CLI flag, is still honoured.
    #[test]
    fn test_load_for_dry_run_keeps_hir_cache_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        {
            let mut file = std::fs::File::create(&path).unwrap();
            writeln!(file, "hir_cache: from-file.bin").unwrap();
        }
        let config = Config::load_for_dry_run(&path, &CliArgs::default()).unwrap();
        assert_eq!(config.hir_cache.as_deref(), Some("from-file.bin"));
    }

    /// `git.sigma_repo_path` may be an absolute (full) path — the validator
    /// must accept it so Windows deployments can point straight at the repo.
    #[test]
    fn test_validate_accepts_absolute_sigma_repo_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let absolute = dir.path().join("sigma");
        {
            let mut file = std::fs::File::create(&path).unwrap();
            writeln!(file, "git:").unwrap();
            writeln!(file, "  author: someuser").unwrap();
            writeln!(file, "  email: someuser@example.com").unwrap();
            writeln!(file, "  offline: true").unwrap();
            writeln!(file, "  sigma_repo_path: {}", absolute.display()).unwrap();
        }
        let config = Config::load(&path).unwrap();
        assert_eq!(
            PathBuf::from(&config.git.sigma_repo_path),
            absolute,
            "absolute sigma_repo_path must be kept as-is"
        );
    }

    /// `git.sigma_repo_path` must still reject `..` path traversal.
    #[test]
    fn test_validate_rejects_traversal_sigma_repo_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        {
            let mut file = std::fs::File::create(&path).unwrap();
            writeln!(file, "git:").unwrap();
            writeln!(file, "  author: someuser").unwrap();
            writeln!(file, "  email: someuser@example.com").unwrap();
            writeln!(file, "  offline: true").unwrap();
            writeln!(file, "  sigma_repo_path: ../escape").unwrap();
        }
        let err = Config::load(&path).unwrap_err();
        assert!(
            err.to_string().contains("path traversal"),
            "unexpected error: {err}"
        );
    }

    /// A config written before the SSH-only switch still carries
    /// `github_token`/`transport`. It must fail loudly, with the hint that says
    /// which keys to delete — not with a bare "unknown field".
    #[test]
    fn test_load_removed_http_transport_keys_gets_migration_hint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        {
            let mut file = std::fs::File::create(&path).unwrap();
            writeln!(file, "git:").unwrap();
            writeln!(file, "  author: someuser").unwrap();
            writeln!(file, "  email: someuser@example.com").unwrap();
            writeln!(file, "  github_token: ghp_token").unwrap();
            writeln!(file, "  transport: http").unwrap();
        }
        let err = Config::load(&path).unwrap_err().to_string();
        assert!(err.contains("unknown field"), "unexpected error: {err}");
        assert!(err.contains("github_token"), "unexpected error: {err}");
        assert!(
            err.contains("SSH only") && err.contains("Delete"),
            "the error must tell the user what to delete, got: {err}"
        );
    }

    /// The transport is SSH-only: an HTTPS clone URL is rejected at startup
    /// instead of failing later at the first fetch.
    #[test]
    fn test_validate_rejects_https_sigma_repo_url() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        {
            let mut file = std::fs::File::create(&path).unwrap();
            writeln!(file, "git:").unwrap();
            writeln!(file, "  author: someuser").unwrap();
            writeln!(file, "  email: someuser@example.com").unwrap();
            writeln!(file, "  offline: true").unwrap();
            writeln!(
                file,
                "  sigma_repo_url: https://github.com/SigmaHQ/sigma.git"
            )
            .unwrap();
        }
        let err = Config::load(&path).unwrap_err().to_string();
        assert!(err.contains("SSH URL"), "unexpected error: {err}");
    }

    #[test]
    fn test_placeholders_accept_list_and_scalar() {
        let parsed = Config::parse_yaml(
            "placeholders:\n  Servers:\n    - srv-*\n    - srv2-*\n  Administrators: '*\\Administrator'\n  Workstations: 'ws-*, ws2-*'\n",
        )
        .unwrap();
        assert_eq!(
            parsed.placeholders.get("Servers"),
            Some(&vec!["srv-*".to_string(), "srv2-*".to_string()])
        );
        assert_eq!(
            parsed.placeholders.get("Administrators"),
            Some(&vec!["*\\Administrator".to_string()])
        );
        assert_eq!(
            parsed.placeholders.get("Workstations"),
            Some(&vec!["ws-*".to_string(), "ws2-*".to_string()])
        );
        assert!(Config::default().placeholders.is_empty());
    }

    #[test]
    fn test_validate_placeholders_rejects_malformed_entries() {
        for (yaml, expected) in [
            ("placeholders:\n  '%Servers%': srv-*\n", "placeholder name"),
            (
                "placeholders:\n  'Server Systems': srv-*\n",
                "placeholder name",
            ),
            ("placeholders:\n  Servers: []\n", "lists no values"),
            ("placeholders:\n  Servers: ''\n", "empty replacement"),
            (
                "placeholders:\n  Servers: 'srv-*, ,srv2-*'\n",
                "empty replacement",
            ),
        ] {
            let config = Config::parse_yaml(yaml).unwrap();
            let err = config
                .placeholders
                .validate()
                .expect_err("malformed placeholder config must be rejected")
                .to_string();
            assert!(
                err.contains(expected),
                "unexpected error for {yaml:?}: {err}"
            );
        }
    }

    /// `regressiondata-check` reads only the `placeholders:` block of a
    /// self-contained root's config: the rest (a placeholder `git.author`, an
    /// unknown key) must not matter, the block itself is still validated.
    #[test]
    fn load_placeholders_reads_only_that_block() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(
            &path,
            "git:\n  author: sigmacatch\nnot_a_key: 1\nplaceholders:\n  Servers: 'srv-01, srv-02'\n",
        )
        .unwrap();
        let placeholders = Config::load_placeholders(&path).unwrap();
        assert_eq!(
            placeholders.get("Servers"),
            Some(&vec!["srv-01".to_string(), "srv-02".to_string()])
        );

        std::fs::write(&path, "log:\n  level_file: info\n").unwrap();
        assert!(Config::load_placeholders(&path).unwrap().is_empty());

        std::fs::write(&path, "placeholders:\n  '%Servers%': srv\n").unwrap();
        let err = Config::load_placeholders(&path).unwrap_err().to_string();
        assert!(err.contains("placeholder name"), "{err}");
    }

    #[test]
    fn csv_column_reads_one_column_under_its_header() {
        let table = "\u{feff}account,comment\r\n\
                     admin, built-in\r\n\
                     \"ops, \"\"root\"\"\",quoted\r\n\
                     \r\n\
                     ,empty cell skipped\r\n\
                     svc-*,\"multi\nline\"\n";
        assert_eq!(
            csv_column(table, None).unwrap(),
            ["admin", "ops, \"root\"", "svc-*"]
        );
        assert_eq!(
            csv_column(table, Some("comment")).unwrap(),
            ["built-in", "quoted", "empty cell skipped", "multi\nline"]
        );
        assert!(
            csv_column(table, Some("nope"))
                .unwrap_err()
                .contains("no column 'nope'")
        );
        assert!(
            csv_column("account\n\n", None)
                .unwrap_err()
                .contains("no value")
        );
        assert!(csv_column("", None).unwrap_err().contains("no header"));
        assert!(
            csv_column("a\n\"open", None)
                .unwrap_err()
                .contains("unterminated")
        );
    }

    /// A `file:` placeholder reads its CSV relative to `config.yaml`, on every
    /// load path; a missing file or column fails naming the placeholder.
    #[test]
    fn placeholder_files_resolve_against_the_config_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("lookups")).unwrap();
        std::fs::write(
            dir.path().join("lookups").join("admins.csv"),
            "name,role\nadmin,a\nroot,b\n",
        )
        .unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(
            &path,
            "git:\n  offline: true\nplaceholders:\n  Administrators:\n    file: lookups/admins.csv\n  \
             Roles:\n    file: lookups/admins.csv\n    column: role\n  Servers: srv-*\n",
        )
        .unwrap();
        for placeholders in [
            Config::load_placeholders(&path).unwrap(),
            Config::load_for_dry_run(&path, &CliArgs::default())
                .unwrap()
                .placeholders,
        ] {
            assert_eq!(
                placeholders.get("Administrators").unwrap(),
                &["admin", "root"]
            );
            assert_eq!(placeholders.get("Roles").unwrap(), &["a", "b"]);
            assert_eq!(placeholders.get("Servers").unwrap(), &["srv-*"]);
        }

        std::fs::write(
            &path,
            "placeholders:\n  Administrators:\n    file: lookups/missing.csv\n",
        )
        .unwrap();
        let err = Config::load_placeholders(&path).unwrap_err().to_string();
        assert!(
            err.contains("'Administrators'") && err.contains("missing.csv"),
            "{err}"
        );

        std::fs::write(
            &path,
            "placeholders:\n  Administrators:\n    file: lookups/admins.csv\n    column: nope\n",
        )
        .unwrap();
        let err = Config::load_placeholders(&path).unwrap_err().to_string();
        assert!(err.contains("no column 'nope'"), "{err}");

        // Parsed but never resolved: validation refuses it rather than
        // running with the placeholder silently unset.
        let parsed = Config::parse_yaml("placeholders:\n  A:\n    file: x.csv\n").unwrap();
        assert!(parsed.placeholders.validate().is_err());
    }

    #[test]
    fn regression_correlation_options_have_planned_defaults() {
        let config = Config::parse_yaml("{}").unwrap();
        assert!(!config.regression.correlation);
        assert_eq!(config.regression.correlation_max_timespan, "15m");
        assert_eq!(config.regression.correlation_max_timespan_secs(), 900);
        assert_eq!(config.regression.event_count_max, 100);
        config.validate_regression_settings().unwrap();
    }

    #[test]
    fn regression_correlation_options_accept_other_values() {
        let config = Config::parse_yaml(
            "regression:\n  correlation: true\n  correlation_max_timespan: 30m\n  event_count_max: 500\n",
        )
        .unwrap();
        assert!(config.regression.correlation);
        assert_eq!(config.regression.correlation_max_timespan_secs(), 1800);
        assert_eq!(config.regression.event_count_max, 500);
        config.validate_regression_settings().unwrap();
    }

    #[test]
    fn regression_correlation_options_reject_invalid_values() {
        for yaml in [
            "regression:\n  correlation_max_timespan: never\n",
            "regression:\n  correlation_max_timespan: 0m\n",
            "regression:\n  event_count_max: 0\n",
        ] {
            let config = Config::parse_yaml(yaml).unwrap();
            let err = config
                .validate_regression_settings()
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("regression."),
                "unexpected error for {yaml:?}: {err}"
            );
        }
    }
}
