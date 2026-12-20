// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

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
