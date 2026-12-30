// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

use super::*;
use std::fs;

const MINIMAL_RULE: &str = r#"title: Test Rule
id: 11111111-1111-1111-1111-111111111111
status: stable
level: critical
author: Test Author
logsource:
  product: windows
  service: sysmon
  category: process_creation
detection:
  selection:
    EventID: 1
  condition: selection
"#;

fn write_rules(dir: &Path, files: &[(&str, &str)]) {
    for (name, content) in files {
        fs::write(dir.join(name), content).unwrap();
    }
}

/// rsigma rejects a string modifier placed before `fieldref` while parsing,
/// so this file never reaches the engine.
const UNPARSABLE_RULE: &str = r#"title: Unparsable Rule
id: 33333333-3333-3333-3333-333333333333
status: stable
level: critical
author: Test Author
logsource:
  product: windows
  service: sysmon
  category: process_creation
detection:
  selection:
    Image|contains|fieldref: "foo"
  condition: selection
"#;

#[test]
fn test_ruleset_counts_parse_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[("good.yml", MINIMAL_RULE), ("bad.yml", UNPARSABLE_RULE)],
    );

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();

    // The bad rule is skipped, so it cannot be detected. That loss has to
    // be visible in the counters rather than only in a log line.
    assert_eq!(set.len(), 1);
    assert_eq!(set.stats().rules_parse_failed, 1);
    assert_eq!(set.stats().rules_loaded, 1);
}

#[test]
fn test_ruleset_reports_no_parse_failures_on_clean_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("good.yml", MINIMAL_RULE)]);

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
    assert_eq!(set.stats().rules_parse_failed, 0);
}

/// An explicit list of rule directories is loaded as given: a directory name
/// `rules*` discovery would never pick up is read, and a `rules*` directory
/// left out of the list is not.
#[test]
fn test_explicit_rule_directories_are_loaded_as_given() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("sigma");
    let listed = root.join("custom-rules");
    let skipped = root.join("rules");
    fs::create_dir_all(&listed).unwrap();
    fs::create_dir_all(&skipped).unwrap();
    write_rules(&listed, &[("good.yml", MINIMAL_RULE)]);
    let other = MINIMAL_RULE.replace(
        "11111111-1111-1111-1111-111111111111",
        "22222222-2222-2222-2222-222222222222",
    );
    write_rules(&skipped, &[("other.yml", &other)]);

    let set = SigmahqRules::new_from_dirs_with_correlations(
        std::slice::from_ref(&listed),
        CorrelationLoadConfig::default(),
    )
    .unwrap();

    assert_eq!(set.len(), 1);
    assert_eq!(set.stats().rules_loaded, 1);
    assert!(
        set.get(&Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap())
            .is_some(),
        "the listed directory's rule must load"
    );
    assert!(
        set.get(&Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap())
            .is_none(),
        "a rules* directory outside the list must stay out"
    );

    // A directory holding no rule file is refused instead of yielding an
    // empty set that would then report every entry as a missing rule.
    fs::create_dir_all(root.join("empty")).unwrap();
    let err = SigmahqRules::new_from_dirs_with_correlations(
        &[root.join("empty")],
        CorrelationLoadConfig::default(),
    )
    .unwrap_err();
    assert!(matches!(err, RulesError::NoRulesDirs(_)), "got: {err}");
}

/// Sigma v1.x aggregation. sigmacatch does not evaluate `detection.timeframe`,
/// so the window is ignored and the rule degrades to a per-event match.
const TIMEFRAME_RULE: &str = r#"title: Aggregated Rule
id: 44444444-4444-4444-4444-444444444444
status: stable
level: critical
author: Test Author
logsource:
  product: windows
  service: sysmon
  category: process_creation
detection:
  selection:
    EventID: 1
  timeframe: 15m
  condition: selection
"#;

#[test]
fn test_ruleset_counts_ignored_timeframes() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[("good.yml", MINIMAL_RULE), ("agg.yml", TIMEFRAME_RULE)],
    );

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();

    // The rule still loads — the window is simply not honoured — so the
    // degradation has to be reported through the counters.
    assert_eq!(set.len(), 2);
    assert_eq!(set.stats().rules_timeframe_ignored, 1);
    assert_eq!(set.stats().rules_parse_failed, 0);
}

#[test]
fn test_ruleset_reports_no_timeframes_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("good.yml", MINIMAL_RULE)]);

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
    assert_eq!(set.stats().rules_timeframe_ignored, 0);
}

/// Correlation documents are dropped when correlation capture is disabled
/// (the default): they must be counted rather than silently dropped.
const CORRELATION_RULE: &str = r#"title: Test Correlation
id: 55555555-5555-5555-5555-555555555555
status: experimental
description: Several test events close together.
author: Test Author
level: high
correlation:
  type: event_count
  rules:
    - 11111111-1111-1111-1111-111111111111
  timespan: 5m
  condition:
    gte: 3
"#;

#[test]
fn test_ruleset_counts_dropped_correlations() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[("good.yml", MINIMAL_RULE), ("corr.yml", CORRELATION_RULE)],
    );

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();

    // Correlation capture is disabled by default, so the loss must be visible
    // in the counters instead of vanishing with the document.
    assert_eq!(set.len(), 1);
    assert_eq!(set.stats().correlation_rules_dropped, 1);
    assert_eq!(set.stats().rules_parse_failed, 0);
}

#[test]
fn test_ruleset_reports_no_dropped_correlations_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("good.yml", MINIMAL_RULE)]);

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
    assert_eq!(set.stats().correlation_rules_dropped, 0);
}

const DEADMAN_CORRELATION: &str = r#"title: Host stopped sending heartbeats
id: 77777777-7777-4777-8777-777777777777
status: experimental
correlation:
  type: temporal
  group-by:
    - host.id
  timespan: 10m
  condition: not host_heartbeat
"#;

fn enabled_correlations() -> CorrelationLoadConfig {
    CorrelationLoadConfig {
        enabled: true,
        max_timespan_secs: 15 * 60,
        event_count_max: 100,
    }
}

#[test]
fn correlation_enabled_keeps_a_capturable_correlation() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[("good.yml", MINIMAL_RULE), ("corr.yml", CORRELATION_RULE)],
    );

    let set = SigmahqRules::new_from_path_with_correlations(
        &tmp.path().join("sigma"),
        enabled_correlations(),
    )
    .unwrap();

    assert_eq!(set.len(), 1);
    assert_eq!(set.stats().correlation_rules_dropped, 0);
    assert_eq!(set.stats().correlations_loaded, 1);
    assert_eq!(set.correlations().len(), 1);
    let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
    assert!(set.get_correlation_path(&corr_id).is_some());
    // The base rule is in a different file: not internal.
    assert!(
        !set.is_internal_rule(&Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap())
    );

    let filtered = set.filter(SigmaFilterConfig::default());
    assert_eq!(filtered.correlations().len(), 1);
    assert_eq!(filtered.stats().correlations_loaded, 1);
}

#[test]
fn correlation_enabled_skips_deadman_timespan_and_event_count() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    let too_long = CORRELATION_RULE.replace("timespan: 5m", "timespan: 30m");
    let too_many = CORRELATION_RULE
        .replace(
            "55555555-5555-5555-5555-555555555555",
            "55555555-5555-5555-5555-555555555556",
        )
        .replace("gte: 3", "gte: 200");
    write_rules(
        &rules_dir,
        &[
            ("good.yml", MINIMAL_RULE),
            ("deadman.yml", DEADMAN_CORRELATION),
            ("long.yml", &too_long),
            ("many.yml", &too_many),
        ],
    );

    let set = SigmahqRules::new_from_path_with_correlations(
        &tmp.path().join("sigma"),
        enabled_correlations(),
    )
    .unwrap();

    assert_eq!(set.correlations().len(), 0);
    assert_eq!(set.stats().correlations_loaded, 0);
    assert_eq!(set.stats().correlation_rules_skipped_deadman, 1);
    assert_eq!(set.stats().correlation_rules_skipped_timespan, 1);
    assert_eq!(set.stats().correlation_rules_skipped_event_count, 1);
}

/// In a multi-document YAML, the base rules of the correlation in the same
/// file are internal: no regression entry of their own.
#[test]
fn correlation_internal_base_rules_are_marked() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    let multi = format!("{MINIMAL_RULE}\n---\n{CORRELATION_RULE}");
    write_rules(&rules_dir, &[("combo.yml", &multi)]);

    let mut set = SigmahqRules::new_from_path_with_correlations(
        &tmp.path().join("sigma"),
        enabled_correlations(),
    )
    .unwrap();

    assert_eq!(set.len(), 1);
    assert_eq!(set.correlations().len(), 1);
    assert_eq!(set.stats().internal_base_rules, 1);
    assert!(
        set.is_internal_rule(&Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap())
    );
    let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
    assert!(!set.is_internal_rule(&corr_id));
    assert!(set.remove_correlation(&corr_id));
    assert!(set.correlations().is_empty());
}

/// Rule ids are compared as UUIDs (#219): a rule whose id is written in
/// uppercase is found by `get` and dropped by `remove_ids`/`remove_id`.
#[test]
fn an_uppercase_rule_id_is_found_and_removed_as_a_uuid() {
    const UPPER: &str = "title: Upper\nid: AAAAAAAA-AAAA-4AAA-9AAA-AAAAAAAAAAAA\nstatus: test\n\
            level: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    \
            EventID: 1\n  condition: selection\n";
    let id = Uuid::parse_str("aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("upper.yml", UPPER)]);
    let load = || SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();

    let mut set = load();
    assert_eq!(set.get(&id).map(|r| r.title.as_str()), Some("Upper"));
    set.remove_ids(&std::iter::once(id).collect());
    assert!(set.rules().is_empty());
    assert!(set.get(&id).is_none());

    let mut set = load();
    assert!(set.remove_id(&id));
    assert!(set.rules().is_empty());
}

#[test]
fn remove_ids_drops_matching_correlations() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[("good.yml", MINIMAL_RULE), ("corr.yml", CORRELATION_RULE)],
    );
    let mut set = SigmahqRules::new_from_path_with_correlations(
        &tmp.path().join("sigma"),
        enabled_correlations(),
    )
    .unwrap();
    let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
    assert!(set.get_correlation_path(&corr_id).is_some());

    let ids: HashSet<Uuid> = [
        corr_id,
        Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
    ]
    .into_iter()
    .collect();
    set.remove_ids(&ids);

    assert!(set.correlations().is_empty());
    assert!(set.get_correlation_path(&corr_id).is_none());
    assert_eq!(set.stats().correlations_loaded, 0);
    assert!(set.rules().is_empty());
}

/// The runner removes every rule that already has regression data before
/// filtering. A base rule of a still-loaded correlation must survive that
/// (as an internal rule), or `filter` drops the correlation with it.
#[test]
fn remove_ids_keeps_covered_base_rule_of_a_loaded_correlation() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[("good.yml", MINIMAL_RULE), ("corr.yml", CORRELATION_RULE)],
    );
    let mut set = SigmahqRules::new_from_path_with_correlations(
        &tmp.path().join("sigma"),
        enabled_correlations(),
    )
    .unwrap();
    let base_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    assert!(!set.is_internal_rule(&base_id));

    set.remove_ids(&std::iter::once(base_id).collect());
    assert_eq!(set.rules().len(), 1, "base rule kept for its correlation");
    assert!(
        set.is_internal_rule(&base_id),
        "covered base rule writes no entry of its own"
    );

    let filtered = set.filter(SigmaFilterConfig::default());
    assert_eq!(filtered.correlations().len(), 1);
    assert_eq!(filtered.stats().correlation_rules_filtered, 0);
    assert!(filtered.is_internal_rule(&base_id));
}

/// An internal base rule whose correlation is filtered out has nothing
/// left to feed: it is dropped instead of staying silenced forever.
#[test]
fn filter_drops_internal_rules_whose_correlation_is_gone() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    let linux_rule = MINIMAL_RULE
        .replace(
            "11111111-1111-1111-1111-111111111111",
            "22222222-2222-2222-2222-222222222222",
        )
        .replace("product: windows", "product: linux");
    let correlation = CORRELATION_RULE.replace(
        "    - 11111111-1111-1111-1111-111111111111\n",
        "    - 11111111-1111-1111-1111-111111111111\n    - 22222222-2222-2222-2222-222222222222\n",
    );
    let multi = format!("{MINIMAL_RULE}\n---\n{correlation}");
    write_rules(
        &rules_dir,
        &[("combo.yml", &multi), ("linux.yml", &linux_rule)],
    );
    let set = SigmahqRules::new_from_path_with_correlations(
        &tmp.path().join("sigma"),
        enabled_correlations(),
    )
    .unwrap();
    let internal = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    assert!(set.is_internal_rule(&internal));

    let filtered = set.filter(SigmaFilterConfig {
        product: "windows".to_string(),
        ..SigmaFilterConfig::default()
    });
    assert!(filtered.correlations().is_empty());
    assert!(
        filtered.get(&internal).is_none(),
        "orphan internal rule dropped"
    );
    assert!(!filtered.is_internal_rule(&internal));
    assert!(filtered.get_rule_path(&internal).is_none());
}

/// A correlation alone with its base rules keeps the file's directory; one
/// sharing its file with a standalone rule gets its own subdirectory.
#[test]
fn correlation_sharing_its_file_gets_its_own_output_path() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    let standalone = MINIMAL_RULE.replace(
        "11111111-1111-1111-1111-111111111111",
        "22222222-2222-2222-2222-222222222222",
    );
    let alone = format!("{MINIMAL_RULE}\n---\n{CORRELATION_RULE}");
    let shared_correlation = CORRELATION_RULE.replace(
        "55555555-5555-5555-5555-555555555555",
        "66666666-6666-6666-6666-666666666666",
    );
    let shared = format!("{shared_correlation}\n---\n{standalone}");
    write_rules(
        &rules_dir,
        &[("alone.yml", &alone), ("shared.yml", &shared)],
    );
    let set = SigmahqRules::new_from_path_with_correlations(
        &tmp.path().join("sigma"),
        enabled_correlations(),
    )
    .unwrap();

    let alone_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
    assert_eq!(
        RuleProvider::correlation_output_path(&set, &alone_id),
        Some(rules_dir.join("alone.yml"))
    );
    let shared_id = Uuid::parse_str("66666666-6666-6666-6666-666666666666").unwrap();
    assert_eq!(
        RuleProvider::correlation_output_path(&set, &shared_id),
        Some(rules_dir.join("shared").join(format!("{shared_id}.yml")))
    );
    let filtered = set.filter(SigmaFilterConfig::default());
    assert_eq!(
        RuleProvider::correlation_output_path(&filtered, &shared_id),
        Some(rules_dir.join("shared").join(format!("{shared_id}.yml")))
    );
}

#[test]
fn correlation_without_uuid_id_is_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    let no_id = CORRELATION_RULE.replace("id: 55555555-5555-5555-5555-555555555555\n", "");
    write_rules(
        &rules_dir,
        &[("good.yml", MINIMAL_RULE), ("corr.yml", &no_id)],
    );
    let set = SigmahqRules::new_from_path_with_correlations(
        &tmp.path().join("sigma"),
        enabled_correlations(),
    )
    .unwrap();
    assert!(set.correlations().is_empty());
    assert_eq!(set.stats().correlation_rules_skipped_unsupported, 1);
}

#[test]
fn filter_drops_correlation_whose_base_rule_is_filtered_out() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[("good.yml", MINIMAL_RULE), ("corr.yml", CORRELATION_RULE)],
    );
    let set = SigmahqRules::new_from_path_with_correlations(
        &tmp.path().join("sigma"),
        enabled_correlations(),
    )
    .unwrap();

    let linux_filter = SigmaFilterConfig {
        product: "linux".to_string(),
        ..SigmaFilterConfig::default()
    };
    let filtered = set.clone().filter(linux_filter);
    assert!(filtered.rules().is_empty());
    assert!(filtered.correlations().is_empty());
    assert_eq!(filtered.stats().correlations_loaded, 0);
    assert_eq!(filtered.stats().correlation_rules_filtered, 1);
    let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
    assert!(filtered.get_correlation_path(&corr_id).is_none());

    let windows_filter = SigmaFilterConfig {
        product: "windows".to_string(),
        ..SigmaFilterConfig::default()
    };
    let filtered = set.filter(windows_filter);
    assert_eq!(filtered.rules().len(), 1);
    assert_eq!(filtered.correlations().len(), 1);
    assert_eq!(filtered.stats().correlations_loaded, 1);
    assert_eq!(filtered.stats().correlation_rules_filtered, 0);
}

#[test]
fn test_ruleset_filter_preserves_dropped_correlation_count() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[("good.yml", MINIMAL_RULE), ("corr.yml", CORRELATION_RULE)],
    );

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
    let filtered = set.filter(SigmaFilterConfig::default());

    assert_eq!(filtered.stats().correlation_rules_dropped, 1);
}

/// Filter documents are parsed into `SigmaCollection::filters` but not
/// applied: they must be counted rather than silently dropped.
const FILTER_RULE: &str = r#"title: Test Filter
id: 66666666-6666-6666-6666-666666666666
status: test
description: Excludes a noisy event from the targeted rule.
author: Test Author
logsource:
  product: windows
  service: sysmon
  category: process_creation
filter:
  rules:
    - 11111111-1111-1111-1111-111111111111
  selection:
    EventID: 1
  condition: not selection
"#;

#[test]
fn test_ruleset_counts_dropped_filters() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[("good.yml", MINIMAL_RULE), ("filter.yml", FILTER_RULE)],
    );

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();

    // The filter is kept for the engine, which applies it to the rule it
    // targets.
    assert_eq!(set.len(), 1);
    assert_eq!(set.filters().len(), 1);
    assert_eq!(set.stats().filter_rules_loaded, 1);
    assert_eq!(set.stats().filter_rules_dropped, 0);
    assert_eq!(set.stats().rules_parse_failed, 0);
}

#[test]
fn test_ruleset_reports_no_dropped_filters_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("good.yml", MINIMAL_RULE)]);

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
    assert_eq!(set.stats().filter_rules_dropped, 0);
    assert_eq!(set.stats().filter_rules_loaded, 0);
}

#[test]
fn test_ruleset_filter_keeps_a_filter_whose_target_survives() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[("good.yml", MINIMAL_RULE), ("filter.yml", FILTER_RULE)],
    );

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
    let filtered = set.filter(SigmaFilterConfig::default());

    assert_eq!(filtered.stats().filter_rules_loaded, 1);
    assert_eq!(filtered.stats().filter_rules_dropped, 0);
}

/// A filter whose target the rule filter removes narrows nothing any more:
/// it is dropped and counted.
#[test]
fn test_ruleset_filter_drops_a_filter_whose_target_is_filtered_out() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[
            ("good.yml", MINIMAL_RULE),
            ("linux.yml", PRODUCT_NETWORK_RULE),
            ("filter.yml", FILTER_RULE),
        ],
    );
    let linux_only = SigmaFilterConfig {
        product: "linux".to_string(),
        ..Default::default()
    };

    let filtered = SigmahqRules::new_from_path(&tmp.path().join("sigma"))
        .unwrap()
        .filter(linux_only);

    assert_eq!(filtered.len(), 1);
    assert!(filtered.filters().is_empty());
    assert_eq!(filtered.stats().filter_rules_loaded, 0);
    assert_eq!(filtered.stats().filter_rules_dropped, 1);
}

/// The fingerprint follows a filter-only file: editing the filter without
/// touching a rule invalidates a HIR cache keyed on the set.
#[test]
fn test_ruleset_fingerprint_follows_the_filter_file() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("good.yml", MINIMAL_RULE)]);
    let sigma = tmp.path().join("sigma");
    let before = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();

    write_rules(&rules_dir, &[("filter.yml", FILTER_RULE)]);
    let with_filter = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();
    assert_ne!(before, with_filter);

    write_rules(
        &rules_dir,
        &[(
            "filter.yml",
            &FILTER_RULE.replace("condition: not selection", "condition: selection"),
        )],
    );
    let edited = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();
    assert_ne!(with_filter, edited);
}

/// Sigma v2.1.0 generic network logsource (product-less `category: network`)
/// with a routed service: kept on Windows/Linux and rewritten by the
/// detection pipeline onto Sysmon-schema network/DNS telemetry.
const GENERIC_NETWORK_RULE: &str = r#"title: Generic Network Rule
id: 88888888-8888-8888-8888-888888888888
status: test
description: Generic DNS query rule on the product-less network category.
author: Test Author
logsource:
  category: network
  service: dns
detection:
  selection:
    dns.question.name|endswith: '.evil.example'
  condition: selection
"#;

/// A generic network rule without a routed service cannot be mapped to a
/// single concrete category and stays out of scope.
const UNROUTABLE_NETWORK_RULE: &str = r#"title: Unroutable Network Rule
id: 77777777-7777-7777-7777-777777777777
status: test
description: Generic network rule without a supported service.
author: Test Author
logsource:
  category: network
  service: http
detection:
  selection:
    destination.port: 80
  condition: selection
"#;

/// A generic network rule that omits the service covers both taxonomy
/// services (`connection` and `dns`) and is routed across them.
const SERVICELESS_NETWORK_RULE: &str = r#"title: Service-less Generic Network Rule
id: 66666666-6666-4666-8666-666666666666
status: test
description: Generic network rule without a service.
author: Test Author
logsource:
  category: network
detection:
  selection:
    destination.port: 80
  condition: selection
"#;

/// A `category: network` rule scoped to a product is not the generic
/// logsource and keeps its normal path.
const PRODUCT_NETWORK_RULE: &str = r#"title: Product Network Rule
id: 99999999-9999-9999-9999-999999999999
status: test
description: Product-scoped network rule, not the generic category.
author: Test Author
logsource:
  product: linux
  category: network
detection:
  selection:
    dns.question.name|endswith: '.evil.example'
  condition: selection
"#;

#[test]
fn test_ruleset_keeps_routable_generic_network_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[
            ("good.yml", MINIMAL_RULE),
            ("net.yml", GENERIC_NETWORK_RULE),
        ],
    );

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();

    // `service: dns` is routed by the detection pipeline, so it is not an
    // out-of-scope rule.
    assert_eq!(set.len(), 2);
    assert_eq!(set.stats().network_rules_out_of_scope, 0);
    assert_eq!(set.stats().rules_parse_failed, 0);
}

#[test]
fn test_ruleset_keeps_serviceless_generic_network_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[
            ("good.yml", MINIMAL_RULE),
            ("net.yml", SERVICELESS_NETWORK_RULE),
        ],
    );

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();

    // No service covers both taxonomy services, so the rule is routed.
    assert_eq!(set.len(), 2);
    assert_eq!(set.stats().network_rules_out_of_scope, 0);
    assert_eq!(set.stats().rules_parse_failed, 0);
}

#[test]
fn test_ruleset_counts_unroutable_generic_network_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[
            ("good.yml", MINIMAL_RULE),
            ("net.yml", UNROUTABLE_NETWORK_RULE),
        ],
    );

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
    assert_eq!(set.len(), 2);
    assert_eq!(set.stats().network_rules_out_of_scope, 1);
    assert_eq!(set.stats().rules_parse_failed, 0);
}

#[test]
fn test_ruleset_ignores_product_scoped_network_category() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("net.yml", PRODUCT_NETWORK_RULE)]);

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
    assert_eq!(set.len(), 1);
    assert_eq!(set.stats().network_rules_out_of_scope, 0);
}

#[test]
fn test_ruleset_reports_no_network_rules_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("good.yml", MINIMAL_RULE)]);

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
    assert_eq!(set.stats().network_rules_out_of_scope, 0);
}

#[test]
fn test_ruleset_filter_keeps_generic_network_on_windows_and_linux() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[
            ("good.yml", MINIMAL_RULE),
            ("net.yml", GENERIC_NETWORK_RULE),
        ],
    );

    let sigma_dir = tmp.path().join("sigma");
    let load = || SigmahqRules::new_from_path(&sigma_dir).unwrap();

    let windows_filter = SigmaFilterConfig {
        product: "windows".to_string(),
        ..Default::default()
    };
    let on_windows = load().filter(windows_filter);
    assert_eq!(on_windows.len(), 2);
    assert_eq!(on_windows.stats().rules_filtered_product, 0);

    let linux_filter = SigmaFilterConfig {
        product: "linux".to_string(),
        ..Default::default()
    };
    let on_linux = load().filter(linux_filter);
    assert_eq!(on_linux.len(), 1);
    assert_eq!(
        on_linux.rules()[0].id.as_deref(),
        Some("88888888-8888-8888-8888-888888888888")
    );

    let macos_filter = SigmaFilterConfig {
        product: "macos".to_string(),
        ..Default::default()
    };
    let on_macos = load().filter(macos_filter);
    assert_eq!(on_macos.len(), 0);
    assert_eq!(on_macos.stats().rules_filtered_product, 2);
}

#[test]
fn test_ruleset_filter_preserves_network_out_of_scope_count() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[
            ("good.yml", MINIMAL_RULE),
            ("net.yml", UNROUTABLE_NETWORK_RULE),
        ],
    );

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
    let filtered = set.filter(SigmaFilterConfig::default());

    assert_eq!(filtered.stats().network_rules_out_of_scope, 1);
}

#[test]
fn test_ruleset_filter_preserves_parse_failure_count() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[("good.yml", MINIMAL_RULE), ("bad.yml", UNPARSABLE_RULE)],
    );

    let set = SigmahqRules::new_from_path(&tmp.path().join("sigma")).unwrap();
    let filtered = set.filter(SigmaFilterConfig::default());

    assert_eq!(filtered.stats().rules_parse_failed, 1);
}

#[test]
fn test_ruleset_load_with_filter() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();

    let windows_low = MINIMAL_RULE
        .replace(
            "id: 11111111-1111-1111-1111-111111111111",
            "id: 22222222-2222-2222-2222-222222222222",
        )
        .replace("level: critical", "level: low");
    let linux_rule = MINIMAL_RULE
        .replace(
            "id: 11111111-1111-1111-1111-111111111111",
            "id: 33333333-3333-3333-3333-333333333333",
        )
        .replace("  product: windows", "  product: linux");

    write_rules(
        &rules_dir,
        &[
            ("win_crit.yml", MINIMAL_RULE),
            ("win_low.yml", &windows_low),
            ("linux.yml", &linux_rule),
        ],
    );

    let set = SigmahqRules::new_from_path(&sigma)
        .unwrap()
        .filter(SigmaFilterConfig {
            product: "windows".to_string(),
            min_status: Some(MinStatus(Status::Stable)),
            min_level: Some(MinLevel(Level::Critical)),
            author: None,
            max_rule_size: 1024 * 1024,
        });

    assert_eq!(set.len(), 1);
    assert_eq!(
        set.rules()[0].id.as_deref(),
        Some("11111111-1111-1111-1111-111111111111")
    );
    assert_eq!(set.stats().rules_loaded, 1);
    assert_eq!(set.stats().rules_total_candidate, 3);
    assert_eq!(set.stats().rules_filtered_product, 1);
    assert_eq!(set.stats().rules_filtered_level, 1);
    assert_eq!(set.stats().rules_filtered_status, 0);
}

#[test]
fn test_ruleset_skip_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("win.yml", MINIMAL_RULE)]);

    let mut set = SigmahqRules::new_from_path(&sigma).unwrap();
    let rule_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    set.remove_id(&rule_id);

    assert!(set.is_empty());
}

#[test]
fn test_ruleset_get() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("win.yml", MINIMAL_RULE)]);

    let set = SigmahqRules::new_from_path(&sigma).unwrap();

    let rule_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    assert!(set.get(&rule_id).is_some());
    assert!(set.get(&Uuid::nil()).is_none());
}

#[test]
fn test_ruleset_to_collection() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("win.yml", MINIMAL_RULE)]);

    let set = SigmahqRules::new_from_path(&sigma).unwrap();

    let collection = set.to_collection();
    assert_eq!(collection.rules.len(), 1);
    assert_eq!(
        collection.rules[0].id.as_deref(),
        Some("11111111-1111-1111-1111-111111111111")
    );
}

#[test]
fn test_ruleset_init_from_sigma_path() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules = sigma.join("rules");
    let rules_windows = sigma.join("rules-windows");
    fs::create_dir_all(&rules).unwrap();
    fs::create_dir_all(&rules_windows).unwrap();
    write_rules(&rules, &[("win.yml", MINIMAL_RULE)]);

    let mut other = MINIMAL_RULE.to_string();
    other = other.replace(
        "id: 11111111-1111-1111-1111-111111111111",
        "id: 22222222-2222-2222-2222-222222222222",
    );
    write_rules(&rules_windows, &[("win2.yml", &other)]);

    let set = SigmahqRules::new_from_path(&sigma).unwrap();

    assert_eq!(set.len(), 2);
    assert_eq!(set.stats().rules_loaded, 2);
}

#[test]
fn test_ruleset_init_from_sigma_path_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let err = SigmahqRules::new_from_path(tmp.path()).unwrap_err();
    assert!(err.to_string().contains("No rules directories found"));
}

#[test]
fn test_ruleset_filter_thresholds() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma_dir = tmp.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();

    let windows_low = MINIMAL_RULE
        .replace(
            "id: 11111111-1111-1111-1111-111111111111",
            "id: 22222222-2222-2222-2222-222222222222",
        )
        .replace("level: critical", "level: low");

    write_rules(
        &rules_dir,
        &[
            ("win_crit.yml", MINIMAL_RULE),
            ("win_low.yml", &windows_low),
        ],
    );

    let set = SigmahqRules::new_from_path(&sigma_dir).unwrap();
    assert_eq!(set.len(), 2);

    let filtered = set.filter(SigmaFilterConfig {
        product: "windows".to_string(),
        min_status: Some(MinStatus(Status::Stable)),
        min_level: Some(MinLevel(Level::Critical)),
        author: None,
        max_rule_size: 1024 * 1024,
    });
    assert_eq!(filtered.len(), 1);
    assert_eq!(
        filtered.rules()[0].id.as_deref(),
        Some("11111111-1111-1111-1111-111111111111")
    );
    assert_eq!(filtered.stats().rules_loaded, 1);
    assert_eq!(filtered.stats().rules_total_candidate, 2);
    assert_eq!(filtered.stats().rules_filtered_status, 0);
    assert_eq!(filtered.stats().rules_filtered_level, 1);
    assert_eq!(filtered.stats().rules_filtered_product, 0);
}

#[test]
fn test_ruleset_filter_no_thresholds_is_noop() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma_dir = tmp.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("win.yml", MINIMAL_RULE)]);

    let set = SigmahqRules::new_from_path(&sigma_dir).unwrap();

    let filtered = set.filter(SigmaFilterConfig::new());
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered.stats().rules_loaded, 1);
    assert_eq!(filtered.stats().rules_total_candidate, 1);
}

#[test]
fn test_ruleset_filter_product() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();

    let linux_crit = MINIMAL_RULE
        .replace(
            "id: 11111111-1111-1111-1111-111111111111",
            "id: 33333333-3333-3333-3333-333333333333",
        )
        .replace("  product: windows", "  product: linux");
    write_rules(
        &rules_dir,
        &[("win.yml", MINIMAL_RULE), ("linux.yml", &linux_crit)],
    );

    let all = SigmahqRules::new_from_path(&sigma).unwrap();

    let windows = all.clone().filter(SigmaFilterConfig {
        product: "windows".to_string(),
        ..Default::default()
    });
    assert_eq!(windows.len(), 1);
    assert_eq!(
        windows.rules()[0].id.as_deref(),
        Some("11111111-1111-1111-1111-111111111111")
    );
    assert_eq!(windows.stats().rules_loaded, 1);
    assert_eq!(windows.stats().rules_total_candidate, 2);
    assert_eq!(windows.stats().rules_filtered_product, 1);

    let linux = all.clone().filter(SigmaFilterConfig {
        product: "linux".to_string(),
        ..Default::default()
    });
    assert_eq!(linux.len(), 1);
    assert_eq!(linux.stats().rules_total_candidate, 2);
    assert_eq!(linux.stats().rules_filtered_product, 1);

    let none = all.filter(SigmaFilterConfig {
        product: "macos".to_string(),
        ..Default::default()
    });
    assert!(none.is_empty());
    assert_eq!(none.stats().rules_total_candidate, 2);
    assert_eq!(none.stats().rules_filtered_product, 2);
}

/// The fingerprint follows the rule file bytes: any edit changes it, a
/// legacy `regression_tests_path:` annotation does not, and a rule filtered
/// out of the set no longer contributes.
#[test]
fn test_fingerprint_tracks_file_bytes_not_the_annotation() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("a.yml", MINIMAL_RULE)]);
    let base = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();
    assert_eq!(
        base,
        SigmahqRules::new_from_path(&sigma).unwrap().fingerprint(),
        "fingerprint is stable across loads"
    );

    // Annotation written by an older sigmacatch version: same fingerprint.
    let annotated =
        format!("{MINIMAL_RULE}regression_tests_path: regression_data/rules/windows/x/info.yml\n");
    write_rules(&rules_dir, &[("a.yml", &annotated)]);
    assert_eq!(
        base,
        SigmahqRules::new_from_path(&sigma).unwrap().fingerprint()
    );

    // A detection edit: different fingerprint (a stale cache would be wrong).
    let edited = MINIMAL_RULE.replace("level: critical", "level: low");
    assert_ne!(edited, MINIMAL_RULE);
    write_rules(&rules_dir, &[("a.yml", &edited)]);
    assert_ne!(
        base,
        SigmahqRules::new_from_path(&sigma).unwrap().fingerprint()
    );

    // Removing the rule changes it too.
    write_rules(&rules_dir, &[("a.yml", MINIMAL_RULE)]);
    let mut set = SigmahqRules::new_from_path(&sigma).unwrap();
    let id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    assert!(set.remove_id(&id));
    assert_ne!(base, set.fingerprint());
}

#[test]
fn test_ruleset_remove_id() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();

    let windows_low = MINIMAL_RULE
        .replace(
            "id: 11111111-1111-1111-1111-111111111111",
            "id: 22222222-2222-2222-2222-222222222222",
        )
        .replace("level: critical", "level: low");
    write_rules(
        &rules_dir,
        &[
            ("win_crit.yml", MINIMAL_RULE),
            ("win_low.yml", &windows_low),
        ],
    );

    let mut set = SigmahqRules::new_from_path(&sigma).unwrap();
    assert_eq!(set.len(), 2);

    let id1 = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let id2 = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
    let id_absent = Uuid::parse_str("00000000-0000-0000-0000-000000000000").unwrap();
    assert!(set.remove_id(&id1));
    assert_eq!(set.len(), 1);
    assert!(set.get(&id2).is_some());

    assert!(!set.remove_id(&id_absent));
    assert_eq!(set.len(), 1);
}

#[test]
fn test_ruleset_filter_cascade_counts() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma_dir = tmp.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();

    let win_low = MINIMAL_RULE
        .replace(
            "id: 11111111-1111-1111-1111-111111111111",
            "id: 22222222-2222-2222-2222-222222222222",
        )
        .replace("level: critical", "level: low");
    let linux = MINIMAL_RULE
        .replace(
            "id: 11111111-1111-1111-1111-111111111111",
            "id: 33333333-3333-3333-3333-333333333333",
        )
        .replace("  product: windows", "  product: linux");

    write_rules(
        &rules_dir,
        &[
            ("win_crit.yml", MINIMAL_RULE),
            ("win_low.yml", &win_low),
            ("linux.yml", &linux),
        ],
    );

    let set = SigmahqRules::new_from_path(&sigma_dir)
        .unwrap()
        .filter(SigmaFilterConfig {
            product: "windows".to_string(),
            min_status: Some(MinStatus(Status::Stable)),
            min_level: Some(MinLevel(Level::Critical)),
            author: None,
            max_rule_size: 1024 * 1024,
        });

    let s = set.stats();
    assert_eq!(
        s.rules_loaded
            + s.rules_filtered_product
            + s.rules_filtered_status
            + s.rules_filtered_level
            + s.rules_filtered_author,
        s.rules_total_candidate
    );
}

#[test]
fn test_ruleset_filter_author() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma_dir = tmp.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();

    let other_author = MINIMAL_RULE
        .replace(
            "id: 11111111-1111-1111-1111-111111111111",
            "id: 22222222-2222-2222-2222-222222222222",
        )
        .replace("author: Test Author", "author: Other Author");

    let multi_author = MINIMAL_RULE
        .replace(
            "id: 11111111-1111-1111-1111-111111111111",
            "id: 33333333-3333-3333-3333-333333333333",
        )
        .replace("author: Test Author", "author: frack113, Other Author");

    let no_author = MINIMAL_RULE
        .replace(
            "id: 11111111-1111-1111-1111-111111111111",
            "id: 44444444-4444-4444-4444-444444444444",
        )
        .replace("author: Test Author", "");

    write_rules(
        &rules_dir,
        &[
            ("a.yml", MINIMAL_RULE),
            ("b.yml", &other_author),
            ("c.yml", &multi_author),
            ("d.yml", &no_author),
        ],
    );

    let set = SigmahqRules::new_from_path(&sigma_dir).unwrap();
    assert_eq!(set.len(), 4);

    let filtered = set.clone().filter(SigmaFilterConfig {
        product: "windows".to_string(),
        min_status: Some(MinStatus(Status::Stable)),
        min_level: Some(MinLevel(Level::Critical)),
        author: Some("frack113".to_string()),
        max_rule_size: 1024 * 1024,
    });
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered.stats().rules_loaded, 1);
    assert_eq!(filtered.stats().rules_total_candidate, 4);
    assert_eq!(filtered.stats().rules_filtered_author, 3);

    let filtered2 = set.clone().filter(SigmaFilterConfig {
        product: "windows".to_string(),
        min_status: Some(MinStatus(Status::Stable)),
        min_level: Some(MinLevel(Level::Critical)),
        author: Some("Test Author".to_string()),
        max_rule_size: 1024 * 1024,
    });
    assert_eq!(filtered2.len(), 1);
    assert_eq!(filtered2.stats().rules_filtered_author, 3);

    let filtered_case = set.clone().filter(SigmaFilterConfig {
        product: "windows".to_string(),
        min_status: Some(MinStatus(Status::Stable)),
        min_level: Some(MinLevel(Level::Critical)),
        author: Some("FRACK113".to_string()),
        max_rule_size: 1024 * 1024,
    });
    assert_eq!(filtered_case.len(), 1);
    assert_eq!(
        filtered_case.rules()[0].id.as_deref(),
        Some("33333333-3333-3333-3333-333333333333")
    );

    let filtered_whitespace = set.clone().filter(SigmaFilterConfig {
        product: "windows".to_string(),
        min_status: Some(MinStatus(Status::Stable)),
        min_level: Some(MinLevel(Level::Critical)),
        author: Some(" frack113 ".to_string()),
        max_rule_size: 1024 * 1024,
    });
    assert_eq!(filtered_whitespace.len(), 1);

    let filtered3 = set.filter(SigmaFilterConfig {
        product: "windows".to_string(),
        min_status: Some(MinStatus(Status::Stable)),
        min_level: Some(MinLevel(Level::Critical)),
        author: Some("frack113".to_string()),
        max_rule_size: 1024 * 1024,
    });
    assert_eq!(filtered3.len(), 1);
    assert_eq!(filtered3.stats().rules_filtered_author, 3);
}

#[test]
fn test_filter_config_normalize_author() {
    let mut config = SigmaFilterConfig {
        author: Some("  Frack113  ".to_string()),
        ..Default::default()
    };
    config.normalize();
    assert_eq!(config.author, Some("frack113".to_string()));

    let mut config = SigmaFilterConfig {
        author: Some("   ".to_string()),
        ..Default::default()
    };
    config.normalize();
    assert_eq!(config.author, None);

    let mut config = SigmaFilterConfig {
        author: Some(String::new()),
        ..Default::default()
    };
    config.normalize();
    assert_eq!(config.author, None);
}

#[test]
fn test_fingerprint_stable_across_file_names() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("win.yml", MINIMAL_RULE)]);

    let first = SigmahqRules::new_from_path(&sigma).unwrap();

    // Same rule content under a different file name: fingerprint identical.
    let sigma2 = tmp.path().join("sigma2");
    let rules2 = sigma2.join("rules");
    fs::create_dir_all(&rules2).unwrap();
    write_rules(&rules2, &[("renamed.yml", MINIMAL_RULE)]);
    let second = SigmahqRules::new_from_path(&sigma2).unwrap();

    assert_eq!(first.fingerprint(), second.fingerprint());

    // Changing rule content rotates the fingerprint.
    let changed = MINIMAL_RULE.replace("level: critical", "level: low");
    write_rules(&rules2, &[("renamed.yml", &changed)]);
    let third = SigmahqRules::new_from_path(&sigma2).unwrap();
    assert_ne!(first.fingerprint(), third.fingerprint());
}

#[test]
fn test_fingerprint_ignores_regression_tests_path_annotation() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(&rules_dir, &[("win.yml", MINIMAL_RULE)]);
    let before = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();

    // An older sigmacatch appended a non-standard `regression_tests_path:`
    // line to matched rules (removed by SigmaHQ/sigma#6471). It is surfaced
    // as a rule custom_attribute and serialized, but must not rotate the
    // fingerprint of an un-migrated clone.
    let annotated =
        format!("{MINIMAL_RULE}regression_tests_path: regression_data/tests/info.yml\n");
    write_rules(&rules_dir, &[("win.yml", &annotated)]);
    let after = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();

    assert_eq!(
        before, after,
        "the regression_tests_path annotation must not change the fingerprint"
    );

    // Any detection-relevant change still rotates it.
    let changed = annotated.replace("level: critical", "level: low");
    write_rules(&rules_dir, &[("win.yml", &changed)]);
    let mutated = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();
    assert_ne!(
        before, mutated,
        "detection content change must rotate the fingerprint"
    );
}

#[test]
fn test_fingerprint_stable_across_parses_of_annotated_rule() {
    // HIR cache correctness relies on the fingerprint being reproducible
    // across processes. custom_attribute serialization must therefore not
    // depend on HashMap iteration order (random per instance/process).
    let tmp = tempfile::tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    let annotated =
        format!("{MINIMAL_RULE}regression_tests_path: regression_data/tests/info.yml\n");
    write_rules(&rules_dir, &[("win.yml", &annotated)]);

    let first = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();
    let second = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();
    assert_eq!(
        first, second,
        "fingerprint must be deterministic for identical rule content"
    );
}

#[test]
fn test_fingerprint_order_independent() {
    let tmp = tempfile::tempdir().unwrap();
    let sigma = tmp.path().join("sigma");
    let rules_dir = sigma.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();

    let other = MINIMAL_RULE
        .replace(
            "id: 11111111-1111-1111-1111-111111111111",
            "id: 22222222-2222-2222-2222-222222222222",
        )
        .replace("level: critical", "level: low");
    write_rules(&rules_dir, &[("a.yml", MINIMAL_RULE), ("b.yml", &other)]);
    let forward = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();

    write_rules(&rules_dir, &[("b.yml", &other), ("a.yml", MINIMAL_RULE)]);
    let backward = SigmahqRules::new_from_path(&sigma).unwrap().fingerprint();

    assert_eq!(forward, backward);
}

/// `subset` keeps the named rules and correlations plus the base rules a kept
/// correlation references, and drops the rest with their paths and counters.
#[test]
fn subset_keeps_named_rules_and_correlation_base_rules() {
    let other = MINIMAL_RULE.replace(
        "id: 11111111-1111-1111-1111-111111111111",
        "id: 22222222-2222-4222-9222-222222222222",
    );
    let unused = MINIMAL_RULE.replace(
        "id: 11111111-1111-1111-1111-111111111111",
        "id: 33333333-3333-4333-9333-333333333333",
    );
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[
            ("base.yml", MINIMAL_RULE),
            ("other.yml", &other),
            ("unused.yml", &unused),
            ("corr.yml", CORRELATION_RULE),
        ],
    );
    let set = SigmahqRules::new_from_path_with_correlations(
        &tmp.path().join("sigma"),
        enabled_correlations(),
    )
    .unwrap();
    assert_eq!(set.len(), 3);

    // The correlation is named; its base rule is kept although the entry does
    // not name it, and the unrelated rules are dropped.
    let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
    let base_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let other_id = Uuid::parse_str("22222222-2222-4222-9222-222222222222").unwrap();
    let unused_id = Uuid::parse_str("33333333-3333-4333-9333-333333333333").unwrap();
    let correlations: HashSet<Uuid> = [corr_id].into_iter().collect();
    let subset = set.subset(&correlations);
    assert_eq!(subset.len(), 1);
    assert!(subset.get(&base_id).is_some(), "correlation base rule kept");
    assert!(subset.get(&other_id).is_none());
    assert!(subset.get(&unused_id).is_none());
    assert_eq!(subset.correlations().len(), 1);
    assert_eq!(
        subset.get_correlation_path(&corr_id),
        set.get_correlation_path(&corr_id)
    );
    assert_eq!(subset.stats().rules_loaded, 1);
    assert_eq!(subset.stats().correlations_loaded, 1);
    assert_eq!(
        subset.stats().rules_filtered_product,
        0,
        "subset counts describe the subset, not the full tree"
    );
    assert_eq!(subset.stats().correlation_rules_skipped_deadman, 0);

    // A plain rule is selected by its own id, and the correlations are dropped.
    let plain: HashSet<Uuid> = [other_id].into_iter().collect();
    let plain_subset = set.subset(&plain);
    assert_eq!(plain_subset.len(), 1);
    assert!(plain_subset.get(&other_id).is_some());
    assert!(plain_subset.correlations().is_empty());
    assert!(plain_subset.get_rule_path(&other_id).is_some());
    assert_ne!(plain_subset.fingerprint(), subset.fingerprint());
}

/// The parallel loader merges its parse batches in walk order: the first file
/// declaring a rule id wins, even when the duplicate and a later declaration
/// land in different batches and explicit directories.
#[test]
fn parallel_load_keeps_the_first_duplicate_across_batches() {
    let tmp = tempfile::tempdir().unwrap();
    let first = tmp.path().join("first");
    let second = tmp.path().join("second");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    // Fill the first batch completely: the second directory's file is parsed in
    // the next batch, so a reversed batch merge would let it win.
    for i in 0..super::load::PARSE_BATCH - 1 {
        let rule = format!(
            "title: Filler {i}\nid: 00000000-0000-4000-8000-{i:012}\nstatus: test\n\
             level: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    \
             event_id: 1\n  condition: selection\n"
        );
        fs::write(first.join(format!("f{i:03}.yml")), rule).unwrap();
    }
    let duplicate_first = MINIMAL_RULE.replace("title: Test Rule", "title: First Wins");
    let duplicate_second = MINIMAL_RULE.replace("title: Test Rule", "title: Second Loses");
    fs::write(first.join("z_dup.yml"), &duplicate_first).unwrap();
    fs::write(second.join("a_dup.yml"), &duplicate_second).unwrap();

    let set = SigmahqRules::new_from_dirs_with_correlations(
        &[first, second],
        CorrelationLoadConfig::default(),
    )
    .unwrap();
    let id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    assert_eq!(set.get(&id).unwrap().title, "First Wins");
    assert_eq!(set.len(), super::load::PARSE_BATCH);
}

/// A base rule named by a kept correlation travels with it even when its own
/// id is not a UUID: only rules named by an entry are matched by UUID.
#[test]
fn subset_keeps_a_base_rule_referenced_by_name_without_uuid_id() {
    const NAMED_BASE: &str = "title: Named Base\nid: base-without-uuid\nname: rule_a\n\
        status: stable\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  \
        selection:\n    event_id: 1\n  condition: selection\n";
    const CORRELATION: &str = "title: Correlated\nid: 55555555-5555-4555-8555-555555555555\n\
        status: experimental\ncorrelation:\n  type: event_count\n  rules:\n    - rule_a\n  \
        timespan: 5m\n  condition:\n    gte: 2\n";
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    write_rules(
        &rules_dir,
        &[("base.yml", NAMED_BASE), ("corr.yml", CORRELATION)],
    );
    let set = SigmahqRules::new_from_path_with_correlations(
        &tmp.path().join("sigma"),
        enabled_correlations(),
    )
    .unwrap();
    assert_eq!(set.len(), 1);
    assert_eq!(set.correlations().len(), 1);

    let corr_id = Uuid::parse_str("55555555-5555-4555-8555-555555555555").unwrap();
    let ids: HashSet<Uuid> = [corr_id].into_iter().collect();
    let subset = set.subset(&ids);
    assert_eq!(subset.len(), 1, "name-referenced base rule kept");
    assert_eq!(subset.correlations().len(), 1);
}
