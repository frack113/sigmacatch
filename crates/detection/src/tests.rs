// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

use super::*;
use sigmacatch_core::rule::SigmahqRules;
use std::fs;

const MINIMAL_RULE_YAML: &str = r#"title: Test Rule
id: 11111111-1111-1111-1111-111111111111
status: stable
description: A minimal test rule
author: Test Author
logsource:
  product: windows
detection:
  selection:
    event_id: 1
  condition: selection
"#;

const SECOND_RULE_YAML: &str = r#"title: Second Rule
id: 22222222-2222-2222-2222-222222222222
status: stable
description: A second test rule
author: Test Author
logsource:
  product: windows
detection:
  selection:
    event_id: 2
  condition: selection
"#;

#[test]
fn test_linux_field_pipeline_maps_new_ebpf_fields() {
    for field in [
        "SessionId",
        "TtyNr",
        "Cgroup",
        "NamespacePid",
        "NamespaceMnt",
        "NamespaceNet",
        "NamespaceUser",
        "NamespaceUts",
        "NamespaceIpc",
        "NamespaceCgroup",
        "Syscall",
        "Result",
        "Mode",
        "Owner",
        "Group",
        "Length",
        "ModuleName",
        "BytesWritten",
        "TargetUid0",
        "TargetUid1",
        "TargetUid2",
        "GroupCount",
        "Option",
        "Arg2",
        "Arg3",
        "Arg4",
    ] {
        assert!(
            LNX_FIELD_PIPELINE.contains(&format!("      {field}: Event.EventData.{field}")),
            "missing Linux field mapping for {field}"
        );
    }
}

#[test]
fn test_linux_extension_rule_matches_mapped_field() {
    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(
        rules_dir.join("file_chmod.yml"),
        r#"title: File mode changed
id: 33333333-3333-3333-3333-333333333333
status: test
author: Test Author
logsource:
  product: linux
  category: file_chmod
detection:
  selection:
    Mode: "0o755"
  condition: selection
"#,
    )
    .unwrap();

    let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
    let mut engine = DetectionEngine::new(&rules).unwrap();
    let json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "Linux-Sysmon" } },
                "EventID": 504,
                "Channel": "Linux-Sysmon/Operational"
            },
            "EventData": {
                "Image": "/usr/bin/chmod",
                "TargetFilename": "/tmp/file",
                "Mode": "0o755"
            }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields_for("linux", None);
    engine.put_events(vec![event]);
    engine.process_events();
    assert_eq!(engine.get_alerts().len(), 1);
}

/// A generic `category: network` / `service: connection` rule is mapped
/// onto the Sysmon EID 3 network_connection telemetry (Windows ETW/driver
/// and Linux eBPF) with the generic field vocabulary.
#[test]
fn test_generic_network_connection_rule_matches_eid3() {
    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(
        rules_dir.join("generic_connection.yml"),
        r#"title: Generic Network Connection
id: 44444444-4444-4444-4444-444444444444
status: test
author: Test Author
logsource:
  category: network
  service: connection
detection:
  selection:
    source.ip: 128.232.110.120
    destination.ip|cidr: 66.35.250.0/24
    destination.port: 80
    network.transport: tcp
    network.type: ipv4
    network.community_id: "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
  condition: selection
"#,
    )
    .unwrap();

    let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
    let mut engine = DetectionEngine::new(&rules).unwrap();
    assert_eq!(engine.rule_count(), 1);

    let event = |event_id: u32, source_ip: &str| {
        let json = serde_json::json!({
            "Event": {
                "System": {
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "EventID": event_id
                },
                "EventData": {
                    "SourceIp": source_ip,
                    "SourcePort": "34855",
                    "DestinationIp": "66.35.250.204",
                    "DestinationPort": "80",
                    "Protocol": "tcp",
                    "NetworkType": "ipv4",
                    "CommunityId": "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
                }
            }
        });
        let mut event = Event::new(json.clone(), json, Vec::new());
        event.inject_logsource_fields_for("windows", None);
        event
    };

    engine.put_events(vec![event(3, "128.232.110.120")]);
    engine.process_events();
    assert_eq!(engine.get_alerts().len(), 1);

    // Wrong source IP and a DNS event must not match.
    engine.put_events(vec![event(3, "10.0.0.9"), event(22, "128.232.110.120")]);
    engine.process_events();
    assert_eq!(engine.get_alerts().len(), 0);
}

/// A generic `category: network` / `service: dns` rule is mapped onto the
/// Sysmon EID 22 dns_query telemetry on Windows and Linux.
#[test]
fn test_generic_network_dns_rule_matches_eid22() {
    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(
        rules_dir.join("generic_dns.yml"),
        r#"title: Generic DNS Query
id: 55555555-5555-5555-5555-555555555555
status: test
author: Test Author
logsource:
  category: network
  service: dns
detection:
  selection:
    dns.question.name|endswith: '.evil.example'
    dns.question.type: A
  condition: selection
"#,
    )
    .unwrap();

    let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
    let mut engine = DetectionEngine::new(&rules).unwrap();

    let event = |channel: &str, product: &str, query: &str| {
        let json = serde_json::json!({
            "Event": {
                "System": {
                    "Channel": channel,
                    "EventID": 22
                },
                "EventData": {
                    "QueryName": query,
                    "QueryStatus": "0",
                    "QueryType": "A"
                }
            }
        });
        let mut event = Event::new(json.clone(), json, Vec::new());
        event.inject_logsource_fields_for(product, None);
        event
    };

    // Windows Sysmon channel and Linux-Sysmon (eBPF) channel both resolve
    // to service sysmon + category dns_query.
    engine.put_events(vec![
        event(
            "Microsoft-Windows-Sysmon/Operational",
            "windows",
            "host.evil.example",
        ),
        event("Linux-Sysmon/Operational", "linux", "host.evil.example"),
    ]);
    engine.process_events();
    assert_eq!(engine.get_alerts().len(), 2);

    engine.put_events(vec![event(
        "Microsoft-Windows-Sysmon/Operational",
        "windows",
        "host.good.example",
    )]);
    engine.process_events();
    assert_eq!(engine.get_alerts().len(), 0);
}

#[test]
fn test_resolve_channels_generic_network_rule() {
    // After the generic-network pipeline the rule carries service: sysmon,
    // so the Windows collector resolves the Sysmon channel from it.
    let channels = channels_for("  category: network\n  service: dns\n");
    assert_eq!(channels, vec!["Microsoft-Windows-Sysmon/Operational"]);
    // A service-less rule splits into both routed variants, same channel.
    let channels = channels_for("  category: network\n");
    assert_eq!(channels, vec!["Microsoft-Windows-Sysmon/Operational"]);
}

/// A generic `category: network` rule that names no service covers both
/// taxonomy services.
const SERVICELESS_NETWORK_RULE_YAML: &str = r#"title: Generic Service-less Network
id: 66666666-6666-4666-8666-666666666666
status: test
author: Test Author
logsource:
  category: network
detection:
  selection_source:
    source.ip: 128.232.110.120
  selection_dns:
    dns.question.name|endswith: '.evil.example'
  condition: selection_source or selection_dns
"#;

/// A Sysmon EID 3 or EID 22 event with one EventData field set.
fn sysmon_network_event(event_id: u32, field: &str, value: &str, sec: u32) -> Event {
    let json = serde_json::json!({
        "Event": {
            "System": {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": event_id,
                "TimeCreated": {
                    "#attributes": {
                        "SystemTime": format!("2026-01-01T00:00:{sec:02}Z")
                    }
                }
            },
            "EventData": { field: value }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields_for("windows", None);
    event
}

/// A service-less generic network rule compiles to two variants, one per
/// concrete category, and matches both EID 3 and EID 22 events.
#[test]
fn test_serviceless_generic_network_rule_matches_both_services() {
    let rules = rules_from(&[("generic_network.yml", SERVICELESS_NETWORK_RULE_YAML)]);
    let rule_id = Uuid::parse_str("66666666-6666-4666-8666-666666666666").unwrap();

    let mut engine = DetectionEngine::new(&rules).unwrap();
    assert_eq!(engine.rule_count(), 2, "one variant per taxonomy service");

    let dns = sysmon_network_event(22, "QueryName", "host.evil.example", 2);
    let explained = engine.explain_rule(&rule_id, &dns).unwrap();
    assert_eq!(
        explained["matched"], true,
        "the DNS variant explains a DNS event: {explained}"
    );

    engine.put_events(vec![
        sysmon_network_event(3, "SourceIp", "128.232.110.120", 1),
        dns,
    ]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(alerts.len(), 2);
    assert!(alerts.iter().all(|a| a.rule_id == rule_id));

    // Wrong source IP and a non-matching DNS query do not match.
    engine.put_events(vec![
        sysmon_network_event(3, "SourceIp", "10.0.0.9", 3),
        sysmon_network_event(22, "QueryName", "host.good.example", 4),
    ]);
    engine.process_events();
    assert_eq!(engine.get_alerts().len(), 0);
}

/// The HIR cache stores both routed variants: a warm start matches both
/// service types like a cold compile.
#[test]
fn test_serviceless_generic_network_rule_hir_cache_keeps_both_variants() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("network.hir");
    let rules = rules_from(&[("generic_network.yml", SERVICELESS_NETWORK_RULE_YAML)]);

    let cold = DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
    assert_eq!(cold.rule_count(), 2);

    let mut warm = DetectionEngine::new_with_hir_cache(&rules, Some(cache)).unwrap();
    assert_eq!(warm.rule_count(), 2);

    warm.put_events(vec![
        sysmon_network_event(3, "SourceIp", "128.232.110.120", 1),
        sysmon_network_event(22, "QueryName", "host.evil.example", 2),
    ]);
    warm.process_events();
    assert_eq!(warm.get_alerts().len(), 2);
}

#[test]
fn test_engine_with_rule_index() {
    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(rules_dir.join("win_rule.yml"), MINIMAL_RULE_YAML).unwrap();

    let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();

    let engine = DetectionEngine::new(&rules).unwrap();
    assert_eq!(engine.rule_count(), 1);
}

/// The prefilters change speed, never the matches: the same event matches
/// the same rule with both toggles off (default) and on.
#[test]
fn test_engine_config_toggles_do_not_change_matches() {
    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(rules_dir.join("test_rule.yml"), MINIMAL_RULE_YAML).unwrap();
    let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();

    let event_json = serde_json::json!({"event_id": 1});
    let mut alerts_per_config = Vec::new();
    for (ac, bloom) in [(false, false), (true, true)] {
        let config = EngineConfig {
            cross_rule_ac: ac,
            bloom_prefilter: bloom,
        };
        let mut engine =
            DetectionEngine::new_with_options(&rules, None, &config, &BTreeMap::new()).unwrap();
        assert_eq!(engine.engine().cross_rule_ac_enabled(), ac);
        assert_eq!(engine.engine().bloom_prefilter_enabled(), bloom);
        engine.put_event(Event::new(
            event_json.clone(),
            event_json.clone(),
            Vec::new(),
        ));
        engine.process_events();
        alerts_per_config.push(engine.get_alerts().len());
        // A rebuild keeps the configured toggles.
        engine.reload_rules(&rules).unwrap();
        assert_eq!(engine.engine().cross_rule_ac_enabled(), ac);
        assert_eq!(engine.engine().bloom_prefilter_enabled(), bloom);
    }
    assert_eq!(alerts_per_config[0], alerts_per_config[1]);
    assert_eq!(alerts_per_config[0], 1);
}

/// Parallel compilation yields the same compiled rules, in the same order,
/// as the serial `Engine::add_rules` path (used when a HIR cache is set).
#[test]
fn test_parallel_compile_matches_serial_add_rules() {
    let entries: Vec<(String, String)> = (0..40)
        .map(|i| {
            let yaml = if i % 2 == 0 {
                MINIMAL_RULE_YAML.to_string()
            } else {
                SECOND_RULE_YAML.to_string()
            }
            .replace(
                "11111111-1111-1111-1111-111111111111",
                &format!("00000000-0000-4000-8000-{i:012}"),
            )
            .replace(
                "22222222-2222-2222-2222-222222222222",
                &format!("00000000-0000-4000-9000-{i:012}"),
            );
            (format!("r{i}.yml"), yaml)
        })
        .collect();
    let refs: Vec<(&str, &str)> = entries
        .iter()
        .map(|(n, y)| (n.as_str(), y.as_str()))
        .collect();
    let rules = rules_from(&refs);
    assert_eq!(rules.len(), 40);

    let parallel = DetectionEngine::new(&rules).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let serial =
        DetectionEngine::new_with_hir_cache(&rules, Some(dir.path().join("c.hir"))).unwrap();

    assert_eq!(parallel.rule_count(), 40);
    assert_eq!(
        format!("{:?}", parallel.engine().rules()),
        format!("{:?}", serial.engine().rules()),
        "compiled rules must be identical and in input order"
    );

    // Same lenient behaviour on a rule set with an uncompilable rule.
    let mut with_bad = refs.clone();
    with_bad.push(("bad.yml", BAD_RULE_YAML));
    let rules_bad = rules_from(&with_bad);
    let (lenient, failed) = DetectionEngine::new_lenient(&rules_bad).unwrap();
    assert_eq!(lenient.rule_count(), 40);
    assert_eq!(failed.len(), 1);
    let bad_pos = rules_bad
        .rules()
        .iter()
        .position(|r| r.id.as_deref() == Some("bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb"))
        .unwrap();
    assert_eq!(
        failed[0].0, bad_pos,
        "error index is the position in the input"
    );
}

#[test]
fn test_put_events_and_process() {
    let rules = SigmahqRules::default();
    let mut engine = DetectionEngine::new(&rules).unwrap();
    engine.put_events(vec![
        Event::new(serde_json::json!({}), serde_json::json!({}), Vec::new()),
        Event::new(serde_json::json!({}), serde_json::json!({}), Vec::new()),
    ]);

    engine.process_events();

    let stats = engine.stats();
    assert_eq!(stats.events_processed, 2);
}

#[test]
fn test_process_events_and_get_alerts() {
    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(rules_dir.join("test_rule.yml"), MINIMAL_RULE_YAML).unwrap();

    let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();

    let mut engine = DetectionEngine::new(&rules).unwrap();
    let event_json = serde_json::json!({"event_id": 1});
    let event = Event::new(event_json.clone(), event_json, Vec::new());
    engine.put_events(vec![event]);
    engine.process_events();

    let alerts = engine.get_alerts();
    let stats = engine.stats();
    assert_eq!(stats.alerts_generated, alerts.len() as u64);
}

#[test]
fn test_reload_rules_after_exclude() {
    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(rules_dir.join("win_rule.yml"), MINIMAL_RULE_YAML).unwrap();

    let mut rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();

    let mut engine = DetectionEngine::new(&rules).unwrap();
    assert_eq!(engine.rule_count(), 1);

    let rule_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    rules.remove_id(&rule_id);
    engine.reload_rules(&rules).unwrap();
    assert_eq!(engine.rule_count(), 0);
}

/// Retiring a rule drops exactly that rule: the survivors still match, the
/// retired one no longer does, and the engine keeps its toggles.
#[test]
fn test_retire_rules_keeps_survivors_without_recompiling() {
    let mut rules = rules_from(&[("a.yml", MINIMAL_RULE_YAML), ("b.yml", SECOND_RULE_YAML)]);
    let mut engine = DetectionEngine::new(&rules).unwrap();
    assert_eq!(engine.rule_count(), 2);

    let b_id = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
    rules.remove_id(&b_id);
    engine.retire_rules(&HashSet::from([b_id]), &rules).unwrap();
    assert_eq!(engine.rule_count(), 1);

    // The survivor keeps matching and keeps its rule path bookkeeping.
    let reference = {
        let only_a = rules_from(&[("a.yml", MINIMAL_RULE_YAML)]);
        let mut fresh = DetectionEngine::new(&only_a).unwrap();
        let json = serde_json::json!({"event_id": 1});
        fresh.put_event(Event::new(json.clone(), json, Vec::new()));
        fresh.process_events();
        fresh
            .get_alerts()
            .iter()
            .map(|a| a.rule_id)
            .collect::<Vec<_>>()
    };
    let json = serde_json::json!({"event_id": 1});
    engine.put_event(Event::new(json.clone(), json, Vec::new()));
    engine.process_events();
    let got: Vec<Uuid> = engine.get_alerts().iter().map(|a| a.rule_id).collect();
    assert_eq!(got, reference);
    assert_eq!(got.len(), 1);
}

fn rule_with_category(id: &str, category: &str) -> String {
    format!(
        r#"title: {category} rule
id: {id}
status: stable
level: critical
author: Test Author
logsource:
  product: windows
  category: {category}
detection:
  selection:
    foo: bar
  condition: selection
"#
    )
}

/// An alert carries the UUID and the file of its rule even when the rule
/// file spells the id in uppercase (#219): it used to fall back to the nil
/// UUID, with no rule path.
#[test]
fn an_uppercase_rule_id_is_attributed_to_its_rule() {
    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    let id = "aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa";
    fs::write(
        rules_dir.join("upper.yml"),
        rule_with_category(&id.to_uppercase(), "wmi_event"),
    )
    .unwrap();

    let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
    let mut engine = DetectionEngine::new(&rules).unwrap();
    let event_json = serde_json::json!({ "Event": { "System": { "EventID": 19 } }, "foo": "bar" });
    engine.put_events(vec![Event::new(event_json.clone(), event_json, Vec::new())]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, Uuid::parse_str(id).unwrap());
    assert_eq!(
        alerts[0].rule_path.as_deref(),
        Some(rules_dir.join("upper.yml").as_path())
    );
}

fn evaluate_eventid(category: &str, event_id: u32) -> usize {
    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(
        rules_dir.join("cat_rule.yml"),
        rule_with_category("11111111-1111-1111-1111-111111111111", category),
    )
    .unwrap();

    let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
    let mut engine = DetectionEngine::new(&rules).unwrap();
    let event_json = serde_json::json!({
        "Event": { "System": { "EventID": event_id } },
        "foo": "bar"
    });
    let event = Event::new(event_json.clone(), event_json, Vec::new());
    engine.put_events(vec![event]);
    engine.process_events();
    engine.get_alerts().len()
}

#[test]
fn test_list_valued_add_condition_wmi_event() {
    assert_eq!(evaluate_eventid("wmi_event", 19), 1);
    assert_eq!(evaluate_eventid("wmi_event", 20), 1);
    assert_eq!(evaluate_eventid("wmi_event", 21), 1);
    assert_eq!(evaluate_eventid("wmi_event", 1), 0);
}

#[test]
fn test_list_valued_add_condition_sysmon_status() {
    assert_eq!(evaluate_eventid("sysmon_status", 4), 1);
    assert_eq!(evaluate_eventid("sysmon_status", 16), 1);
    assert_eq!(evaluate_eventid("sysmon_status", 1), 0);
}

#[test]
fn test_list_valued_add_condition_pipe_created() {
    assert_eq!(evaluate_eventid("pipe_created", 17), 1);
    assert_eq!(evaluate_eventid("pipe_created", 18), 1);
    assert_eq!(evaluate_eventid("pipe_created", 1), 0);
}

#[test]
fn test_list_valued_add_condition_registry_event() {
    assert_eq!(evaluate_eventid("registry_event", 12), 1);
    assert_eq!(evaluate_eventid("registry_event", 13), 1);
    assert_eq!(evaluate_eventid("registry_event", 14), 1);
    assert_eq!(evaluate_eventid("registry_event", 1), 0);
}

#[test]
fn test_ps_module_pruned_for_unmapped_powershell_eventid() {
    // The reference SigmaHQ harness maps ps_module to EventID 4103 only.
    // The windows pipeline adds the EventID 4103 condition and routes the
    // rule to `service: powershell` (1_win_logsource.yml); an unrelated
    // PowerShell console error (EID 4100) must not alert on it — a real FP
    // committed on sigmacatch/20260807.
    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(
        rules_dir.join("ps_module_rule.yml"),
        rule_with_category("11111111-1111-1111-1111-111111111111", "ps_module"),
    )
    .unwrap();

    let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
    let mut engine = DetectionEngine::new(&rules).unwrap();

    let ps_event = |event_id: u32| {
        let json = serde_json::json!({
            "Event": {
                "System": {
                    "Provider": { "#attributes": { "Name": "Microsoft-Windows-PowerShell" } },
                    "EventID": event_id,
                    "Channel": "Microsoft-Windows-PowerShell/Operational"
                },
                "EventData": { "ContextInfo": "Application hôte = powershell.exe" }
            },
            "foo": "bar"
        });
        let mut event = Event::new(json.clone(), json, Vec::new());
        event.inject_logsource_fields();
        event
    };

    // EID 4100 console error: injected category sentinel prunes the rule.
    engine.put_events(vec![ps_event(4100)]);
    engine.process_events();
    assert_eq!(engine.get_alerts().len(), 0);

    // EID 4103 module logging: category matches, rule evaluated, alert.
    engine.put_events(vec![ps_event(4103)]);
    engine.process_events();
    assert_eq!(engine.get_alerts().len(), 1);
}

/// Classic PowerShell rules match `Data|contains` (mapped to
/// `Event.EventData.Data`) against the unnamed <Data> elements of the
/// "Windows PowerShell" channel, for each of the three classic categories.
#[test]
fn test_ps_classic_data_contains_matches_unnamed_data() {
    for (event_id, category) in [
        (400, "ps_classic_start"),
        (600, "ps_classic_provider_start"),
        (800, "ps_classic_script"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let sigma_dir = dir.path().join("sigma");
        let rules_dir = sigma_dir.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(
            rules_dir.join("ps_classic.yml"),
            format!(
                "title: Classic\nid: 11111111-1111-1111-1111-111111111111\nstatus: test\n\
                     logsource:\n  product: windows\n  category: {category}\ndetection:\n  \
                     selection:\n    Data|contains: 'HostApplication=powershell -NoProfile'\n  \
                     condition: selection\nlevel: low\n"
            ),
        )
        .unwrap();
        let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
        let mut engine = DetectionEngine::new(&rules).unwrap();

        let xml = format!(
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="PowerShell"/>
    <EventID Qualifiers="0">{event_id}</EventID>
    <TimeCreated SystemTime="2026-12-20T09:31:27.9550256Z"/>
    <Channel>Windows PowerShell</Channel>
    <Computer>host</Computer>
  </System>
  <EventData>
    <Data>Available</Data>
    <Data>None</Data>
    <Data>	NewEngineState=Available
	HostApplication=powershell -NoProfile -Command Write-Output probe
	EngineVersion=5.1</Data>
  </EventData>
</Event>"#
        );
        engine.put_event(Event::from_xml_injected(&xml, "windows", None).unwrap());
        engine.process_events();
        assert_eq!(engine.get_alerts().len(), 1, "{category}");
    }
}

/// Regression: WMI rule `win_wmi_persistence` with `filter_scmevent` must
/// exclude SCM Event Provider events. Before the fix, the pipeline mapped
/// `Provider` → `Event.System.Provider.#attributes.Name` (the WMI-Activity
/// provider) instead of `Event.UserData.Operation_EssStarted.Provider` (the
/// SCM filter field), so `filter_scmevent` never fired — false positive.
#[test]
fn test_wmi_filter_scmevent_excludes_scm_event() {
    let sigma_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("sigma");
    let wmi_rule_path = sigma_dir.join("rules/windows/builtin/wmi/win_wmi_persistence.yml");
    if !wmi_rule_path.exists() {
        return; // sigma submodule not cloned — skip
    }
    let dir = tempfile::tempdir().unwrap();
    let test_sigma = dir.path().join("sigma");
    let test_rules = test_sigma.join("rules/windows/builtin/wmi");
    fs::create_dir_all(&test_rules).unwrap();
    fs::copy(&wmi_rule_path, test_rules.join("win_wmi_persistence.yml")).unwrap();

    let rules = SigmahqRules::new_from_path(&test_sigma).unwrap();
    let mut engine = DetectionEngine::new(&rules).unwrap();

    // SCM Event Provider event that should be excluded by filter_scmevent.
    let event_json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "Microsoft-Windows-WMI-Activity" } },
                "EventID": 5859,
                "Channel": "Microsoft-Windows-WMI-Activity/Operational"
            },
            "UserData": {
                "Operation_EssStarted": {
                    "Provider": "SCM Event Provider",
                    "Query": "select * from MSFT_SCMEventLogEvent",
                    "User": "S-1-5-32-544",
                    "PossibleCause": "Permanent"
                }
            }
        },
        "product": "windows",
        "service": "wmi"
    });
    let mut event = Event::new(event_json.clone(), event_json, Vec::new());
    event.inject_logsource_fields();
    engine.put_events(vec![event]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(
        alerts.len(),
        0,
        "SCM Event Provider event must be excluded by filter_scmevent"
    );
}

/// Regression: shellcode injection rule must match Sysmon EventID 10 with
/// GrantedAccess=0x1f3fff and CallTrace containing 'UNKNOWN'.
#[test]
fn test_shellcode_injection_matches_calltrace_unknown() {
    let sigma_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("sigma");
    let rule_path = sigma_dir.join(
            "rules-threat-hunting/windows/process_access/proc_access_win_susp_potential_shellcode_injection.yml",
        );
    if !rule_path.exists() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let test_sigma = dir.path().join("sigma");
    let test_rules = test_sigma.join("rules-threat-hunting/windows/process_access");
    fs::create_dir_all(&test_rules).unwrap();
    fs::copy(
        &rule_path,
        test_rules.join("proc_access_win_susp_potential_shellcode_injection.yml"),
    )
    .unwrap();

    let rules = SigmahqRules::new_from_path(&test_sigma).unwrap();
    let mut engine = DetectionEngine::new(&rules).unwrap();

    let event_json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "Microsoft-Windows-Sysmon" } },
                "EventID": 10,
                "Channel": "Microsoft-Windows-Sysmon/Operational"
            },
            "EventData": {
                "SourceImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "TargetImage": "C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "GrantedAccess": "0x1f3fff",
                "CallTrace": "C:\\WINDOWS\\SYSTEM32\\ntdll.dll+160844|UNKNOWN(00007FF8E480D033)"
            }
        },
        "product": "windows",
        "category": "process_access"
    });
    let mut event = Event::new(event_json.clone(), event_json, Vec::new());
    event.inject_logsource_fields();
    engine.put_events(vec![event]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(
        alerts.len(),
        1,
        "shellcode injection rule must match CallTrace with UNKNOWN"
    );
}

/// Regression: elevated system shell rule must match Sysmon EventID 1 with
/// User containing 'AUTORI' and LogonId 0x3e7.
#[test]
fn test_elevated_system_shell_matches_user_autori() {
    let sigma_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("sigma");
    let rule_path = sigma_dir.join(
            "rules/windows/process_creation/proc_creation_win_susp_elevated_system_shell_uncommon_parent.yml",
        );
    if !rule_path.exists() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let test_sigma = dir.path().join("sigma");
    let test_rules = test_sigma.join("rules/windows/process_creation");
    fs::create_dir_all(&test_rules).unwrap();
    fs::copy(
        &rule_path,
        test_rules.join("proc_creation_win_susp_elevated_system_shell_uncommon_parent.yml"),
    )
    .unwrap();

    let rules = SigmahqRules::new_from_path(&test_sigma).unwrap();
    let mut engine = DetectionEngine::new(&rules).unwrap();

    let event_json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "Microsoft-Windows-Sysmon" } },
                "EventID": 1,
                "Channel": "Microsoft-Windows-Sysmon/Operational"
            },
            "EventData": {
                "Image": "C:\\Windows\\SysWOW64\\cmd.exe",
                "OriginalFileName": "Cmd.Exe",
                "CommandLine": "cmd.exe",
                "CurrentDirectory": "C:\\WINDOWS\\system32\\",
                "User": "AUTORITE NT\\Système",
                "LogonId": "0x3e7",
                "ParentImage": "C:\\Windows\\DOBOsAEp.exe",
                "ParentCommandLine": "C:\\WINDOWS\\DOBOsAEp.exe"
            }
        },
        "product": "windows",
        "category": "process_creation"
    });
    let mut event = Event::new(event_json.clone(), event_json, Vec::new());
    event.inject_logsource_fields();
    engine.put_events(vec![event]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(
        alerts.len(),
        1,
        "elevated system shell rule must match User with AUTORI"
    );
}

/// Regression: registry_event_add_local_hidden_user rule must match
/// Sysmon EventID 13 with TargetObject containing SAM path and Image
/// ending with lsass.exe.
#[test]
fn test_registry_hidden_user_matches() {
    let sigma_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("sigma");
    let rule_path = sigma_dir
        .join("rules/windows/registry/registry_event/registry_event_add_local_hidden_user.yml");
    if !rule_path.exists() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let test_sigma = dir.path().join("sigma");
    let test_rules = test_sigma.join("rules/windows/registry/registry_event");
    fs::create_dir_all(&test_rules).unwrap();
    fs::copy(
        &rule_path,
        test_rules.join("registry_event_add_local_hidden_user.yml"),
    )
    .unwrap();

    let rules = SigmahqRules::new_from_path(&test_sigma).unwrap();
    let mut engine = DetectionEngine::new(&rules).unwrap();

    let event_json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "Microsoft-Windows-Sysmon" } },
                "EventID": 13,
                "Channel": "Microsoft-Windows-Sysmon/Operational"
            },
            "EventData": {
                "RuleName": "Hidden Local Account Created",
                "EventType": "SetValue",
                "Image": "C:\\Windows\\system32\\lsass.exe",
                "TargetObject": "HKLM\\SAM\\SAM\\Domains\\Account\\Users\\Names\\hideme0007$\\(Default)",
                "Details": "Binary Data"
            }
        },
        "product": "windows",
        "category": "registry_event"
    });
    let mut event = Event::new(event_json.clone(), event_json, Vec::new());
    event.inject_logsource_fields();
    engine.put_events(vec![event]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(
        alerts.len(),
        1,
        "registry hidden user rule must match Sysmon EventID 13 with SAM path"
    );
}

fn channels_for(logsource: &str) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    let yaml = format!(
        r#"title: channel rule
id: 11111111-1111-1111-1111-111111111111
status: stable
author: Test Author
logsource:
{logsource}
detection:
  selection:
    foo: bar
  condition: selection
"#
    );
    fs::write(rules_dir.join("chan_rule.yml"), yaml).unwrap();
    let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
    let engine = DetectionEngine::new(&rules).unwrap();
    engine.resolve_channels(&HashMap::new())
}

#[test]
fn test_resolve_channels_pipeline_rewrites_sysmon_category() {
    // process_creation is routed to service: sysmon by the windows
    // pipeline (#437) → the Security channel is no longer collected.
    let channels = channels_for("  product: windows\n  category: process_creation\n");
    assert_eq!(channels, vec!["Microsoft-Windows-Sysmon/Operational"]);
}

#[test]
fn test_resolve_channels_sysmon_subcategory() {
    let channels = channels_for("  product: windows\n  category: registry_delete\n");
    assert_eq!(channels, vec!["Microsoft-Windows-Sysmon/Operational"]);
}

#[test]
fn test_resolve_channels_service_only() {
    let channels = channels_for("  product: windows\n  service: sysmon\n");
    assert_eq!(channels, vec!["Microsoft-Windows-Sysmon/Operational"]);
}

#[test]
fn test_resolve_channels_service_security() {
    let channels = channels_for("  product: windows\n  service: security\n");
    assert_eq!(channels, vec!["Security"]);
}

#[test]
fn test_resolve_channels_unmapped_category() {
    // A category absent from CATEGORY_CHANNELS (login was removed — not a
    // valid Sigma taxonomy category) resolves to no channels (fail-closed).
    let channels = channels_for("  product: windows\n  category: login\n");
    assert!(channels.is_empty());
}

#[test]
fn test_resolve_channels_ps_module() {
    let channels = channels_for("  product: windows\n  category: ps_module\n");
    assert_eq!(
        channels,
        vec![
            "Microsoft-Windows-PowerShell/Operational".to_string(),
            "PowerShellCore/Operational".to_string()
        ]
    );
}

#[test]
fn test_resolve_channels_custom_map() {
    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(
        rules_dir.join("chan_rule.yml"),
        rule_with_category("11111111-1111-1111-1111-111111111111", "process_creation"),
    )
    .unwrap();
    let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
    let engine = DetectionEngine::new(&rules).unwrap();
    let mut custom_map = HashMap::new();
    custom_map.insert(
        "Custom-Channel/Operational".to_string(),
        "sysmon".to_string(),
    );
    let channels = engine.resolve_channels(&custom_map);
    assert_eq!(
        channels,
        vec![
            "Custom-Channel/Operational".to_string(),
            "Microsoft-Windows-Sysmon/Operational".to_string()
        ]
    );
}

#[test]
fn test_resolve_channels_union_across_rules() {
    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(
        rules_dir.join("a_proc.yml"),
        rule_with_category("11111111-1111-1111-1111-111111111111", "process_creation"),
    )
    .unwrap();
    let yaml = rule_with_category("22222222-2222-2222-2222-222222222222", "login")
        .replace("category: login", "category: login\n  service: security");
    fs::write(rules_dir.join("b_login.yml"), yaml).unwrap();
    let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();
    let engine = DetectionEngine::new(&rules).unwrap();
    let channels = engine.resolve_channels(&HashMap::new());
    assert_eq!(
        channels,
        vec![
            "Microsoft-Windows-Sysmon/Operational".to_string(),
            "Security".to_string()
        ]
    );
}

#[test]
fn test_resolve_channels_ignores_non_windows() {
    let channels = channels_for("  product: linux\n  category: process_creation\n");
    assert!(channels.is_empty());
}

#[test]
fn test_resolve_channels_unknown_service() {
    let channels = channels_for("  product: windows\n  service: nonexistent\n");
    assert!(channels.is_empty());
}

#[test]
fn test_resolve_channels_service_case_insensitive() {
    // "Sysmon" (mixed case) must resolve just like "sysmon".
    let channels = channels_for("  product: windows\n  service: Sysmon\n");
    assert_eq!(channels, vec!["Microsoft-Windows-Sysmon/Operational"]);
}

#[test]
fn test_resolve_channels_category_case_insensitive() {
    // "Ps_Module" (mixed case) must resolve just like "ps_module".
    let channels = channels_for("  product: windows\n  category: Ps_Module\n");
    assert_eq!(
        channels,
        vec![
            "Microsoft-Windows-PowerShell/Operational".to_string(),
            "PowerShellCore/Operational".to_string()
        ]
    );
}

#[test]
fn test_new_lenient_skips_failing_rules() {
    let good_rule = r#"title: Good Rule
id: aaaaaaaa-aaaa-4aaa-9aaa-aaaaaaaaaaaa
status: stable
level: low
author: Test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image: "foo"
  condition: selection
"#;

    let dir = tempfile::tempdir().unwrap();
    let sigma_dir = dir.path().join("sigma");
    let rules_dir = sigma_dir.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(rules_dir.join("bad_rule.yml"), BAD_RULE_YAML).unwrap();
    fs::write(rules_dir.join("good_rule.yml"), good_rule).unwrap();

    let rules = SigmahqRules::new_from_path(&sigma_dir).unwrap();

    // new_lenient should succeed and return the engine plus failed rules
    let (engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();

    // Good rule should be loaded
    assert_eq!(engine.rule_count(), 1);

    // One rule should have failed
    assert_eq!(failed.len(), 1);
    let (idx, _err) = &failed[0];
    // The bad rule is at some index; verify it's captured
    assert!(*idx < rules.len());
}

/// A rule that parses but cannot be compiled.
///
/// The invariant these tests exercise is a *compile* failure, so the
/// fixture must survive `parse_sigma_yaml`: rsigma drops a rule that fails
/// to parse before it ever reaches `Engine::add_rules`, which would make
/// the engine succeed and the test assert nothing. Since rsigma 0.24 the
/// obvious semantic abuses (`|contains|fieldref`, `|gt|lt`, a numeric value
/// under `|contains`) are parse errors, not compile errors.
///
/// A lookahead is the case the parser deliberately lets through: pySigma
/// accepts it, `fancy-regex` validates it, and only the evaluator's regex
/// engine — which has no lookaround — rejects it, as `InvalidRegex`.
const BAD_RULE_YAML: &str = r#"title: Bad Rule
id: bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb
status: experimental
level: low
author: Test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|re: "(?=foo)bar"
  condition: selection
"#;

/// The rule from #129: an `|expand` filter whose `%known_cdcs%`
/// placeholder no pipeline resolves.
const PLACEHOLDER_RULE_YAML: &str = r#"title: ADCS CDC Chase Certificate Request
id: cccccccc-cccc-4ccc-9ccc-cccccccccccc
status: test
author: Test Author
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4886
    Attributes|contains: 'cdc:'
  filter_main_known_cdcs:
    Attributes|contains|expand: '%known_cdcs%'
  condition: selection and not 1 of filter_main_*
"#;

/// A rule using one of the five standard placeholders of the Sigma
/// specification.
const STANDARD_PLACEHOLDER_RULE_YAML: &str = r#"title: Standard placeholder rule
id: eeeeeeee-eeee-4eee-9eee-eeeeeeeeeeee
status: test
author: Test Author
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4886
    Attributes|contains|expand: '%Servers%'
  condition: selection
"#;

/// `%...%` is literal text unless the value carries `|expand`; SigmaHQ
/// ships such values (`'%systemroot%\system32\w32time.dll'`), so the
/// placeholder policy must not touch them.
const LITERAL_PERCENT_RULE_YAML: &str = r#"title: Literal percent value
id: dddddddd-dddd-4ddd-9ddd-dddddddddddd
status: test
author: Test Author
logsource:
  product: windows
  service: security
detection:
  selection:
    TargetObject|endswith: '%systemroot%\system32\w32time.dll'
  condition: selection
"#;

fn rules_from(entries: &[(&str, &str)]) -> SigmahqRules {
    let dir = tempfile::tempdir().unwrap();
    let rules_dir = dir.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    for (name, body) in entries {
        fs::write(rules_dir.join(name), body).unwrap();
    }
    SigmahqRules::new_from_path(&dir.path().join("sigma")).unwrap()
}

fn placeholder_vars(entries: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
    entries
        .iter()
        .map(|(name, values)| {
            (
                (*name).to_string(),
                values.iter().map(|value| (*value).to_string()).collect(),
            )
        })
        .collect()
}

fn security_event(attributes: &str) -> Event {
    let json = serde_json::json!({
        "Event": {
            "System": {
                "EventID": 4886,
                "Channel": "Security"
            },
            "EventData": { "Attributes": attributes }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields();
    event
}

#[test]
fn test_new_returns_add_rules_error_for_bad_rules() {
    let rules = rules_from(&[("bad.yml", BAD_RULE_YAML)]);
    let err = match DetectionEngine::new(&rules) {
        Ok(_) => panic!("DetectionEngine::new must fail for an uncompilable rule"),
        Err(e) => e,
    };
    assert!(matches!(
        err,
        DetectionError::AddRules { count: 1, total: 1 }
    ));
}

#[test]
fn test_reload_rules_tolerates_bad_rules() {
    let good = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
    let mut engine = DetectionEngine::new(&good).unwrap();
    assert_eq!(engine.rule_count(), 1);

    // Strict `new` would reject bad rules; `reload_rules` is lenient
    // (warn per rule, keep the compilable ones).
    let with_bad = rules_from(&[("good.yml", MINIMAL_RULE_YAML), ("bad.yml", BAD_RULE_YAML)]);
    // Both rules reached the engine: the bad one was rejected at compile,
    // not dropped at parse, so the reload had something to skip.
    assert_eq!(with_bad.rules().len(), 2);
    engine.reload_rules(&with_bad).unwrap();
    assert_eq!(engine.rule_count(), 1);
}

#[test]
fn test_new_with_hir_cache_write_failure_is_warned() {
    // A directory is not a writable cache file: fs::write must fail, and
    // engine construction must still succeed (warn, not abort).
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("not-a-file");
    fs::create_dir(&cache_dir).unwrap();

    let rules = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
    let engine = DetectionEngine::new_with_hir_cache(&rules, Some(cache_dir)).unwrap();
    assert_eq!(engine.rule_count(), 1);
}

#[test]
fn test_new_with_hir_cache_warm_start() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("rules.hir");
    let rules = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);

    // Cold start: compiles and persists a versioned cache file.
    let cold = DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
    assert_eq!(cold.rule_count(), 1);
    let cached_bytes = std::fs::read(&cache).unwrap();
    assert!(
        cached_bytes.contains(&b'\n'),
        "cache file must be key + newline + blob"
    );

    // Warm start: same ruleset + pipeline key → loads the blob, does not
    // rewrite the file, and still matches events like a fresh engine.
    let warm = DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
    assert_eq!(warm.rule_count(), 1);
    assert_eq!(
        std::fs::read(&cache).unwrap(),
        cached_bytes,
        "warm start must not rewrite the cache file"
    );

    let event_json = serde_json::json!({"event_id": 1});
    let mut cold = cold;
    let mut warm = warm;
    cold.put_events(vec![Event::new(event_json.clone(), event_json, Vec::new())]);
    let warm_json = serde_json::json!({"event_id": 1});
    warm.put_events(vec![Event::new(warm_json.clone(), warm_json, Vec::new())]);
    cold.process_events();
    warm.process_events();
    assert_eq!(cold.get_alerts().len(), warm.get_alerts().len());
}

// ─── Correlation engine tests ────────────────────────────────────────

use sigmacatch_core::rule::CorrelationLoadConfig;

const RULE_A_YAML: &str = r#"title: Rule A
name: rule_a
id: 11111111-1111-1111-1111-111111111111
status: stable
level: low
author: Test Author
logsource:
  product: windows
detection:
  selection:
    event_id: 1
  condition: selection
"#;

const RULE_B_YAML: &str = r#"title: Rule B
name: rule_b
id: 22222222-2222-2222-2222-222222222222
status: stable
level: high
author: Test Author
logsource:
  product: windows
detection:
  selection:
    event_id: 2
  condition: selection
"#;

fn rules_with_correlations(
    entries: &[(&str, &str)],
    max_timespan_secs: u64,
    event_count_max: usize,
) -> SigmahqRules {
    let dir = tempfile::tempdir().unwrap();
    let rules_dir = dir.path().join("sigma").join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    for (name, body) in entries {
        fs::write(rules_dir.join(name), body).unwrap();
    }
    SigmahqRules::new_from_path_with_correlations(
        &dir.path().join("sigma"),
        CorrelationLoadConfig {
            enabled: true,
            max_timespan_secs,
            event_count_max,
        },
    )
    .unwrap()
}

fn timed_event(kind: u64, sec: u32, extra: serde_json::Value) -> Event {
    let mut json = serde_json::json!({
        "event_id": kind,
        "Event": {
            "System": {
                "TimeCreated": {
                    "#attributes": {
                        "SystemTime": format!("2026-01-01T00:00:{sec:02}Z")
                    }
                }
            }
        }
    });
    if let (Some(target), Some(extra)) = (json.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            target.insert(key.clone(), value.clone());
        }
    }
    Event::new(json.clone(), json, b"raw".to_vec())
}

const EVENT_COUNT_CORRELATION: &str = r#"title: Burst
id: 55555555-5555-5555-5555-555555555555
status: experimental
level: medium
correlation:
  type: event_count
  rules:
    - 11111111-1111-1111-1111-111111111111
  timespan: 5m
  condition:
    gte: 3
"#;

fn correlation_engine(
    rules: &SigmahqRules,
    max_timespan_secs: u64,
    event_count_max: usize,
) -> DetectionEngine {
    DetectionEngine::new_with_correlation_options(
        rules,
        None,
        &EngineConfig::default(),
        &BTreeMap::new(),
        CorrelationOptions {
            max_timespan_secs,
            event_count_max,
            ..CorrelationOptions::default()
        },
    )
    .unwrap()
}

#[test]
fn correlation_event_count_emits_contributing_alerts_and_locks_base_rule() {
    let rules = rules_with_correlations(
        &[
            ("a.yml", RULE_A_YAML),
            ("corr.yml", EVENT_COUNT_CORRELATION),
        ],
        900,
        100,
    );
    let mut engine = correlation_engine(&rules, 900, 100);
    assert!(engine.has_correlations());
    let base_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
    assert!(engine.is_locked_rule(&base_id));

    // Two events below the threshold: three detection alerts, no firing.
    engine.put_events(vec![
        timed_event(1, 1, serde_json::json!({})),
        timed_event(1, 2, serde_json::json!({})),
    ]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(alerts.iter().filter(|a| !a.is_correlation()).count(), 2);
    assert_eq!(alerts.iter().filter(|a| a.is_correlation()).count(), 0);

    // Third event fires the correlation with 3 contributing events.
    engine.put_event(timed_event(1, 3, serde_json::json!({})));
    engine.process_events();
    let alerts = engine.get_alerts();
    let corr: Vec<_> = alerts.iter().filter(|a| a.is_correlation()).collect();
    assert_eq!(corr.len(), 1);
    assert_eq!(corr[0].rule_id, corr_id);
    let contributing = corr[0].contributing.as_ref().unwrap();
    assert_eq!(contributing.len(), 3);
    assert!(
        contributing.iter().all(|a| a.rule_id == base_id),
        "contributing alerts are the raw base-rule alerts"
    );
    assert!(corr[0].rule_path.is_some());

    // Captured: later firings are ignored and the base rule is unlocked.
    engine.mark_correlation_captured(&corr_id);
    assert!(!engine.is_locked_rule(&base_id));
    engine.put_event(timed_event(1, 4, serde_json::json!({})));
    engine.process_events();
    let alerts = engine.get_alerts();
    assert!(
        alerts.iter().all(|a| !a.is_correlation()),
        "a captured correlation must not fire again"
    );
}

/// A service-less generic network rule used as a correlation base rule
/// compiles both routed variants in the correlation engine too, so a
/// connection event and a DNS event both count toward the correlation.
#[test]
fn correlation_base_serviceless_generic_network_rule_counts_both_variants() {
    let corr = r#"title: Network Burst
id: 77777777-7777-4777-8777-777777777777
status: experimental
level: medium
correlation:
  type: event_count
  rules:
    - 66666666-6666-4666-8666-666666666666
  timespan: 5m
  condition:
    gte: 2
"#;
    let rules = rules_with_correlations(
        &[
            ("base.yml", SERVICELESS_NETWORK_RULE_YAML),
            ("corr.yml", corr),
        ],
        900,
        100,
    );
    let mut engine = correlation_engine(&rules, 900, 100);

    engine.put_events(vec![
        sysmon_network_event(3, "SourceIp", "128.232.110.120", 1),
        sysmon_network_event(22, "QueryName", "host.evil.example", 2),
    ]);
    engine.process_events();
    let alerts = engine.get_alerts();
    let corr: Vec<_> = alerts.iter().filter(|a| a.is_correlation()).collect();
    assert_eq!(corr.len(), 1, "both routed variants feed the correlation");
    assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 2);
}

#[test]
fn correlation_value_count_requires_distinct_values() {
    let corr = r#"title: Many Users
id: 66666666-6666-6666-6666-666666666666
status: experimental
correlation:
  type: value_count
  rules:
    - 11111111-1111-1111-1111-111111111111
  timespan: 5m
  condition:
    field: User
    gte: 2
"#;
    let rules = rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", corr)], 900, 100);
    let mut engine = correlation_engine(&rules, 900, 100);

    engine.put_events(vec![
        timed_event(1, 1, serde_json::json!({ "User": "alice" })),
        timed_event(1, 2, serde_json::json!({ "User": "alice" })),
    ]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(alerts.iter().filter(|a| a.is_correlation()).count(), 0);

    engine.put_event(timed_event(1, 3, serde_json::json!({ "User": "bob" })));
    engine.process_events();
    let alerts = engine.get_alerts();
    let corr: Vec<_> = alerts.iter().filter(|a| a.is_correlation()).collect();
    assert_eq!(corr.len(), 1);
    assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 3);
}

#[test]
fn correlation_temporal_ordered_requires_a_then_b() {
    let corr = r#"title: A then B
id: 77777777-7777-4777-8777-777777777777
status: experimental
correlation:
  type: temporal_ordered
  rules:
    - 11111111-1111-1111-1111-111111111111
    - 22222222-2222-2222-2222-222222222222
  timespan: 5m
  condition:
    gte: 2
"#;
    let rules = rules_with_correlations(
        &[
            ("a.yml", RULE_A_YAML),
            ("b.yml", RULE_B_YAML),
            ("corr.yml", corr),
        ],
        900,
        100,
    );

    // B then A: wrong order, no firing.
    let mut engine = correlation_engine(&rules, 900, 100);
    engine.put_events(vec![
        timed_event(2, 1, serde_json::json!({})),
        timed_event(1, 2, serde_json::json!({})),
    ]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(alerts.iter().filter(|a| a.is_correlation()).count(), 0);

    // A then B, in a fresh window: fires with both events.
    let mut engine = correlation_engine(&rules, 900, 100);
    engine.put_events(vec![
        timed_event(1, 3, serde_json::json!({})),
        timed_event(2, 4, serde_json::json!({})),
    ]);
    engine.process_events();
    let alerts = engine.get_alerts();
    let corr: Vec<_> = alerts.iter().filter(|a| a.is_correlation()).collect();
    assert_eq!(corr.len(), 1);
    assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 2);
}

#[test]
fn correlation_absence_fires_on_advance_clock() {
    let corr = r#"title: Missing B
id: 88888888-8888-4888-8888-888888888888
status: experimental
correlation:
  type: temporal
  rules:
    - rule_a
    - rule_b
  timespan: 5m
  condition: rule_a and not rule_b
"#;
    let rules = rules_with_correlations(
        &[
            ("a.yml", RULE_A_YAML),
            ("b.yml", RULE_B_YAML),
            ("corr.yml", corr),
        ],
        900,
        100,
    );
    let mut engine = correlation_engine(&rules, 900, 100);

    let event = timed_event(1, 1, serde_json::json!({}));
    let ts = event.event_time().unwrap();
    engine.put_event(event);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(alerts.iter().filter(|a| a.is_correlation()).count(), 0);

    let emitted = engine.advance_correlation_clock(ts + 300 + 1);
    assert_eq!(emitted.len(), 1);
    assert!(emitted[0].is_correlation());
    let contributing = emitted[0].contributing.as_ref().unwrap();
    assert_eq!(contributing.len(), 1);
    assert_eq!(
        contributing[0].rule_id,
        Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap()
    );
}

#[test]
fn correlation_capture_refused_when_buffer_evicted_the_event() {
    let corr = r#"title: Burst Two
id: 99999999-9999-4999-8999-999999999999
status: experimental
correlation:
  type: event_count
  rules:
    - 11111111-1111-1111-1111-111111111111
  timespan: 5m
  condition:
    gte: 2
"#;
    let rules = rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", corr)], 900, 100);
    // 1-second retention over a 5-minute correlation window: the first
    // event is evicted from the raw-alert buffer while rsigma still
    // references it.
    let mut engine = correlation_engine(&rules, 1, 100);

    engine.put_event(timed_event(1, 1, serde_json::json!({})));
    engine.process_events();
    assert_eq!(
        engine
            .get_alerts()
            .iter()
            .filter(|a| a.is_correlation())
            .count(),
        0
    );

    // An unrelated event at t+5 evicts the t+1 alert from the raw-alert
    // buffer, while rsigma's 5-minute window still references it.
    engine.put_event(timed_event(99, 5, serde_json::json!({})));
    engine.process_events();
    let _ = engine.get_alerts();

    // The second A at t+10 fires with refs [t+1, t+10]: the capture must
    // be refused, not truncated.
    engine.put_event(timed_event(1, 10, serde_json::json!({})));
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(
        alerts.iter().filter(|a| a.is_correlation()).count(),
        0,
        "a firing with an evicted contributing ref must be refused"
    );
}

/// A firing resets its window: a captured sample fires exactly once on
/// replay, and a refused firing is followed by a fresh window rather than
/// re-firing on every later event.
#[test]
fn correlation_window_resets_after_a_firing() {
    let corr = EVENT_COUNT_CORRELATION.replace("gte: 3", "gte: 2");
    let rules = rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", &corr)], 900, 100);
    let mut engine = correlation_engine(&rules, 900, 100);
    engine.put_events(
        (1..=4)
            .map(|s| timed_event(1, s, serde_json::json!({})))
            .collect(),
    );
    engine.process_events();
    let corr: Vec<_> = engine
        .get_alerts()
        .into_iter()
        .filter(|a| a.is_correlation())
        .collect();
    assert_eq!(
        corr.len(),
        2,
        "fires at the 2nd and 4th event, not at the 3rd"
    );
    assert!(
        corr.iter()
            .all(|c| c.contributing.as_ref().unwrap().len() == 2)
    );
}

/// A window holding more events than `event_count_max` is refused instead
/// of being captured with only the newest refs.
#[test]
fn correlation_window_over_event_count_max_is_refused() {
    let corr = r#"title: Two Users
id: 66666666-6666-6666-6666-666666666666
status: experimental
correlation:
  type: value_count
  rules:
    - 11111111-1111-1111-1111-111111111111
  timespan: 5m
  condition:
    field: User
    gte: 2
"#;
    let rules = rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", corr)], 900, 2);
    let mut engine = correlation_engine(&rules, 900, 2);
    engine.put_events(vec![
        timed_event(1, 1, serde_json::json!({ "User": "alice" })),
        timed_event(1, 2, serde_json::json!({ "User": "alice" })),
        timed_event(1, 3, serde_json::json!({ "User": "bob" })),
    ]);
    engine.process_events();
    assert_eq!(
        engine
            .get_alerts()
            .iter()
            .filter(|a| a.is_correlation())
            .count(),
        0,
        "3 events in the window, event_count_max 2: the sample would be truncated"
    );

    // The same window under event_count_max 3 is captured whole.
    let rules = rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", corr)], 900, 3);
    let mut engine = correlation_engine(&rules, 900, 3);
    engine.put_events(vec![
        timed_event(1, 1, serde_json::json!({ "User": "alice" })),
        timed_event(1, 2, serde_json::json!({ "User": "alice" })),
        timed_event(1, 3, serde_json::json!({ "User": "bob" })),
    ]);
    engine.process_events();
    let corr: Vec<_> = engine
        .get_alerts()
        .into_iter()
        .filter(|a| a.is_correlation())
        .collect();
    assert_eq!(corr.len(), 1);
    assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 3);
}

/// A noisy base rule of one correlation must not evict the buffered
/// events of another correlation's base rule.
#[test]
fn correlation_noisy_base_rule_does_not_evict_another_rule() {
    let noisy = r#"title: Per Host
id: 66666666-6666-6666-6666-666666666666
status: experimental
correlation:
  type: event_count
  rules:
    - 22222222-2222-2222-2222-222222222222
  group-by:
    - Host
  timespan: 5m
  condition:
    gte: 2
"#;
    let corr = EVENT_COUNT_CORRELATION.replace("gte: 3", "gte: 2");
    let rules = rules_with_correlations(
        &[
            ("a.yml", RULE_A_YAML),
            ("b.yml", RULE_B_YAML),
            ("corr.yml", &corr),
            ("noisy.yml", noisy),
        ],
        900,
        2,
    );
    let mut engine = correlation_engine(&rules, 900, 2);
    let mut events = vec![timed_event(1, 1, serde_json::json!({}))];
    // Five B events, one host each: the per-host correlation never fires.
    events
        .extend((2..=6).map(|s| timed_event(2, s, serde_json::json!({ "Host": format!("h{s}") }))));
    events.push(timed_event(1, 7, serde_json::json!({})));
    engine.put_events(events);
    engine.process_events();
    let corr: Vec<_> = engine
        .get_alerts()
        .into_iter()
        .filter(|a| a.is_correlation())
        .collect();
    assert_eq!(corr.len(), 1, "the first A survived the burst of B");
    assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 2);
}

/// A noisy group of a `group-by` correlation must not evict the buffered
/// events of a quiet group of the same base rule: rsigma retains
/// `event_count_max + 1` refs per group, so the raw-alert buffer must too.
#[test]
fn correlation_noisy_group_does_not_evict_a_quiet_group() {
    let corr = r#"title: Per User
id: 66666666-6666-6666-6666-666666666666
status: experimental
correlation:
  type: event_count
  rules:
    - 11111111-1111-1111-1111-111111111111
  group-by:
    - User
  timespan: 5m
  condition:
    gte: 2
"#;
    let rules = rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", corr)], 900, 2);
    let mut engine = correlation_engine(&rules, 900, 2);
    let mut events = vec![timed_event(1, 1, serde_json::json!({ "User": "alice" }))];
    // Six other users: one event each, so only their groups fill the buffer.
    events.extend(
        (2..=7).map(|s| timed_event(1, s, serde_json::json!({ "User": format!("bob{s}") }))),
    );
    events.push(timed_event(1, 8, serde_json::json!({ "User": "alice" })));
    engine.put_events(events);
    engine.process_events();
    let corr_alerts: Vec<_> = engine
        .get_alerts()
        .into_iter()
        .filter(|a| a.is_correlation())
        .collect();
    assert_eq!(corr_alerts.len(), 1, "the quiet alice group fired");
    let contributing = corr_alerts[0].contributing.as_ref().unwrap();
    assert_eq!(contributing.len(), 2);
    assert!(
        contributing
            .iter()
            .all(|a| a.event_json.get("User").and_then(|v| v.as_str()) == Some("alice")),
        "both alice events survived the other groups' events"
    );
}

/// One event matching the base rules of two correlations contributes to
/// each with that correlation's own base-rule alert.
#[test]
fn correlation_contributing_alert_is_the_correlations_own_base_rule() {
    let rule_a2 = RULE_A_YAML
        .replace("title: Rule A", "title: Rule A2")
        .replace("name: rule_a", "name: rule_a2")
        .replace(
            "11111111-1111-1111-1111-111111111111",
            "33333333-3333-3333-3333-333333333333",
        );
    let corr_a = EVENT_COUNT_CORRELATION.replace("gte: 3", "gte: 1");
    let corr_a2 = EVENT_COUNT_CORRELATION
        .replace("gte: 3", "gte: 1")
        .replace(
            "55555555-5555-5555-5555-555555555555",
            "66666666-6666-6666-6666-666666666666",
        )
        .replace(
            "11111111-1111-1111-1111-111111111111",
            "33333333-3333-3333-3333-333333333333",
        );
    let rules = rules_with_correlations(
        &[
            ("a.yml", RULE_A_YAML),
            ("a2.yml", &rule_a2),
            ("corr_a.yml", &corr_a),
            ("corr_a2.yml", &corr_a2),
        ],
        900,
        100,
    );
    let mut engine = correlation_engine(&rules, 900, 100);
    engine.put_event(timed_event(1, 1, serde_json::json!({})));
    engine.process_events();
    let corr: Vec<_> = engine
        .get_alerts()
        .into_iter()
        .filter(|a| a.is_correlation())
        .collect();
    assert_eq!(corr.len(), 2);
    let a = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let a2 = Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap();
    for c in &corr {
        let expected =
            if c.rule_id == Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap() {
                a
            } else {
                a2
            };
        assert_eq!(c.contributing.as_ref().unwrap()[0].rule_id, expected);
    }
}

/// Two correlations share a base rule: capturing one keeps it locked for
/// the other.
#[test]
fn correlation_shared_base_rule_stays_locked_until_both_are_captured() {
    let other = EVENT_COUNT_CORRELATION.replace(
        "55555555-5555-5555-5555-555555555555",
        "66666666-6666-6666-6666-666666666666",
    );
    let rules = rules_with_correlations(
        &[
            ("a.yml", RULE_A_YAML),
            ("corr.yml", EVENT_COUNT_CORRELATION),
            ("other.yml", &other),
        ],
        900,
        100,
    );
    let mut engine = correlation_engine(&rules, 900, 100);
    let base = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    engine.mark_correlation_captured(
        &Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap(),
    );
    assert!(engine.is_locked_rule(&base));
    engine.mark_correlation_captured(
        &Uuid::parse_str("66666666-6666-6666-6666-666666666666").unwrap(),
    );
    assert!(!engine.is_locked_rule(&base));
}

/// `correlation_max_timespan` larger than `i64::MAX` must not wrap into a
/// negative retention that evicts every buffered alert.
#[test]
fn correlation_huge_max_timespan_keeps_the_buffer() {
    let corr = EVENT_COUNT_CORRELATION.replace("gte: 3", "gte: 2");
    let rules = rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", &corr)], 900, 100);
    let mut engine = correlation_engine(&rules, u64::MAX, 100);
    engine.put_events(vec![
        timed_event(1, 1, serde_json::json!({})),
        timed_event(1, 2, serde_json::json!({})),
    ]);
    engine.process_events();
    assert_eq!(
        engine
            .get_alerts()
            .iter()
            .filter(|a| a.is_correlation())
            .count(),
        1
    );
}

/// Event stamped at `secs` (the auditd shape `event_time` reads: integer
/// epoch milliseconds).
fn wall_event(kind: u64, secs: i64) -> Event {
    let json = serde_json::json!({ "event_id": kind, "stamp": { "timestamp": secs * 1000 } });
    Event::new(json.clone(), json, b"raw".to_vec())
}

fn wall_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Live capture: a pending absence fires once the wall clock passes its
/// deadline, without waiting for a later event. A one-shot replay never
/// jumps to the wall clock.
#[test]
fn correlation_live_clock_fires_a_pending_absence() {
    let corr = r#"title: Missing B
id: 88888888-8888-4888-8888-888888888888
status: experimental
correlation:
  type: temporal
  rules:
    - rule_a
    - rule_b
  timespan: 5m
  condition: rule_a and not rule_b
"#;
    let rules = rules_with_correlations(
        &[
            ("a.yml", RULE_A_YAML),
            ("b.yml", RULE_B_YAML),
            ("corr.yml", corr),
        ],
        900,
        100,
    );
    let a_ten_minutes_ago = wall_event(1, wall_now() - 600);

    let mut one_shot = correlation_engine(&rules, 900, 100);
    one_shot.put_event(a_ten_minutes_ago.clone());
    one_shot.process_events();
    assert!(one_shot.get_alerts().iter().all(|a| !a.is_correlation()));

    let mut live = correlation_engine(&rules, 900, 100);
    live.set_live_correlation_clock(true);
    live.put_event(a_ten_minutes_ago);
    live.process_events();
    let corr: Vec<_> = live
        .get_alerts()
        .into_iter()
        .filter(|a| a.is_correlation())
        .collect();
    assert_eq!(corr.len(), 1);
    assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 1);
}

/// An event stamped far in the future does not drag the correlation
/// clock forward and evict the buffered alerts.
#[test]
fn correlation_future_event_time_is_clamped() {
    let corr = EVENT_COUNT_CORRELATION.replace("gte: 3", "gte: 2");
    let rules = rules_with_correlations(&[("a.yml", RULE_A_YAML), ("corr.yml", &corr)], 900, 100);
    let mut engine = correlation_engine(&rules, 900, 100);
    let now = wall_now();
    engine.put_events(vec![
        wall_event(1, now - 30),
        wall_event(99, now + 86_400),
        wall_event(1, now),
    ]);
    engine.process_events();
    assert_eq!(
        engine
            .get_alerts()
            .iter()
            .filter(|a| a.is_correlation())
            .count(),
        1,
        "the first A is still buffered"
    );
}

/// The replay clock advances past the absence grace too, and only the
/// correlations the entry names are evaluated.
#[test]
fn replay_honours_absence_grace_and_compiles_only_the_named_correlation() {
    let absence = r#"title: Missing B
id: 88888888-8888-4888-8888-888888888888
status: experimental
correlation:
  type: temporal
  rules:
    - rule_a
    - rule_b
  timespan: 5m
  condition: rule_a and not rule_b
rsigma.absence_grace: 10m
"#;
    let burst = EVENT_COUNT_CORRELATION.replace("gte: 3", "gte: 1");
    let rules = rules_with_correlations(
        &[
            ("a.yml", RULE_A_YAML),
            ("b.yml", RULE_B_YAML),
            ("absence.yml", absence),
            ("burst.yml", &burst),
        ],
        3600,
        100,
    );
    let (engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();
    assert!(failed.is_empty());
    let absence_id = Uuid::parse_str("88888888-8888-4888-8888-888888888888").unwrap();
    let events = vec![timed_event(1, 1, serde_json::json!({}))];

    let only_absence: HashSet<Uuid> = std::iter::once(absence_id).collect();
    let corr: Vec<_> = engine
        .evaluate_with_correlations(&events, 0, &only_absence)
        .into_iter()
        .filter(|a| a.is_correlation())
        .collect();
    assert_eq!(
        corr.len(),
        1,
        "fires past timespan + grace; burst not compiled"
    );
    assert_eq!(corr[0].rule_id, absence_id);
}

/// One batch delivers each source in turn (an initial drain reads a whole
/// channel, then the next one). The correlation sees the batch in event
/// time: B's recent hit must not evict its older hit before A's older
/// event arrives, or the firing pairs events farther apart than the
/// timespan.
#[test]
fn correlation_batch_is_merged_by_event_time() {
    let corr = r#"title: A then B
id: 99999999-9999-4999-8999-999999999999
status: experimental
correlation:
  type: temporal_ordered
  rules:
    - rule_a
    - rule_b
  timespan: 5m
  condition:
    gte: 2
"#;
    let rules = rules_with_correlations(
        &[
            ("a.yml", RULE_A_YAML),
            ("b.yml", RULE_B_YAML),
            ("corr.yml", corr),
        ],
        900,
        100,
    );
    let mut engine = correlation_engine(&rules, 900, 100);
    let t = wall_now() - 3600;
    // Channel B drained first, then channel A.
    engine.put_events(vec![
        wall_event(2, t + 2),
        wall_event(2, t + 402),
        wall_event(1, t),
        wall_event(1, t + 400),
    ]);
    engine.process_events();
    let corr: Vec<_> = engine
        .get_alerts()
        .into_iter()
        .filter(|a| a.is_correlation())
        .collect();
    assert!(!corr.is_empty());
    let times: Vec<i64> = corr[0]
        .contributing
        .as_ref()
        .unwrap()
        .iter()
        .filter_map(|a| a.event_time())
        .collect();
    assert_eq!(times, vec![t, t + 2], "the first A and the first B");
}

/// A replay is not bound by the wall clock: a fresh sample captured east
/// of UTC, whose dateless lines read in UTC land up to hours ahead of now,
/// still replays.
#[test]
fn replay_accepts_events_ahead_of_the_wall_clock() {
    let rules = rules_with_correlations(
        &[
            ("a.yml", RULE_A_YAML),
            ("corr.yml", EVENT_COUNT_CORRELATION),
        ],
        900,
        100,
    );
    let (engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();
    assert!(failed.is_empty());
    let corr_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
    let hour_ahead = wall_now() + 3600;
    let events: Vec<Event> = (0..3).map(|i| wall_event(1, hour_ahead + i)).collect();
    let ids: HashSet<Uuid> = std::iter::once(corr_id).collect();
    let corr: Vec<_> = engine
        .evaluate_with_correlations(&events, hour_ahead, &ids)
        .into_iter()
        .filter(|a| a.is_correlation())
        .collect();
    assert_eq!(corr.len(), 1);
    assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 3);
}

/// Without a compiled correlation (lenient constructor), an internal base
/// rule still emits no alert of its own.
#[test]
fn internal_base_rule_is_silent_without_correlation_state() {
    let multi = format!("{RULE_A_YAML}---\n{EVENT_COUNT_CORRELATION}");
    let rules = rules_with_correlations(&[("combo.yml", &multi)], 900, 100);
    let (mut engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();
    assert!(failed.is_empty());
    engine.put_event(timed_event(1, 1, serde_json::json!({})));
    engine.process_events();
    assert!(engine.get_alerts().is_empty());
}

#[test]
fn correlation_internal_base_rule_emits_no_detection_alert() {
    let multi = format!("{RULE_A_YAML}---\n{EVENT_COUNT_CORRELATION}");
    let rules = rules_with_correlations(&[("combo.yml", &multi)], 900, 100);
    let mut engine = correlation_engine(&rules, 900, 100);
    let base_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    assert!(engine.is_locked_rule(&base_id));

    engine.put_event(timed_event(1, 1, serde_json::json!({})));
    engine.process_events();
    let alerts = engine.get_alerts();
    assert!(
        alerts.is_empty(),
        "internal base rule alerts are not emitted: {alerts:?}"
    );

    engine.put_events(vec![
        timed_event(1, 2, serde_json::json!({})),
        timed_event(1, 3, serde_json::json!({})),
    ]);
    engine.process_events();
    let alerts = engine.get_alerts();
    let corr: Vec<_> = alerts.iter().filter(|a| a.is_correlation()).collect();
    assert_eq!(corr.len(), 1);
    assert_eq!(corr[0].contributing.as_ref().unwrap().len(), 3);
}

#[test]
fn test_new_with_hir_cache_invalidates_on_rule_change() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("rules.hir");
    let rules = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
    DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
    let cached_bytes = std::fs::read(&cache).unwrap();

    // Different rule set → key mismatch → recompiles and overwrites.
    let more = rules_from(&[
        ("good.yml", MINIMAL_RULE_YAML),
        ("other.yml", SECOND_RULE_YAML),
    ]);
    let engine = DetectionEngine::new_with_hir_cache(&more, Some(cache.clone())).unwrap();
    assert_eq!(engine.rule_count(), 2);
    assert_ne!(
        std::fs::read(&cache).unwrap(),
        cached_bytes,
        "rule change must rewrite the cache file"
    );
}

#[test]
fn test_warm_start_after_reload_rewrite() {
    // Mirrors the live flow: cold compile of a rule set, then a mid-run
    // reload (rules retired) rewrites the cache keyed on the remaining
    // set, then a fresh process re-parses just those rules and must
    // cold-load from the rewritten key.
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("rules.hir");
    let b_id = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
    let mut remaining = rules_from(&[("a.yml", MINIMAL_RULE_YAML), ("b.yml", SECOND_RULE_YAML)]);

    let mut engine = DetectionEngine::new_with_hir_cache(&remaining, Some(cache.clone())).unwrap();
    assert_eq!(engine.rule_count(), 2);

    remaining.remove_id(&b_id);
    engine.reload_rules(&remaining).unwrap();
    let reload_bytes = std::fs::read(&cache).unwrap();
    drop(engine);

    let fresh = rules_from(&[("a.yml", MINIMAL_RULE_YAML)]);
    let engine2 = DetectionEngine::new_with_hir_cache(&fresh, Some(cache.clone())).unwrap();
    assert_eq!(engine2.rule_count(), 1);
    assert_eq!(
        std::fs::read(&cache).unwrap(),
        reload_bytes,
        "re-parse of the remaining set must warm-start from the reload-rewritten key"
    );
}

#[test]
fn test_save_load_hir_roundtrip_and_accessors() {
    let rules = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("valid.hir");
    // rsigma-eval keeps rule HIR only on request; `new_with_hir_cache`
    // enables retention so `save_hir` can persist the compiled engine.
    let mut engine = DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
    assert_eq!(engine.rule_count(), 1);

    let blob = engine.save_hir().unwrap();
    assert!(!blob.is_empty());

    let mut other = DetectionEngine::new(&rules).unwrap();
    other.load_hir(&blob).unwrap();

    // Accessors.
    assert_eq!(engine.engine().rule_count(), 1);
    assert_eq!(engine.engine_mut().rule_count(), 1);
    assert_eq!(engine.stats().events_processed, 0);

    // No-op: rules already loaded, but the FIFO getter must drain.
    engine.put_events(vec![Event::new(
        serde_json::json!({}),
        serde_json::json!({}),
        Vec::new(),
    )]);
    assert_eq!(engine.get_events().len(), 1);
    assert!(engine.get_events().is_empty());
}

#[test]
fn test_load_hir_cache_missing_broken_and_valid() {
    let rules = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
    let dir = tempfile::tempdir().unwrap();

    // Missing cache → empty engine.
    let engine_fresh = DetectionEngine::load_hir_cache(dir.path().join("missing.hir"));
    assert_eq!(engine_fresh.rule_count(), 0);

    // Corrupt cache → warn + empty engine.
    let corrupt = dir.path().join("corrupt.hir");
    fs::write(&corrupt, b"not a hir blob").unwrap();
    let engine_corrupt = DetectionEngine::load_hir_cache(&corrupt);
    assert_eq!(engine_corrupt.rule_count(), 0);

    // Valid cache written by an engine. Retention must be on at load time
    // for `save_hir` to succeed, so build with a cache path.
    let cache = dir.path().join("valid.hir");
    let engine = DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
    let blob = engine.save_hir().unwrap();
    fs::write(&cache, blob).unwrap();
    let loaded = DetectionEngine::load_hir_cache(&cache);
    assert_eq!(loaded.rule_count(), 1);
}

#[test]
fn test_explain_rule_known_and_unknown() {
    let rules = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
    let engine = DetectionEngine::new(&rules).unwrap();

    let known = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let unknown = Uuid::new_v4();

    let event_json = serde_json::json!({"event_id": 1});
    let event = Event::new(event_json.clone(), event_json, Vec::new());

    // Unknown rule → None.
    assert!(engine.explain_rule(&unknown, &event).is_none());
    // Known rule + matching event → explanation.
    let explanation = engine.explain_rule(&known, &event).unwrap();
    assert!(explanation.is_object());
}

/// #129: an `|expand` placeholder no pipeline resolves would be filled
/// from the event at match time and silently disable the filter. The rule
/// is rejected at load time instead — skipped, not fatal for the engine.
#[test]
fn test_unresolved_expand_placeholder_rule_is_skipped() {
    let rules = rules_from(&[
        ("good.yml", MINIMAL_RULE_YAML),
        ("placeholder.yml", PLACEHOLDER_RULE_YAML),
    ]);

    let engine = DetectionEngine::new(&rules).expect("one placeholder rule must not abort");
    assert_eq!(engine.rule_count(), 1);
    assert_eq!(rules.len(), 2);

    let skipped = engine.skipped_rules();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].title, "ADCS CDC Chase Certificate Request");
    assert!(skipped[0].reason.contains("known_cdcs"));
    assert!(
        skipped[0]
            .path
            .as_ref()
            .is_some_and(|p| p.ends_with("placeholder.yml")),
        "the skip report must name the source file: {:?}",
        skipped[0].path
    );
}

/// The HIR-cache path delegates the load to rsigma-eval; the rejection
/// must hold there too (and the rejected rule must stay out of the cache).
#[test]
fn test_unresolved_expand_placeholder_rule_is_skipped_with_hir_cache() {
    let rules = rules_from(&[
        ("good.yml", MINIMAL_RULE_YAML),
        ("placeholder.yml", PLACEHOLDER_RULE_YAML),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("engine.hir");

    let cold = DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
    assert_eq!(cold.rule_count(), 1);
    assert_eq!(cold.skipped_rules().len(), 1);

    // Warm start from the blob written by the cold run: still one rule,
    // and the blob carries no error that would reveal the skip, so the
    // policy has to be replayed.
    let warm = DetectionEngine::new_with_hir_cache(&rules, Some(cache)).unwrap();
    assert_eq!(warm.rule_count(), 1);
    assert_eq!(warm.skipped_rules().len(), 1);
    assert_eq!(
        warm.skipped_rules()[0].title,
        "ADCS CDC Chase Certificate Request"
    );
}

#[test]
fn test_unresolved_expand_placeholder_rule_survives_reload() {
    let good = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
    let mut engine = DetectionEngine::new(&good).unwrap();
    assert_eq!(engine.rule_count(), 1);

    let both = rules_from(&[
        ("good.yml", MINIMAL_RULE_YAML),
        ("placeholder.yml", PLACEHOLDER_RULE_YAML),
    ]);
    engine.reload_rules(&both).expect("reload must not fail");
    assert_eq!(engine.rule_count(), 1);
    assert_eq!(engine.skipped_rules().len(), 1);
}

#[test]
fn test_lenient_engine_reports_placeholder_rule() {
    let rules = rules_from(&[
        ("good.yml", MINIMAL_RULE_YAML),
        ("placeholder.yml", PLACEHOLDER_RULE_YAML),
    ]);
    let (engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();
    assert_eq!(engine.rule_count(), 1);
    assert!(
        failed.is_empty(),
        "a placeholder rejection is a skip, not a compile failure"
    );
    assert_eq!(engine.skipped_rules().len(), 1);
}

/// The lenient constructor honours an HIR cache like the strict one: a warm
/// start reports the placeholder skips without recompiling.
#[test]
fn test_lenient_engine_warm_start_reports_placeholder_rule() {
    let rules = rules_from(&[
        ("good.yml", MINIMAL_RULE_YAML),
        ("placeholder.yml", PLACEHOLDER_RULE_YAML),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("lenient.hir");
    let (cold, failed) = DetectionEngine::new_lenient_with_options(
        &rules,
        Some(cache.clone()),
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    assert!(failed.is_empty());
    assert_eq!(cold.rule_count(), 1);
    assert_eq!(cold.skipped_rules().len(), 1);
    let written = std::fs::metadata(&cache).unwrap().modified().unwrap();

    let (warm, failed) = DetectionEngine::new_lenient_with_options(
        &rules,
        Some(cache.clone()),
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    assert!(failed.is_empty());
    assert_eq!(warm.rule_count(), 1);
    assert_eq!(warm.skipped_rules().len(), 1);
    assert_eq!(
        warm.skipped_rules()[0].title,
        "ADCS CDC Chase Certificate Request"
    );
    assert_eq!(
        std::fs::metadata(&cache).unwrap().modified().unwrap(),
        written,
        "the warm run must read the cache, not recompile and rewrite it"
    );
}

/// A reload with a rule that fails to compile must not leave a cache blob: a
/// later warm start would load it and silently drop the failure.
#[test]
fn test_reload_rules_with_compile_failure_does_not_cache() {
    let good = rules_from(&[("good.yml", MINIMAL_RULE_YAML)]);
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("engine.hir");
    let mut engine = DetectionEngine::new_with_hir_cache(&good, Some(cache.clone())).unwrap();
    assert!(cache.exists(), "a clean compile writes the cache");

    let with_bad = rules_from(&[("good.yml", MINIMAL_RULE_YAML), ("bad.yml", BAD_RULE_YAML)]);
    engine
        .reload_rules(&with_bad)
        .expect("reload must not fail");
    assert!(
        !cache.exists(),
        "a set with a compile failure must not be cached"
    );

    let (_engine, failed) = DetectionEngine::new_lenient_with_options(
        &with_bad,
        Some(cache),
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(failed.len(), 1, "the failure is reported on the next run");
}

/// A set with a rule that failed to compile is never cached: a warm start
/// could not reveal the failure the blob already excludes.
#[test]
fn test_lenient_engine_does_not_cache_compile_failures() {
    let rules = rules_from(&[("bad.yml", BAD_RULE_YAML), ("good.yml", MINIMAL_RULE_YAML)]);
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("lenient.hir");
    let (_cold, failed) = DetectionEngine::new_lenient_with_options(
        &rules,
        Some(cache.clone()),
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(failed.len(), 1);
    assert!(
        !cache.exists(),
        "a failing set must not be written to the cache"
    );

    let (_again, failed) = DetectionEngine::new_lenient_with_options(
        &rules,
        Some(cache),
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(failed.len(), 1, "the failure is reported on every run");
}

/// The policy only reads values that carry `|expand`: literal percent
/// signs stay loadable, as in the SigmaHQ corpus.
#[test]
fn test_literal_percent_value_without_expand_still_loads() {
    let rules = rules_from(&[("literal.yml", LITERAL_PERCENT_RULE_YAML)]);
    let engine = DetectionEngine::new(&rules).unwrap();
    assert_eq!(engine.rule_count(), 1);
}

/// Configured placeholders are substituted instead of rejected: a custom
/// name and a standard name both load, and the expansion changes matching.
#[test]
fn test_configured_placeholders_are_expanded_and_match() {
    let rules = rules_from(&[
        ("placeholder.yml", PLACEHOLDER_RULE_YAML),
        ("standard.yml", STANDARD_PLACEHOLDER_RULE_YAML),
    ]);
    let vars = placeholder_vars(&[("known_cdcs", &["cdc:trusted"]), ("Servers", &["srv-"])]);
    let mut engine =
        DetectionEngine::new_with_options(&rules, None, &EngineConfig::default(), &vars).unwrap();
    assert_eq!(engine.rule_count(), 2);
    assert!(engine.skipped_rules().is_empty());

    // `cdc:trusted` is excluded by the filter; `cdc:target` matches the rule.
    engine.put_events(vec![
        security_event("cdc:trusted"),
        security_event("cdc:target"),
    ]);
    engine.process_events();
    assert_eq!(engine.get_alerts().len(), 1);

    // The standard `%Servers%` placeholder expanded to `srv-`.
    engine.put_events(vec![security_event("srv-fs01")]);
    engine.process_events();
    assert_eq!(engine.get_alerts().len(), 1);

    // Reloading re-applies the same variables, so the rules stay loaded.
    engine.reload_rules(&rules).unwrap();
    assert_eq!(engine.rule_count(), 2);
    assert!(engine.skipped_rules().is_empty());
}

/// The HIR cache key includes the placeholder values: a warm start with
/// the same values replays the policy cleanly, and changing a value
/// recompiles instead of reusing the stale expansion.
#[test]
fn test_placeholder_hir_cache_key_includes_values() {
    let rules = rules_from(&[("placeholder.yml", PLACEHOLDER_RULE_YAML)]);
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("engine.hir");

    let alpha = placeholder_vars(&[("known_cdcs", &["cdc:alpha"])]);
    let cold = DetectionEngine::new_with_options(
        &rules,
        Some(cache.clone()),
        &EngineConfig::default(),
        &alpha,
    )
    .unwrap();
    assert_eq!(cold.rule_count(), 1);
    assert!(cold.skipped_rules().is_empty());

    // Warm start: the blob already carries the expanded rule, and the
    // rejection scan must still accept it.
    let warm_alpha = DetectionEngine::new_with_options(
        &rules,
        Some(cache.clone()),
        &EngineConfig::default(),
        &alpha,
    )
    .unwrap();
    assert_eq!(warm_alpha.rule_count(), 1);
    assert!(warm_alpha.skipped_rules().is_empty());

    // Different values invalidate the cache: with `cdc:beta` filtered out,
    // `cdc:alpha` now matches instead of being excluded.
    let beta = placeholder_vars(&[("known_cdcs", &["cdc:beta"])]);
    let mut warm_beta =
        DetectionEngine::new_with_options(&rules, Some(cache), &EngineConfig::default(), &beta)
            .unwrap();
    assert_eq!(warm_beta.rule_count(), 1);
    assert!(warm_beta.skipped_rules().is_empty());
    warm_beta.put_events(vec![security_event("cdc:alpha")]);
    warm_beta.process_events();
    assert_eq!(warm_beta.get_alerts().len(), 1);
}

// ─── Global filter documents ─────────────────────────────────────────

const EXEC_RULE_YAML: &str = r#"title: Executable Started
id: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa
status: test
author: Test Author
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '.exe'
  condition: selection
"#;

const EXCLUDE_CMD_FILTER_YAML: &str = r#"title: Exclude Cmd
id: cccccccc-cccc-4ccc-8ccc-cccccccccccc
status: test
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa
  selection:
    Image|endswith: '\cmd.exe'
  condition: not selection
"#;

const EXCLUDE_CMD_FOR_EVERY_RULE_YAML: &str = r#"title: Exclude Cmd For Every Rule
id: dddddddd-dddd-4ddd-8ddd-dddddddddddd
status: test
logsource:
  product: windows
filter:
  rules: any
  selection:
    Image|endswith: '\cmd.exe'
  condition: not selection
"#;

const KEEP_CMD_FILTER_YAML: &str = r#"title: Keep Cmd Only
id: eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee
status: test
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa
  selection:
    Image|endswith: '\cmd.exe'
  condition: selection
"#;

fn exec_event(image: &str, sec: u32) -> Event {
    let json = serde_json::json!({
        "Event": {
            "System": {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 1,
                "TimeCreated": {
                    "#attributes": {
                        "SystemTime": format!("2026-01-01T00:00:{sec:02}Z")
                    }
                }
            },
            "EventData": { "Image": image }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields_for("windows", None);
    event
}

/// A global filter narrows the rule it targets, with the field pipeline
/// rewriting its fields exactly as it rewrites the rule's.
#[test]
fn test_global_filter_excludes_the_targeted_rule() {
    let rules = rules_from(&[
        ("exec.yml", EXEC_RULE_YAML),
        ("filter.yml", EXCLUDE_CMD_FILTER_YAML),
    ]);
    let mut engine = DetectionEngine::new(&rules).unwrap();
    assert_eq!(engine.rule_count(), 1);
    engine.put_events(vec![
        exec_event("C:\\Windows\\System32\\cmd.exe", 1),
        exec_event("C:\\Windows\\notepad.exe", 2),
    ]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(
        alerts.len(),
        1,
        "the filter excludes cmd.exe, so only notepad fires"
    );
    let kept = alerts[0].event_json["Event"]["EventData"]["Image"]
        .as_str()
        .unwrap();
    assert!(kept.ends_with("notepad.exe"));

    // A positive filter keeps the rule firing only for what it selects.
    let rules = rules_from(&[
        ("exec.yml", EXEC_RULE_YAML),
        ("filter.yml", KEEP_CMD_FILTER_YAML),
    ]);
    let mut engine = DetectionEngine::new(&rules).unwrap();
    engine.put_events(vec![
        exec_event("C:\\Windows\\System32\\cmd.exe", 1),
        exec_event("C:\\Windows\\notepad.exe", 2),
    ]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(alerts.len(), 1);
    assert!(
        alerts[0].event_json["Event"]["EventData"]["Image"]
            .as_str()
            .unwrap()
            .ends_with("cmd.exe")
    );
}

/// `rules: any` applies the filter to every rule its logsource contains.
#[test]
fn test_global_filter_any_targets_every_rule() {
    let rules = rules_from(&[
        ("exec.yml", EXEC_RULE_YAML),
        ("filter.yml", EXCLUDE_CMD_FOR_EVERY_RULE_YAML),
    ]);
    let mut engine = DetectionEngine::new(&rules).unwrap();
    engine.put_events(vec![
        exec_event("C:\\Windows\\System32\\cmd.exe", 1),
        exec_event("C:\\Windows\\notepad.exe", 2),
    ]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(alerts.len(), 1);
}

/// Global filters are applied at compile time, so a set that carries one
/// never reads nor writes a HIR cache (a blob would not retain them).
#[test]
fn test_global_filters_bypass_the_hir_cache() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("filters.hir");
    let rules = rules_from(&[
        ("exec.yml", EXEC_RULE_YAML),
        ("filter.yml", EXCLUDE_CMD_FILTER_YAML),
    ]);
    let mut engine = DetectionEngine::new_with_hir_cache(&rules, Some(cache.clone())).unwrap();
    assert!(!cache.exists(), "a set with filters writes no blob");
    engine.put_events(vec![
        exec_event("C:\\Windows\\System32\\cmd.exe", 1),
        exec_event("C:\\Windows\\notepad.exe", 2),
    ]);
    engine.process_events();
    assert_eq!(
        engine.get_alerts().len(),
        1,
        "the filter still applies without a cache"
    );
}

/// The lenient constructor with filters still reports each failing rule on
/// its own and applies the filters to the rules that compile.
#[test]
fn test_lenient_with_global_filters_reports_failing_rules() {
    let rules = rules_from(&[
        ("a_bad.yml", BAD_RULE_YAML),
        ("b_exec.yml", EXEC_RULE_YAML),
        ("c_filter.yml", EXCLUDE_CMD_FILTER_YAML),
    ]);
    let (mut engine, failed) = DetectionEngine::new_lenient(&rules).unwrap();
    assert_eq!(failed.len(), 1, "the bad rule fails on its own: {failed:?}");
    assert_eq!(rules.rules()[failed[0].0].title, "Bad Rule");
    assert_eq!(engine.rule_count(), 1);
    engine.put_events(vec![
        exec_event("C:\\Windows\\System32\\cmd.exe", 1),
        exec_event("C:\\Windows\\notepad.exe", 2),
    ]);
    engine.process_events();
    assert_eq!(engine.get_alerts().len(), 1);
}

/// A global filter targeting a correlation's base rule narrows what feeds
/// the correlation.
#[test]
fn correlation_base_rule_respects_global_filter() {
    let corr = r#"title: Exec Burst
id: 77777777-7777-4777-8777-777777777777
status: experimental
level: medium
correlation:
  type: event_count
  rules:
    - aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa
  timespan: 5m
  condition:
    gte: 2
"#;
    let rules = rules_with_correlations(
        &[
            ("exec.yml", EXEC_RULE_YAML),
            ("filter.yml", EXCLUDE_CMD_FILTER_YAML),
            ("corr.yml", corr),
        ],
        900,
        100,
    );

    // Two excluded events: nothing reaches the correlation.
    let mut engine = correlation_engine(&rules, 900, 100);
    engine.put_events(vec![
        exec_event("C:\\Windows\\System32\\cmd.exe", 1),
        exec_event("C:\\Windows\\System32\\cmd.exe", 2),
    ]);
    engine.process_events();
    assert_eq!(engine.get_alerts().len(), 0);

    // Two kept events: the correlation fires.
    let mut engine = correlation_engine(&rules, 900, 100);
    engine.put_events(vec![
        exec_event("C:\\Windows\\notepad.exe", 1),
        exec_event("C:\\Windows\\notepad.exe", 2),
    ]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(alerts.iter().filter(|a| a.is_correlation()).count(), 1);
}

/// A global filter that targets every rule: enough to take the collection
/// load, the path that did not expand the routed variants.
const ANY_FILTER_YAML: &str = r#"title: Any rule filter
status: test
logsource:
  category: network
filter:
  rules: any
  selection:
    SourceIp: 10.0.0.1
  condition: not selection
"#;

/// The same for rules of the `windows` product.
const ANY_WINDOWS_FILTER_YAML: &str = r#"title: Any Windows rule filter
status: test
logsource:
  product: windows
filter:
  rules: any
  selection:
    Image: "C:\\never\\seen.exe"
  condition: not selection
"#;

fn assert_serviceless_network_matches_both_services(engine: &mut DetectionEngine) {
    let rule_id = Uuid::parse_str("66666666-6666-4666-8666-666666666666").unwrap();
    assert_eq!(engine.rule_count(), 2, "one variant per taxonomy service");
    let dns = sysmon_network_event(22, "QueryName", "host.evil.example", 2);
    let explained = engine.explain_rule(&rule_id, &dns).unwrap();
    assert_eq!(
        explained["matched"], true,
        "the DNS variant explains a DNS event: {explained}"
    );
    engine.put_events(vec![
        sysmon_network_event(3, "SourceIp", "128.232.110.120", 1),
        dns,
    ]);
    engine.process_events();
    let alerts = engine.get_alerts();
    assert_eq!(alerts.len(), 2, "EID 3 and EID 22 both match");
    assert!(alerts.iter().all(|a| a.rule_id == rule_id));
}

/// #306: with a global filter, the strict load still compiles a service-less
/// generic network rule as its two routed variants.
#[test]
fn serviceless_generic_network_rule_is_routed_with_a_global_filter() {
    let rules = rules_from(&[
        ("generic_network.yml", SERVICELESS_NETWORK_RULE_YAML),
        ("filter.yml", ANY_FILTER_YAML),
    ]);
    assert_eq!(rules.filters().len(), 1, "the filter document is loaded");
    let mut engine = DetectionEngine::new(&rules).unwrap();
    assert_serviceless_network_matches_both_services(&mut engine);
}

/// #306: the same through the lenient load and through `reload_rules`.
#[test]
fn serviceless_generic_network_rule_is_routed_with_a_global_filter_lenient_and_on_reload() {
    let rules = rules_from(&[
        ("generic_network.yml", SERVICELESS_NETWORK_RULE_YAML),
        ("filter.yml", ANY_FILTER_YAML),
    ]);
    let (mut engine, failed) =
        DetectionEngine::new_lenient_with_options(&rules, None, &BTreeMap::new()).unwrap();
    assert!(failed.is_empty(), "{failed:?}");
    assert_serviceless_network_matches_both_services(&mut engine);

    let plain = rules_from(&[("generic_network.yml", SERVICELESS_NETWORK_RULE_YAML)]);
    let mut engine = DetectionEngine::new(&plain).unwrap();
    engine.reload_rules(&rules).unwrap();
    assert_serviceless_network_matches_both_services(&mut engine);
}

/// #306: with a global filter, one base rule that does not compile costs that
/// rule and its correlations only, not every correlation.
#[test]
fn correlation_keeps_the_other_correlations_when_a_base_rule_fails_with_filters() {
    let corr_on_bad = r#"title: Burst on the bad rule
id: 44444444-4444-4444-8444-444444444444
status: experimental
correlation:
  type: event_count
  rules:
    - bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb
  timespan: 5m
  condition:
    gte: 2
"#;
    let rules = rules_with_correlations(
        &[
            ("bad.yml", BAD_RULE_YAML),
            ("a.yml", RULE_A_YAML),
            ("corr_bad.yml", corr_on_bad),
            ("corr.yml", EVENT_COUNT_CORRELATION),
            ("filter.yml", ANY_WINDOWS_FILTER_YAML),
        ],
        900,
        100,
    );
    assert_eq!(rules.filters().len(), 1);
    // Built directly: the strict main load cannot hold a rule that does not
    // compile, so the correlation state is what is under test here.
    let pipelines = crate::pipelines::Pipelines::parse(&BTreeMap::new()).unwrap();
    let template = crate::correlation::CorrelationTemplate::from_rules(&rules)
        .expect("the rule set holds correlations");
    let mut state = crate::correlation::CorrelationState::build(
        &template,
        &pipelines,
        CorrelationOptions {
            max_timespan_secs: 900,
            event_count_max: 100,
            ..CorrelationOptions::default()
        },
    )
    .expect("the good correlation survives the base rule that does not compile");
    let rule_a = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let correlation = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
    assert!(
        state.locked_rule_ids().contains(&rule_a),
        "the base rule of the kept correlation is locked by it"
    );
    state.mark_captured(&correlation);
    assert!(
        !state.locked_rule_ids().contains(&rule_a),
        "captured, the correlation releases its base rule"
    );
}
