// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

use super::winevt_xml::MAX_XML_SIZE;
use super::*;
use std::collections::HashMap;

#[test]
fn test_parse_sysmon_process() {
    let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System>
                <Provider Name="Microsoft-Windows-Sysmon" Guid="{guid}"/>
                <EventID>1</EventID>
                <TimeCreated SystemTime="2024-01-01T00:00:00.0000000Z"/>
                <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
                <EventRecordID>1788</EventRecordID>
            </System>
            <EventData>
                <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
                <Data Name="CommandLine">cmd /c whoami</Data>
                <Data Name="User">DOMAIN\\user</Data>
            </EventData>
        </Event>"#;

    let result = parse_winevt_xml(xml).unwrap();
    let event = result.as_object().unwrap();

    assert_eq!(event["_source"].as_str().unwrap(), "winevt");

    let system = event["Event"]["System"].as_object().unwrap();
    assert_eq!(system["EventID"].as_u64().unwrap(), 1);

    let provider = system["Provider"].as_object().unwrap();
    let attrs = provider["#attributes"].as_object().unwrap();
    assert_eq!(attrs["Name"].as_str().unwrap(), "Microsoft-Windows-Sysmon");

    let event_data = event["Event"]["EventData"].as_object().unwrap();
    assert_eq!(event_data["CommandLine"].as_str().unwrap(), "cmd /c whoami");
    assert_eq!(
        event_data["Image"].as_str().unwrap(),
        r"C:\\Windows\\System32\\cmd.exe"
    );
}

#[test]
fn test_parse_security_event() {
    let xml = r#"<Event Channel="Security">
            <System>
                <Provider Name="Microsoft-Windows-Security-Auditing"/>
                <EventID>4624</EventID>
                <Channel>Security</Channel>
            </System>
            <EventData>
                <Data Name="TargetUserName">admin</Data>
                <Data Name="TargetDomainName">WORKGROUP</Data>
            </EventData>
        </Event>"#;

    let result = parse_winevt_xml(xml).unwrap();
    let event_data = result["Event"]["EventData"].as_object().unwrap();
    assert_eq!(event_data["TargetUserName"].as_str().unwrap(), "admin");
}

#[test]
fn test_event_from_xml() {
    let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System>
                <Provider Name="Microsoft-Windows-Sysmon"/>
                <EventID>1</EventID>
                <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
            </System>
            <EventData>
                <Data Name="Image">cmd.exe</Data>
            </EventData>
        </Event>"#;

    let event = Event::from_xml(xml).unwrap();
    assert_eq!(event.event_json["_source"].as_str().unwrap(), "winevt");
    assert_eq!(event.event_raw.as_ref().clone(), xml.as_bytes());
}

#[test]
fn test_parse_malformed_xml() {
    let xml = r#"<Event><System><EventID>1</EventID></System"#;
    let result = parse_winevt_xml(xml);
    assert!(result.is_err());
}

#[test]
fn test_parse_no_event_element() {
    let xml = r#"<System><EventID>1</EventID></System>"#;
    let result = parse_winevt_xml(xml);
    assert!(result.is_err());
}

#[test]
fn test_parse_empty_event_data() {
    let xml = r#"<Event>
            <System><EventID>1</EventID></System>
            <EventData></EventData>
        </Event>"#;
    let result = parse_winevt_xml(xml).unwrap();
    let event_data = result["Event"]["EventData"].as_object().unwrap();
    assert!(event_data.is_empty());
}

#[test]
fn test_parse_event_data_no_name_attribute() {
    let xml = r#"<Event>
            <System><EventID>1</EventID></System>
            <EventData><Data>NoName</Data></EventData>
        </Event>"#;
    let result = parse_winevt_xml(xml).unwrap();
    let event_data = result["Event"]["EventData"].as_object().unwrap();
    assert!(!event_data.contains_key(""));
}

#[test]
fn test_parse_unicode_event_data() {
    let xml = r#"<Event>
            <System><EventID>1</EventID></System>
            <EventData>
                <Data Name="Message">Hello world: 世界 🌍</Data>
            </EventData>
        </Event>"#;
    let result = parse_winevt_xml(xml).unwrap();
    let event_data = result["Event"]["EventData"].as_object().unwrap();
    assert_eq!(
        event_data["Message"].as_str().unwrap(),
        "Hello world: 世界 🌍"
    );
}

#[test]
fn test_parse_event_id_non_numeric_string() {
    let xml = r#"<Event>
            <System><EventID>abc</EventID></System>
            <EventData></EventData>
        </Event>"#;
    let result = parse_winevt_xml(xml).unwrap();
    let system = result["Event"]["System"].as_object().unwrap();
    assert_eq!(system["EventID"].as_str().unwrap(), "abc");
}

#[test]
fn test_json_event_id_reads_text_of_qualified_event_id() {
    let json = serde_json::json!({
        "Event": { "System": { "EventID": {
            "#attributes": { "Qualifiers": "16384" },
            "#text": "7045"
        } } }
    });
    assert_eq!(json_event_id(&json), 7045);
}

#[test]
fn test_parse_event_with_attributes_only() {
    let xml = r#"<Event>
            <System>
                <Provider Name="Test" Guid="{guid}"/>
                <EventID>1</EventID>
            </System>
        </Event>"#;
    let result = parse_winevt_xml(xml).unwrap();
    let provider = result["Event"]["System"]["Provider"].as_object().unwrap();
    assert!(provider.contains_key("#attributes"));
    let attrs = provider["#attributes"].as_object().unwrap();
    assert_eq!(attrs["Name"].as_str().unwrap(), "Test");
}

#[test]
fn test_parse_event_without_eventdata() {
    let xml = r#"<Event>
            <System><EventID>1</EventID></System>
        </Event>"#;
    let result = parse_winevt_xml(xml).unwrap();
    assert!(
        !result["Event"]
            .as_object()
            .unwrap()
            .contains_key("EventData")
    );
}

#[test]
fn test_parse_multiple_data_same_name() {
    let xml = r#"<Event>
            <System><EventID>1</EventID></System>
            <EventData>
                <Data Name="Image">first.exe</Data>
                <Data Name="Image">second.exe</Data>
            </EventData>
        </Event>"#;
    let result = parse_winevt_xml(xml).unwrap();
    let event_data = result["Event"]["EventData"].as_object().unwrap();
    assert_eq!(event_data["Image"].as_str().unwrap(), "second.exe");
}

#[test]
fn test_parse_nested_system_elements() {
    let xml = r#"<Event>
            <System>
                <Provider Name="Test"/>
                <EventID>1</EventID>
                <Version>0</Version>
                <TimeCreated SystemTime="2024-01-01T00:00:00.0000000Z"/>
            </System>
        </Event>"#;
    let result = parse_winevt_xml(xml).unwrap();
    let system = result["Event"]["System"].as_object().unwrap();
    assert_eq!(system["EventID"].as_u64().unwrap(), 1);
    assert_eq!(system["Version"].as_u64().unwrap(), 0);
}

#[test]
fn test_parse_xml_too_large() {
    let large = "A".repeat(MAX_XML_SIZE + 1);
    let xml = format!(
        "<Event><System><EventID>1</EventID></System><Data>{}</Data></Event>",
        large
    );
    let result = parse_winevt_xml(&xml);
    assert!(result.is_err());
    assert!(result.unwrap_err().message.contains("too large"));
}

#[test]
fn test_parse_xml_at_max_size() {
    let at_limit = "A".repeat(MAX_XML_SIZE);
    let xml = format!(
        "<Event><System><EventID>1</EventID></System><Data>{}</Data></Event>",
        at_limit
    );
    let result = parse_winevt_xml(&xml);
    assert!(result.is_err());
}

#[test]
fn test_inject_logsource_fields_sysmon() {
    let xml = r#"<Event>
            <System>
                <Provider Name="Microsoft-Windows-Sysmon"/>
                <EventID>1</EventID>
                <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
            </System>
            <EventData>
                <Data Name="Image">cmd.exe</Data>
            </EventData>
        </Event>"#;
    let mut event = Event::from_xml(xml).unwrap();
    event.inject_logsource_fields();

    assert_eq!(event.event_json["product"].as_str().unwrap(), "windows");
    assert_eq!(event.event_json["service"].as_str().unwrap(), "sysmon");
    assert_eq!(
        event.event_json["category"].as_str().unwrap(),
        "process_creation"
    );
}

#[test]
fn test_inject_logsource_fields_linux_sysmon() {
    let xml = r#"<Event>
            <System>
                <Provider Name="Linux-Sysmon"/>
                <EventID>1</EventID>
                <Channel>Linux-Sysmon/Operational</Channel>
                <Computer>debian</Computer>
            </System>
            <EventData>
                <Data Name="Image">/usr/bin/id</Data>
            </EventData>
        </Event>"#;
    let mut event = Event::from_xml(xml).unwrap();
    event.inject_logsource_fields_for("linux", None);

    assert_eq!(event.event_json["product"].as_str().unwrap(), "linux");
    assert_eq!(event.event_json["service"].as_str().unwrap(), "sysmon");
    assert_eq!(
        event.event_json["category"].as_str().unwrap(),
        "process_creation"
    );
}

#[test]
fn test_inject_logsource_fields_linux_sysmon_categories() {
    for (eid, category) in [
        (3u32, "network_connection"),
        (5, "process_termination"),
        (10, "process_access"),
        (11, "file_event"),
        (22, "dns_query"),
        (23, "file_delete"),
        (500, "network_listen"),
        (501, "credential_change"),
        (502, "capability_change"),
        (503, "file_rename"),
        (504, "file_chmod"),
        (505, "file_chown"),
        (506, "file_truncate"),
        (507, "module_unload"),
        (508, "dns_response"),
    ] {
        let json = serde_json::json!({
            "Event": {
                "System": {
                    "Provider": { "#attributes": { "Name": "Linux-Sysmon" } },
                    "EventID": eid,
                    "Channel": "Linux-Sysmon/Operational"
                }
            }
        });
        let mut event = Event::new(json.clone(), json, Vec::new());
        event.inject_logsource_fields_for("linux", None);

        assert_eq!(
            event.event_json["category"].as_str().unwrap(),
            category,
            "EID {eid}"
        );
    }
}

#[test]
fn test_inject_logsource_fields_security() {
    let json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "Microsoft-Windows-Security-Auditing" } },
                "EventID": 4688,
                "Channel": "Security"
            }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields();

    assert_eq!(event.event_json["product"].as_str().unwrap(), "windows");
    assert_eq!(event.event_json["service"].as_str().unwrap(), "security");
    assert_eq!(
        event.event_json["category"].as_str().unwrap(),
        "process_creation"
    );
}

#[test]
fn test_inject_logsource_fields_unknown_channel() {
    let json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "UnknownProvider" } },
                "EventID": 1,
                "Channel": "UnknownChannel"
            }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields();

    assert_eq!(event.event_json["product"].as_str().unwrap(), "windows");
    assert!(event.event_json.get("service").is_none());
    assert!(event.event_json.get("category").is_none());
}

#[test]
fn test_inject_logsource_fields_registry_subcategory() {
    let json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "Microsoft-Windows-Sysmon" } },
                "EventID": 13,
                "Channel": "Microsoft-Windows-Sysmon/Operational"
            }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields();

    assert_eq!(event.event_json["service"].as_str().unwrap(), "sysmon");
    // EID 13 → registry_set is a subcategory of registry_event; rsigma-eval
    // prunes by exact category, so it stays unset (fail-open) to keep both
    // `registry_event` and `registry_set` rules reachable.
    assert!(event.event_json.get("category").is_none());
}

#[test]
fn test_inject_logsource_fields_registry_eventid12_eventtype() {
    let mk = |event_type: Option<&str>| {
        let mut data = serde_json::Map::new();
        if let Some(et) = event_type {
            data.insert("EventType".into(), Value::String(et.into()));
        }
        serde_json::json!({
            "Event": {
                "System": {
                    "Provider": { "#attributes": { "Name": "Microsoft-Windows-Sysmon" } },
                    "EventID": 12,
                    "Channel": "Microsoft-Windows-Sysmon/Operational"
                },
                "EventData": Value::Object(data)
            }
        })
    };

    // EID 12 is a registry subcategory (registry_add / registry_delete);
    // category stays unset (fail-open) so parent `registry_event` rules and
    // both add/delete subcategory rules remain reachable. EventType does
    // not change the injected (absent) category.
    for event_type in [
        Some("CreateKey"),
        Some("DeleteKey"),
        Some("DeleteValue"),
        None,
    ] {
        let json = mk(event_type);
        let mut event = Event::new(json.clone(), json, Vec::new());
        event.inject_logsource_fields();
        assert!(
            event.event_json.get("category").is_none(),
            "EID 12 registry event must not inject a subcategory"
        );
    }

    // Non-registry events keep their own category
    let json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "Microsoft-Windows-Sysmon" } },
                "EventID": 1,
                "Channel": "Microsoft-Windows-Sysmon/Operational"
            },
            "EventData": { "EventType": "DeleteValue" }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields();
    assert_eq!(
        event.event_json["category"].as_str().unwrap(),
        "process_creation"
    );
}

#[test]
fn test_inject_logsource_fields_provider_fallback() {
    let json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "Microsoft-Windows-Sysmon" } },
                "EventID": 1,
                "Channel": "ForwardedEvents"
            }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields();

    assert_eq!(event.event_json["product"].as_str().unwrap(), "windows");
    // Channel unknown → provider fallback resolves service
    assert_eq!(event.event_json["service"].as_str().unwrap(), "sysmon");
    // Category absent because get_category uses unknown channel
    assert!(event.event_json.get("category").is_none());
}

#[test]
fn test_inject_logsource_fields_ps_module_eventid() {
    // EventID 4103 is module logging → ps_module
    let json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "Microsoft-Windows-PowerShell" } },
                "EventID": 4103,
                "Channel": "Microsoft-Windows-PowerShell/Operational"
            }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields();

    assert_eq!(event.event_json["service"].as_str().unwrap(), "powershell");
    assert_eq!(event.event_json["category"].as_str().unwrap(), "ps_module");
}

#[test]
fn test_inject_logsource_fields_ps_script_eventid() {
    // EventID 4104 is script block logging → ps_script
    let json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "Microsoft-Windows-PowerShell" } },
                "EventID": 4104,
                "Channel": "PowerShellCore/Operational"
            }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields();

    assert_eq!(event.event_json["category"].as_str().unwrap(), "ps_script");
}

#[test]
fn test_inject_logsource_fields_ps_unmapped_eventid_sentinel() {
    // EventID 4100 (console error) is neither ps_module nor ps_script:
    // inject a conflicting sentinel so ps_* rules are pruned.
    let json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "Microsoft-Windows-PowerShell" } },
                "EventID": 4100,
                "Channel": "Microsoft-Windows-PowerShell/Operational"
            }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields();

    assert_eq!(event.event_json["service"].as_str().unwrap(), "powershell");
    assert_eq!(event.event_json["category"].as_str().unwrap(), "ps_other");
}

#[test]
fn test_inject_logsource_fields_ps_classic_script() {
    // Classic channel EventID 800 → ps_classic_script
    let json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "PowerShell" } },
                "EventID": 800,
                "Channel": "Windows PowerShell"
            }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields();

    assert_eq!(
        event.event_json["category"].as_str().unwrap(),
        "ps_classic_script"
    );
}

#[test]
fn test_inject_logsource_fields_ps_classic_unmapped_sentinel() {
    // Classic channel unmapped EventID → sentinel
    let json = serde_json::json!({
        "Event": {
            "System": {
                "Provider": { "#attributes": { "Name": "PowerShell" } },
                "EventID": 401,
                "Channel": "Windows PowerShell"
            }
        }
    });
    let mut event = Event::new(json.clone(), json, Vec::new());
    event.inject_logsource_fields();

    assert_eq!(event.event_json["category"].as_str().unwrap(), "ps_other");
}

#[test]
fn test_parse_winevt_xml_raw_preserves_spaces() {
    let xml = r#"<Event>
            <System>
                <Provider Name="Microsoft-Windows-Sysmon"/>
                <EventID>1</EventID>
                <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
            </System>
            <EventData>
                <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
                <Data Name="CommandLine">cmd /c whoami</Data>
                <Data Name="User">DOMAIN\\user</Data>
            </EventData>
        </Event>"#;

    let result = parse_winevt_xml_raw(xml).unwrap();
    let event_data = result["Event"]["EventData"].as_object().unwrap();
    assert_eq!(
        event_data["Image"].as_str().unwrap(),
        "C:\\\\Windows\\\\System32\\\\cmd.exe"
    );
    assert_eq!(event_data["CommandLine"].as_str().unwrap(), "cmd /c whoami");
    assert_eq!(event_data["User"].as_str().unwrap(), "DOMAIN\\\\user");
}

#[test]
fn test_parse_winevt_xml_raw_diverges_from_transformed() {
    let xml = r#"<Event>
            <System>
                <Provider Name="Microsoft-Windows-Sysmon"/>
                <EventID>1</EventID>
                <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
            </System>
            <EventData>
                <Data Name="Command Line">cmd /c whoami</Data>
                <Data Name="Target Image">C:\\Windows\\System32\\calc.exe</Data>
            </EventData>
        </Event>"#;

    let raw = parse_winevt_xml_raw(xml).unwrap();
    let transformed = parse_winevt_xml(xml).unwrap();

    let raw_data = raw["Event"]["EventData"].as_object().unwrap();
    let transformed_data = transformed["Event"]["EventData"].as_object().unwrap();

    assert!(
        raw_data.contains_key("Command Line"),
        "raw should preserve 'Command Line' with space"
    );
    assert!(
        transformed_data.contains_key("CommandLine"),
        "transformed should have 'CommandLine' without space"
    );
    assert!(
        !raw_data.contains_key("CommandLine"),
        "raw should NOT have 'CommandLine'"
    );
    assert!(
        !transformed_data.contains_key("Command Line"),
        "transformed should NOT have 'Command Line'"
    );

    assert!(
        raw_data.contains_key("Target Image"),
        "raw should preserve 'Target Image' with space"
    );
    assert!(
        transformed_data.contains_key("TargetImage"),
        "transformed should have 'TargetImage' without space"
    );
}

#[test]
fn test_event_from_xml_raw_preserved_after_inject() {
    let xml = r#"<Event>
            <System>
                <Provider Name="Microsoft-Windows-Sysmon"/>
                <EventID>1</EventID>
                <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
            </System>
            <EventData>
                <Data Name="Command Line">cmd.exe</Data>
            </EventData>
        </Event>"#;

    let mut event = Event::from_xml(xml).unwrap();

    let raw_before = event.event_json_raw.clone();
    let raw_has_space = raw_before["Event"]["EventData"]["Command Line"]
        .as_str()
        .is_some();
    assert!(
        raw_has_space,
        "event_json_raw should have 'Command Line' before inject"
    );

    event.inject_logsource_fields();

    let raw_after = &event.event_json_raw;
    assert_eq!(
        raw_after["Event"]["EventData"]["Command Line"]
            .as_str()
            .unwrap(),
        "cmd.exe"
    );
    assert!(
        !raw_after["Event"]["EventData"]
            .as_object()
            .unwrap()
            .contains_key("CommandLine"),
        "event_json_raw should NOT have 'CommandLine' after inject"
    );
    assert!(
        raw_after["Event"]["System"]["Provider"]["#attributes"]["Name"]
            .as_str()
            .is_some(),
        "event_json_raw should preserve Provider attributes"
    );

    assert_eq!(
        event.event_json.get("product").map(|v| v.as_str().unwrap()),
        Some("windows")
    );
    assert_eq!(
        event.event_json.get("service").map(|v| v.as_str().unwrap()),
        Some("sysmon")
    );
}

#[test]
fn test_handle_event_data_raw_empty_name() {
    let xml = r#"<Event>
            <System><EventID>1</EventID></System>
            <EventData>
                <Data Name="">empty_name</Data>
                <Data Name="ValidName">valid_value</Data>
            </EventData>
        </Event>"#;

    let result = parse_winevt_xml_raw(xml).unwrap();
    let event_data = result["Event"]["EventData"].as_object().unwrap();
    assert!(
        !event_data.contains_key(""),
        "empty Name attribute should be skipped"
    );
    assert_eq!(event_data["ValidName"].as_str().unwrap(), "valid_value");
}

#[test]
fn test_parse_winevt_xml_raw_unicode() {
    let xml = r#"<Event>
            <System><EventID>1</EventID></System>
            <EventData>
                <Data Name="Message">Hello world: 世界 🌍</Data>
                <Data Name="Command Line">cmd /c echo 你好</Data>
            </EventData>
        </Event>"#;

    let result = parse_winevt_xml_raw(xml).unwrap();
    let event_data = result["Event"]["EventData"].as_object().unwrap();
    assert_eq!(
        event_data["Message"].as_str().unwrap(),
        "Hello world: 世界 🌍"
    );
    assert_eq!(
        event_data["Command Line"].as_str().unwrap(),
        "cmd /c echo 你好"
    );
}

#[test]
fn test_parse_winevt_xml_raw_empty_eventdata() {
    let xml = r#"<Event>
            <System><EventID>1</EventID></System>
            <EventData></EventData>
        </Event>"#;

    let result = parse_winevt_xml_raw(xml).unwrap();
    let event_data = result["Event"]["EventData"].as_object().unwrap();
    assert!(event_data.is_empty());
}

#[test]
fn test_parse_winevt_xml_raw_no_eventdata() {
    let xml = r#"<Event>
            <System><EventID>1</EventID></System>
        </Event>"#;

    let result = parse_winevt_xml_raw(xml).unwrap();
    assert!(
        !result["Event"]
            .as_object()
            .unwrap()
            .contains_key("EventData")
    );
}

#[test]
fn test_parse_winevt_xml_raw_too_large() {
    let large = "A".repeat(MAX_XML_SIZE + 1);
    let xml = format!(
        "<Event><System><EventID>1</EventID></System><Data>{}</Data></Event>",
        large
    );
    let result = parse_winevt_xml_raw(&xml);
    assert!(result.is_err());
    assert!(result.unwrap_err().message.contains("too large"));
}

#[test]
fn test_alert_event_json_raw_populated() {
    let xml = r#"<Event>
            <System>
                <Provider Name="Microsoft-Windows-Sysmon"/>
                <EventID>1</EventID>
                <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
            </System>
            <EventData>
                <Data Name="Command Line">cmd.exe</Data>
            </EventData>
        </Event>"#;

    let event = Event::from_xml(xml).unwrap();
    let alert = Alert {
        rule_id: Uuid::nil(),
        rule_title: "Test Rule".to_string(),
        description: None,
        rule_path: None,
        severity: "medium".to_string(),
        event_json_raw: event.event_json_raw.clone(),
        event_json: event.event_json.clone(),
        event_raw: event.event_raw,
        event_json_raw_all: None,
        contributing: None,
    };

    assert!(
        alert.event_json_raw["Event"]["EventData"]["Command Line"]
            .as_str()
            .is_some()
    );
    assert!(
        alert.event_json["Event"]["EventData"]["CommandLine"]
            .as_str()
            .is_some()
    );
}

#[test]
fn test_parse_winevt_xml_raw_sigmahq_format() {
    let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System>
                <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>
                <EventID>1</EventID>
                <TimeCreated SystemTime="2025-10-25T16:56:16.019794Z"/>
                <Correlation/>
                <Execution ProcessID="3308" ThreadID="4008"/>
                <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
                <EventRecordID>11418519</EventRecordID>
            </System>
            <EventData>
                <Data Name="ProcessId">5112</Data>
                <Data Name="ProcessGuid">{5aa13a44-0130-68fd-4e35-000000004002}</Data>
                <Data Name="Image">C:\\Windows\\System32\\certutil.exe</Data>
                <Data Name="LogonId">0x529ae3</Data>
            </EventData>
        </Event>"#;

    let result = parse_winevt_xml_raw(xml).unwrap();
    let event = result["Event"].as_object().unwrap();

    assert!(
        !result.as_object().unwrap().contains_key("_source"),
        "raw JSON should not carry _source (SigmaHQ format has none)"
    );

    let event_attrs = event["#attributes"].as_object().unwrap();
    assert_eq!(
        event_attrs["xmlns"].as_str().unwrap(),
        "http://schemas.microsoft.com/win/2004/08/events/event"
    );

    let system = event["System"].as_object().unwrap();
    assert_eq!(system["EventID"].as_u64().unwrap(), 1);
    assert_eq!(system["EventRecordID"].as_u64().unwrap(), 11418519);
    assert!(system["Correlation"].is_null());

    let provider_attrs = system["Provider"]["#attributes"].as_object().unwrap();
    assert_eq!(
        provider_attrs["Guid"].as_str().unwrap(),
        "5770385F-C22A-43E0-BF4C-06F5698FFBD9",
        "GUID should be uppercase without braces"
    );

    let execution_attrs = system["Execution"]["#attributes"].as_object().unwrap();
    assert_eq!(execution_attrs["ProcessID"].as_u64().unwrap(), 3308);
    assert_eq!(execution_attrs["ThreadID"].as_u64().unwrap(), 4008);

    let event_data = event["EventData"].as_object().unwrap();
    assert_eq!(event_data["ProcessId"].as_u64().unwrap(), 5112);
    assert_eq!(
        event_data["ProcessGuid"].as_str().unwrap(),
        "5AA13A44-0130-68FD-4E35-000000004002",
        "ProcessGuid should be uppercase without braces"
    );
    assert_eq!(
        event_data["LogonId"].as_str().unwrap(),
        "0x529ae3",
        "hex values stay strings"
    );
    assert_eq!(
        event_data["Image"].as_str().unwrap(),
        "C:\\\\Windows\\\\System32\\\\certutil.exe"
    );
}

#[test]
fn test_parse_winevt_xml_raw_string_guids_and_attrs() {
    let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System>
                <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>
                <EventID>13</EventID>
            </System>
            <EventData Name="SetValue">
                <Data Name="ProcessGuid">{5aa13a44-62e7-68fd-c13e-000000004002}</Data>
                <Data Name="Details">{00000001-0000-0000-0000-0000FEEDACDC}</Data>
            </EventData>
            <UserData>
                <Operation_ClientFailure xmlns="http://manifests.microsoft.com/win/2006/windows/WMI">
                    <Id>{00000000-0000-0000-0000-000000000000}</Id>
                </Operation_ClientFailure>
            </UserData>
        </Event>"#;

    let result = parse_winevt_xml_raw(xml).unwrap();
    let event = result["Event"].as_object().unwrap();

    let event_data = event["EventData"].as_object().unwrap();
    assert_eq!(
        event_data["#attributes"]["Name"].as_str().unwrap(),
        "SetValue",
        "EventData attributes must be preserved"
    );
    assert_eq!(
        event_data["ProcessGuid"].as_str().unwrap(),
        "5AA13A44-62E7-68FD-C13E-000000004002",
        "GUID-typed field: braces stripped + uppercase"
    );
    assert_eq!(
        event_data["Details"].as_str().unwrap(),
        "{00000001-0000-0000-0000-0000FEEDACDC}",
        "string-typed GUID: braces kept verbatim"
    );

    let failure = event["UserData"]["Operation_ClientFailure"]
        .as_object()
        .unwrap();
    assert_eq!(
        failure["#attributes"]["xmlns"].as_str().unwrap(),
        "http://manifests.microsoft.com/win/2006/windows/WMI",
        "own namespace declaration preserved"
    );
    assert_eq!(
        failure["Id"].as_str().unwrap(),
        "{00000000-0000-0000-0000-000000000000}",
        "non-GUID-typed Id kept verbatim"
    );

    let system = event["System"].as_object().unwrap();
    assert!(
        !system.contains_key("#attributes"),
        "inherited namespace must not be re-emitted on children"
    );
}

/// Every channel listed in `SERVICE_CHANNELS` must exist in
/// `CHANNEL_TO_SERVICE` and be mapped to the same service (BWD, AD-2).
#[test]
fn test_service_channels_bwd_consistency() {
    let mut channel_to_service: HashMap<&str, &str> = HashMap::new();
    for (channel, service) in CHANNEL_TO_SERVICE.entries() {
        channel_to_service.insert(*channel, *service);
    }

    let mut failing = Vec::new();
    for (service, channels) in SERVICE_CHANNELS.entries() {
        for channel in *channels {
            match channel_to_service.get(channel) {
                None => failing.push(format!(
                    "service '{}': channel '{}' absent from CHANNEL_TO_SERVICE",
                    service, channel
                )),
                Some(mapped) if mapped != service => failing.push(format!(
                    "service '{}': channel '{}' maps to '{}' in CHANNEL_TO_SERVICE",
                    service, channel, mapped
                )),
                _ => {}
            }
        }
    }
    assert!(failing.is_empty(), "BWD mismatch:\n{}", failing.join("\n"));
}

/// Every channel in `CHANNEL_TO_SERVICE` must be resolvable by
/// `SERVICE_CHANNELS` (a rule subscribed to the service must reach the
/// channel). The allowed FWD asymmetries are the sigmacatch channels
/// (`Linux-Sysmon/Operational`, `sigmacatch/Operational`) whose events are
/// produced in-process, not read back from the event log.
#[test]
fn test_channel_to_service_fwd_resolvable() {
    let mut service_channels: HashMap<&str, Vec<&str>> = HashMap::new();
    for (service, channels) in SERVICE_CHANNELS.entries() {
        service_channels.insert(*service, channels.to_vec());
    }

    let mut failing = Vec::new();
    for (channel, service) in CHANNEL_TO_SERVICE.entries() {
        if *channel == "Linux-Sysmon/Operational" || *channel == "sigmacatch/Operational" {
            continue;
        }
        match service_channels.get(service) {
            None => failing.push(format!(
                "channel '{}' -> service '{}' unknown to SERVICE_CHANNELS",
                channel, service
            )),
            Some(channels) if !channels.contains(channel) => failing.push(format!(
                "channel '{}' -> SERVICE_CHANNELS['{}'] does not list it",
                channel, service
            )),
            _ => {}
        }
    }
    assert!(
        failing.is_empty(),
        "FWD mismatch (only allowed: Linux-Sysmon/Operational, sigmacatch/Operational):\n{}",
        failing.join("\n")
    );
}
