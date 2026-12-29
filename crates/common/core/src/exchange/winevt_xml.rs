// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Windows Event Log XML (`<Event>`) to the JSON event shape, normalized and raw.

use roxmltree::Node;
use serde_json::{Map, Value};
use std::fmt;

/// Maximum allowed size for a Winevt XML event (1 MB) — prevents memory
/// exhaustion from malformed or excessively large input.
pub(super) const MAX_XML_SIZE: usize = 1024 * 1024;

/// Convert a decimal string to a JSON number when it parses cleanly.
fn maybe_number(s: &str) -> Option<Value> {
    if let Ok(n) = s.parse::<u64>() {
        return Some(Value::Number(n.into()));
    }
    if let Ok(n) = s.parse::<i64>() {
        return Some(Value::Number(n.into()));
    }
    None
}

/// True when the string has a GUID/UUID shape (`8-4-4-4-12`, hex with hyphens).
///
/// Shape-only check (no RFC 4122 version/variant validation) so that Sysmon
/// `ProcessGuid` values — whose middle groups encode timestamps — pass too.
fn looks_like_guid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            if c != b'-' {
                return false;
            }
        } else if !c.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Normalize a scalar value for the SigmaHQ regression JSON format:
/// decimal strings → JSON numbers, GUIDs → uppercase without braces, else unchanged.
fn normalize_string(s: &str) -> Value {
    let t = s.trim();
    if let Some(n) = maybe_number(t) {
        return n;
    }
    let stripped = t
        .strip_prefix('{')
        .and_then(|inner| inner.strip_suffix('}'))
        .unwrap_or(t);
    if looks_like_guid(stripped) {
        return Value::String(stripped.to_uppercase());
    }
    Value::String(s.to_string())
}

/// EventData fields that the provider manifest types as GUIDs.
///
/// The Windows XML renderer (`EvtRender`) emits these with braces and lowercase
/// (`{5aa13a44-...}`) while SigmaHQ's committed format is uppercase without
/// braces (`5AA13A44-...`). String-typed fields that merely *look* like GUIDs
/// (e.g. registry `Details` CLSIDs, Defender `Detection ID`) keep braces in the
/// committed format, so normalization must be field-aware.
static GUID_TYPED_FIELDS: phf::Set<&'static str> = phf::phf_set! {
    "ProcessGuid",
    "ParentProcessGuid",
    "LogonGuid",
    "SourceProcessGUID",
    "TargetProcessGUID",
    "ImageGuid",
    "PipeGuid",
};

/// Normalize an EventData value: numbers to JSON numbers, GUID-typed fields to
/// uppercase without braces, all other strings verbatim.
fn normalize_eventdata_value(field: &str, value: &str) -> Value {
    let t = value.trim();
    if let Some(n) = maybe_number(t) {
        return n;
    }
    if GUID_TYPED_FIELDS.contains(field) {
        let stripped = t
            .strip_prefix('{')
            .and_then(|inner| inner.strip_suffix('}'))
            .unwrap_or(t);
        if looks_like_guid(stripped) {
            return Value::String(stripped.to_uppercase());
        }
    }
    Value::String(value.to_string())
}

/// Parse a Winevt XML string into nested JSON (raw — preserves original EventData key names).
/// Used for regression data generation where exact fidelity to the source event is required.
pub fn parse_winevt_xml_raw(xml: &str) -> Result<Value, ParseError> {
    let doc = parse_winevt_document(xml)?;
    let event = find_event_node(&doc)?;
    Ok(event_node_to_value_raw(event))
}

/// Parse a Winevt XML string into nested JSON (transformed — EventData keys
/// have their spaces stripped so Sigma field paths resolve).
pub fn parse_winevt_xml(xml: &str) -> Result<Value, ParseError> {
    let doc = parse_winevt_document(xml)?;
    let event = find_event_node(&doc)?;
    Ok(event_node_to_value(event))
}

/// Parse a Winevt XML string once and return both views of the event: the raw
/// JSON (regression fidelity) and the transformed JSON (detection).
///
/// The single `roxmltree` parse is the dominant per-event cost, so building
/// both views from one parsed document halves the parse work on the
/// per-event hot path.
pub fn parse_winevt_xml_both(xml: &str) -> Result<(Value, Value), ParseError> {
    let doc = parse_winevt_document(xml)?;
    let event = find_event_node(&doc)?;
    Ok((event_node_to_value_raw(event), event_node_to_value(event)))
}

/// Size-check and parse a Winevt XML document.
fn parse_winevt_document(xml: &str) -> Result<roxmltree::Document<'_>, ParseError> {
    if xml.len() > MAX_XML_SIZE {
        return Err(ParseError {
            message: format!(
                "XML input too large: {} bytes (max {} bytes)",
                xml.len(),
                MAX_XML_SIZE
            ),
        });
    }

    roxmltree::Document::parse(xml).map_err(|e| ParseError {
        message: format!("XML parse error: {}", e),
    })
}

/// Locate the `<Event>` element of a parsed Winevt document.
fn find_event_node<'a, 'input: 'a>(
    doc: &'a roxmltree::Document<'input>,
) -> Result<roxmltree::Node<'a, 'input>, ParseError> {
    doc.root()
        .descendants()
        .find(|n| n.tag_name().name() == "Event")
        .ok_or_else(|| ParseError {
            message: "no <Event> element found in XML".to_string(),
        })
}

/// Raw view of an `<Event>` node: namespace declarations and attributes on the
/// event element itself, then each child element verbatim.
fn event_node_to_value_raw(event: Node) -> Value {
    let mut event_map = Map::new();

    let mut event_attrs = Map::new();
    for ns in event.namespaces() {
        match ns.name() {
            None => {
                event_attrs.insert("xmlns".into(), Value::String(ns.uri().to_string()));
            }
            Some(prefix) => {
                event_attrs.insert(
                    format!("xmlns:{prefix}"),
                    Value::String(ns.uri().to_string()),
                );
            }
        }
    }
    for a in event.attributes() {
        event_attrs.insert(a.name().to_string(), Value::String(a.value().to_string()));
    }
    if !event_attrs.is_empty() {
        event_map.insert("#attributes".into(), Value::Object(event_attrs));
    }

    for child in event.children() {
        if child.is_element() {
            let name = child.tag_name().name().to_string();
            let value = node_to_value_raw(child, true);
            event_map.insert(name, value);
        }
    }

    Value::Object({
        let mut result = Map::new();
        result.insert("Event".into(), Value::Object(event_map));
        result
    })
}

/// Transformed view of an `<Event>` node: child elements with space-stripped
/// EventData keys, plus the `_source` marker.
fn event_node_to_value(event: Node) -> Value {
    let mut event_map = Map::new();
    for child in event.children() {
        if child.is_element() {
            let name = child.tag_name().name().to_string();
            let value = node_to_value(child, true);
            event_map.insert(name, value);
        }
    }

    let mut result = Map::new();
    result.insert("Event".into(), Value::Object(event_map));
    result.insert("_source".into(), Value::String("winevt".to_string()));

    Value::Object(result)
}

fn node_to_value(node: Node, _is_root: bool) -> Value {
    let tag = node.tag_name().name();

    if tag == "EventData" {
        return handle_event_data(node);
    }

    let child_elements: Vec<Node> = node.children().filter(|c| c.is_element()).collect();
    let text = node
        .text()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());

    let attrs: Vec<_> = node.attributes().filter(|a| a.name() != "xmlns").collect();

    // Classic providers render `<EventID Qualifiers="16384">7045</EventID>`.
    // Sigma rules select on the bare number, so the detection view drops the
    // qualifier (the raw view keeps it for regression data).
    if tag == "EventID"
        && child_elements.is_empty()
        && let Some(n) = text.as_deref().and_then(|t| t.parse::<u64>().ok())
    {
        return Value::Number(n.into());
    }

    if child_elements.is_empty()
        && attrs.is_empty()
        && let Some(t) = text
    {
        if let Ok(n) = t.parse::<u64>() {
            return Value::Number(n.into());
        }
        return Value::String(t);
    }

    if child_elements.is_empty() && !attrs.is_empty() && text.is_none() {
        let mut attr_map = Map::new();
        for a in attrs {
            attr_map.insert(a.name().to_string(), Value::String(a.value().to_string()));
        }
        return Value::Object({
            let mut m = Map::new();
            m.insert("#attributes".into(), Value::Object(attr_map));
            m
        });
    }

    if child_elements.is_empty() && attrs.is_empty() && text.is_none() {
        return Value::Object(Map::new());
    }

    let mut map = Map::new();

    if !attrs.is_empty() {
        let mut attr_map = Map::new();
        for a in attrs {
            attr_map.insert(a.name().to_string(), Value::String(a.value().to_string()));
        }
        map.insert("#attributes".into(), Value::Object(attr_map));
    }

    for child in &child_elements {
        let child_name = child.tag_name().name().to_string();
        let child_value = node_to_value(*child, false);
        map.insert(child_name, child_value);
    }

    if let Some(t) = text
        && !map.contains_key("#text")
    {
        map.insert("#text".into(), Value::String(t));
    }

    Value::Object(map)
}

/// Attributes of an element for the raw format: its own namespace declaration
/// (resolved URI differs from the parent element, e.g. a `<UserData>` child that
/// switches to a provider manifest namespace) plus its regular attributes.
fn collect_element_attrs(node: Node) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    if let Some(uri) = node.tag_name().namespace() {
        let parent_ns = node
            .parent()
            .filter(|p| p.is_element())
            .and_then(|p| p.tag_name().namespace());
        if parent_ns != Some(uri) {
            attrs.push(("xmlns".to_string(), uri.to_string()));
        }
    }
    for a in node.attributes() {
        attrs.push((a.name().to_string(), a.value().to_string()));
    }
    attrs
}

fn node_to_value_raw(node: Node, _is_root: bool) -> Value {
    let tag = node.tag_name().name();

    if tag == "EventData" {
        return handle_event_data_raw(node);
    }

    let child_elements: Vec<Node> = node.children().filter(|c| c.is_element()).collect();
    let text = node
        .text()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());

    let attrs: Vec<(String, String)> = collect_element_attrs(node);

    if child_elements.is_empty()
        && attrs.is_empty()
        && let Some(t) = text
    {
        if let Some(n) = maybe_number(&t) {
            return n;
        }
        return Value::String(t);
    }

    if child_elements.is_empty() && !attrs.is_empty() && text.is_none() {
        let mut attr_map = Map::new();
        for (name, value) in &attrs {
            attr_map.insert(name.clone(), normalize_string(value));
        }
        return Value::Object({
            let mut m = Map::new();
            m.insert("#attributes".into(), Value::Object(attr_map));
            m
        });
    }

    if child_elements.is_empty() && attrs.is_empty() && text.is_none() {
        return Value::Null;
    }

    let mut map = Map::new();

    if !attrs.is_empty() {
        let mut attr_map = Map::new();
        for (name, value) in &attrs {
            attr_map.insert(name.clone(), normalize_string(value));
        }
        map.insert("#attributes".into(), Value::Object(attr_map));
    }

    for child in &child_elements {
        let child_name = child.tag_name().name().to_string();
        let child_value = node_to_value_raw(*child, false);
        map.insert(child_name, child_value);
    }

    if let Some(t) = text
        && !map.contains_key("#text")
    {
        map.insert("#text".into(), Value::String(t));
    }

    Value::Object(map)
}

fn handle_event_data(node: Node) -> Value {
    let mut map = Map::new();
    let mut unnamed_idx: usize = 0;
    for child in node.children() {
        if child.is_element() && child.tag_name().name() == "Data" {
            let name = child.attribute("Name").unwrap_or("").to_string();
            // Verbatim: Winevt/EVTX XML never pretty-prints inside <Data>, so
            // surrounding whitespace is part of the value. Trimming it made
            // `|endswith` match values the regression EVTX does not match.
            let value = child.text().unwrap_or_default().to_string();
            // Classic PowerShell events (EventID 400/600, …) emit <Data>
            // elements *without* a Name attribute. Surface them under positional
            // keys (`Data0`, `Data1`, …) so their content (e.g. the
            // `HostApplication` line inside Event 400) is reachable for
            // `Data|contains` matching. Named <Data> keeps its name (spaces
            // stripped) so paths like `Event.EventData.SourceName` still resolve.
            let key: String = if name.is_empty() {
                let k = format!("Data{unnamed_idx}");
                unnamed_idx += 1;
                k
            } else {
                name.chars().filter(|c| *c != ' ').collect()
            };
            map.insert(key, Value::String(value));
        }
    }
    Value::Object(map)
}

fn handle_event_data_raw(node: Node) -> Value {
    let mut map = Map::new();

    let attrs = collect_element_attrs(node);
    if !attrs.is_empty() {
        let mut attr_map = Map::new();
        for (name, value) in &attrs {
            attr_map.insert(name.clone(), normalize_string(value));
        }
        map.insert("#attributes".into(), Value::Object(attr_map));
    }

    let mut unnamed_idx: usize = 0;
    for child in node.children() {
        if child.is_element() && child.tag_name().name() == "Data" {
            let name = child.attribute("Name").unwrap_or("").to_string();
            // Preserve original key names (with spaces) for regression data.
            // Unnamed <Data> (classic PowerShell) gets a positional key.
            // Values are normalized like the detection view: numeric strings
            // become JSON numbers, GUID-typed fields lose braces and upper-case.
            let value = child.text().unwrap_or_default();
            if !name.is_empty() {
                map.insert(name.to_string(), normalize_eventdata_value(&name, value));
            } else {
                let k = format!("Data{unnamed_idx}");
                unnamed_idx += 1;
                map.insert(k.clone(), normalize_eventdata_value(&k, value));
            }
        }
    }
    Value::Object(map)
}

/// XML parse failure surfaced by the Winevt/sysmon XML readers.
#[derive(Debug, Clone)]
pub struct ParseError {
    /// Human-readable description of what failed to parse.
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ParseError {}
