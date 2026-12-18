// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! MITRE ATT&CK technique extraction from a rule's `attack.*` tags.

use rsigma_parser::SigmaRule;

/// True when `rest` (the part after `attack.`) is a technique ID: `t`
/// followed by a digit (`t1055`, `t1055.001`).
fn is_technique_id(rest: &str) -> bool {
    rest.strip_prefix('t')
        .and_then(|r| r.as_bytes().first().copied())
        .is_some_and(|b| b.is_ascii_digit())
}

/// True when `rest` (the part after `attack.`) is a non-technique ATT&CK
/// identifier: `g*` (group), `s*` (software), `ds*` (data source), `m*`
/// (mitigation), `a*` (asset), or a bare numeric legacy ID. Each namespace is
/// a prefix followed by a digit, so tactics such as `stealth` stay groups.
fn is_non_technique_id(rest: &str) -> bool {
    let bytes = rest.as_bytes();
    match bytes.first() {
        Some(b'g' | b's' | b'm' | b'a') => bytes.get(1).is_some_and(u8::is_ascii_digit),
        Some(b'd') => rest
            .strip_prefix("ds")
            .and_then(|r| r.as_bytes().first().copied())
            .is_some_and(|b| b.is_ascii_digit()),
        Some(b'0'..=b'9') => true,
        _ => false,
    }
}

/// Extension trait providing ATT&CK technique extraction for Sigma rules.
pub trait SigmaRuleExt {
    /// Extract MITRE ATT&CK technique IDs from a rule's tags.
    ///
    /// Returns technique tags (e.g. "t1071.004") first, then tactical group
    /// tags (e.g. "command-and-control"), with the "attack." prefix stripped.
    /// Non-technique ATT&CK identifiers (`g*`, `s*`, `ds*`, `m*`, `a*`) and
    /// other tag namespaces (`d3fend`, `tlp`, …) are skipped.
    fn attack_techniques(&self) -> Vec<String>;
}

impl SigmaRuleExt for SigmaRule {
    fn attack_techniques(&self) -> Vec<String> {
        let mut techniques: Vec<String> = Vec::new();
        let mut groups: Vec<String> = Vec::new();
        for tag in &self.tags {
            let Some(rest) = tag.strip_prefix("attack.") else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            if is_technique_id(rest) {
                techniques.push(rest.to_string());
            } else if !is_non_technique_id(rest) {
                // tactical group tag (e.g. "command-and-control")
                groups.push(rest.to_string());
            }
        }
        techniques.extend(groups);
        techniques
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsigma_parser::{SigmaCollection, parse_sigma_yaml};

    const RULE: &str = r#"title: Test Rule
id: 11111111-1111-1111-1111-111111111111
status: stable
logsource:
  product: windows
  service: sysmon
  category: process_creation
detection:
  selection:
    EventID: 1
  condition: selection
"#;

    fn rule_with_tags(tags: &[&str]) -> SigmaRule {
        let mut content = RULE.to_string();
        if !tags.is_empty() {
            content.push_str("tags:\n");
            for tag in tags {
                content.push_str(&format!("  - {tag}\n"));
            }
        }
        let parsed: SigmaCollection = parse_sigma_yaml(&content).unwrap();
        parsed.rules.into_iter().next().unwrap()
    }

    #[test]
    fn test_attack_techniques_ordering() {
        let rule = rule_with_tags(&[
            "attack.execution",
            "attack.t1055.001",
            "attack.command-and-control",
            "attack.t1055",
        ]);
        let techs = rule.attack_techniques();
        assert_eq!(
            techs,
            vec!["t1055.001", "t1055", "execution", "command-and-control"]
        );
    }

    #[test]
    fn test_attack_techniques_skips_non_technique_ids() {
        let rule = rule_with_tags(&[
            "attack.execution",
            "attack.t1071.004",
            "attack.g0046",
            "attack.s0444",
            "attack.t1071",
        ]);
        let techs = rule.attack_techniques();
        assert_eq!(techs, vec!["t1071.004", "t1071", "execution"]);
    }

    #[test]
    fn test_attack_techniques_only_non_attack_tags() {
        let rule = rule_with_tags(&["tlp.clear", "cve.2021-44228"]);
        assert!(rule.attack_techniques().is_empty());
    }

    #[test]
    fn test_attack_techniques_sub_technique_then_group() {
        let rule = rule_with_tags(&["attack.t1055", "attack.t1055.001", "attack.discovery"]);
        let techs = rule.attack_techniques();
        assert_eq!(techs, vec!["t1055", "t1055.001", "discovery"]);
    }

    #[test]
    fn test_attack_techniques_skips_v210_identifier_namespaces() {
        let rule = rule_with_tags(&[
            "attack.credential-access",
            "attack.t1003.003",
            "attack.ds0005",
            "attack.m1047",
            "attack.a0001",
            "attack.g0046",
            "attack.s0444",
        ]);
        let techs = rule.attack_techniques();
        assert_eq!(techs, vec!["t1003.003", "credential-access"]);
    }

    #[test]
    fn test_attack_techniques_keeps_stealth_and_ignores_other_namespaces() {
        let rule = rule_with_tags(&[
            "d3fend.d3f-abc",
            "attack.stealth",
            "attack.t1055",
            "tlp.clear",
        ]);
        let techs = rule.attack_techniques();
        assert_eq!(techs, vec!["t1055", "stealth"]);
    }
}
