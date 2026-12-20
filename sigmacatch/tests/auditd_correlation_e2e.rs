// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! End-to-end: complete auditd events (every record of an audit event id) →
//! collector parse → detection + correlation → regression writer. The
//! correlation sample must keep every line of each contributing audit event,
//! not only the matched `EXECVE` record.

#![cfg(all(target_os = "linux", feature = "auditd"))]

use sigmacatch::orchestrators::auditd;
use sigmacatch::regression::{DataFormat, SigmahqRegression};
use sigmacatch::rule::{CorrelationLoadConfig, SigmahqRules};
use sigmacatch::types::Event;
use sigmacatch_detection::{CorrelationOptions, DetectionEngine};

const RULE: &str = r#"title: Correlation - SSH Command Argument Average (Value Avg)
id: 6ea9b971-c8ee-43e8-b670-ae844ef478a6
status: experimental
correlation:
    type: value_avg
    rules:
        - ssh_exec_echo_avg
    group-by:
        - service
    timespan: 5m
    condition:
        field: argc
        gte: 3
level: low
---
title: SSH Session Echo Average Probe
name: ssh_exec_echo_avg
id: d81dd219-ec60-4d26-ae0c-8a706482e128
logsource:
    product: linux
    service: auditd
detection:
    selection_a1:
        type: EXECVE
        a0: '/bin/echo'
        a1: 'mr_avg_probe'
    selection_a3:
        type: EXECVE
        a0: '/bin/echo'
        a3: 'mr_avg_probe'
    condition: 1 of selection_*
"#;

/// One complete audit event for `/bin/echo <args>`, as auditd writes it.
fn audit_event(stamp: &str, args: &[&str]) -> Vec<u8> {
    let argv: Vec<String> = std::iter::once("/bin/echo")
        .chain(args.iter().copied())
        .enumerate()
        .map(|(i, a)| format!("a{i}=\"{a}\""))
        .collect();
    format!(
        "type=SYSCALL msg=audit({stamp}): arch=c000003e syscall=59 success=yes exit=0 a0=55d0 \
         a1=55d1 a2=55d2 a3=0 items=2 ppid=3200 pid=3201 auid=1000 uid=1000 gid=1000 euid=1000 \
         suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=(none) ses=5 comm=\"echo\" \
         exe=\"/usr/bin/echo\" key=\"exec\"\n\
         type=EXECVE msg=audit({stamp}): argc={} {}\n\
         type=CWD msg=audit({stamp}): cwd=\"/home/frack113\"\n\
         type=PATH msg=audit({stamp}): item=0 name=\"/bin/echo\" inode=1 dev=fd:00 \
         mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL\n\
         type=PATH msg=audit({stamp}): item=1 name=\"/lib64/ld-linux-x86-64.so.2\" inode=2 \
         dev=fd:00 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL\n\
         type=PROCTITLE msg=audit({stamp}): proctitle=2F62696E2F6563686F\n",
        argv.len(),
        argv.join(" ")
    )
    .into_bytes()
}

/// Events the collector emits for one audit event: one per record, each
/// carrying every line of the event (`AuditdHandler::flush_group`).
fn collector_events(lines: &[u8]) -> Vec<Event> {
    lines
        .split_inclusive(|b| *b == b'\n')
        .map(|line| {
            let record = auditd::parse_line(line).expect("audit line parses");
            auditd::record_to_event(lines, &record)
        })
        .collect()
}

#[test]
fn correlation_sample_keeps_every_record_of_each_audit_event() {
    let dir = tempfile::tempdir().unwrap();
    let sigma = dir.path().join("sigma");
    let rules_dir = sigma.join("rules").join("linux").join("auditd");
    std::fs::create_dir_all(&rules_dir).unwrap();
    std::fs::write(rules_dir.join("mr_ssh_exec_argc_value_avg.yml"), RULE).unwrap();

    let rules = SigmahqRules::new_from_path_with_correlations(
        &sigma,
        CorrelationLoadConfig {
            enabled: true,
            max_timespan_secs: 900,
            event_count_max: 100,
        },
    )
    .unwrap();
    let mut engine = DetectionEngine::new_with_correlation_options(
        &rules,
        None,
        &Default::default(),
        &Default::default(),
        CorrelationOptions::default(),
    )
    .unwrap();

    let first = audit_event("1797746411.482:2101", &["mr_avg_probe"]);
    let second = audit_event("1797746412.913:2102", &["x", "y", "mr_avg_probe"]);
    engine.put_events(collector_events(&first));
    engine.put_events(collector_events(&second));
    engine.process_events();
    let correlations: Vec<_> = engine
        .get_alerts()
        .into_iter()
        .filter(|a| a.is_correlation())
        .collect();
    assert_eq!(
        correlations.len(),
        1,
        "value_avg (2 + 4) / 2 = 3 fires once"
    );

    let regression_dir = sigma.join("regression_data");
    let mut regression = SigmahqRegression::new_from_path(&regression_dir).unwrap();
    regression.set_format(DataFormat::Log);
    regression
        .add(&correlations[0])
        .expect("correlation sample written");

    let sample = std::fs::read(
        regression_dir.join("rules/linux/auditd/mr_ssh_exec_argc_value_avg/audit.log"),
    )
    .unwrap();
    assert_eq!(
        sample,
        [first, second].concat(),
        "every record of both audit events, each event once"
    );
}
