// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info};

use super::RawNotification;
use sigmacatch_core::types::{Event, ProducerError};

/// Apple's first-party Endpoint Security client binary.
const ESLOGGER: &str = "/usr/bin/eslogger";

/// Render the captured stderr for the error returned on an early exit.
fn stderr_detail(lines: &[String]) -> String {
    if lines.is_empty() {
        String::new()
    } else {
        format!("; eslogger stderr: {}", lines.join("; "))
    }
}

/// Drain the child's stderr so entitlement/permission errors can be
/// reported when `eslogger` exits before the capture is stopped.
async fn drain_stderr(stderr: tokio::process::ChildStderr) -> Vec<String> {
    let mut lines = BufReader::new(stderr).lines();
    let mut captured = Vec::new();
    while let Ok(Some(line)) = lines.next_line().await {
        debug!("eslogger: {line}");
        captured.push(line);
    }
    captured
}

/// Parse one `eslogger` NDJSON line into a sigmacatch [`Event`].
fn parse_line(line: &str) -> Option<Event> {
    let doc: serde_json::Value = serde_json::from_str(line).ok()?;
    let mut notification = RawNotification::from_eslogger_json(&doc)?;
    notification.fill_user_from_id(super::user_name);
    Some(notification.to_event())
}

/// Spawn `eslogger` for the requested kinds and forward its NDJSON to
/// `tx` until `stop` is set.
pub(super) async fn run(
    kinds: Vec<super::Kind>,
    tx: mpsc::Sender<Event>,
    mut stop: watch::Receiver<bool>,
) -> Result<(), ProducerError> {
    let event_names: Vec<String> = kinds
        .iter()
        .filter_map(|k| k.eslogger_name().map(str::to_string))
        .collect();
    if event_names.is_empty() {
        return Err(ProducerError::Message(
            "no Endpoint Security event kind maps to an eslogger subscription".to_string(),
        ));
    }

    let mut child = Command::new(ESLOGGER)
        .args(&event_names)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| ProducerError::Message(format!("failed to spawn {ESLOGGER}: {e}")))?;

    let stderr = child.stderr.take().expect("stderr is piped");
    let stderr_task = tokio::spawn(drain_stderr(stderr));

    let stdout = child.stdout.take().expect("stdout is piped");
    let mut lines = BufReader::new(stdout).lines();

    info!(
        events = event_names.join(","),
        "Endpoint Security eslogger fallback started"
    );

    // An EOF before `stop` means eslogger died. Remember why so a dead
    // source surfaces as a producer error instead of an empty capture.
    let mut early_exit = None;
    while !*stop.borrow() {
        tokio::select! {
            _ = stop.changed() => break,
            line = lines.next_line() => {
                match line {
                    Ok(Some(line)) => {
                        if let Some(event) = parse_line(&line)
                            && tx.send(event).await.is_err()
                        {
                            break; // receiver dropped
                        }
                    }
                    Ok(None) => {
                        early_exit = Some("eslogger closed its stdout before the capture was stopped".to_string());
                        break;
                    }
                    Err(e) => {
                        early_exit = Some(format!("eslogger stdout read error: {e}"));
                        break;
                    }
                }
            }
        }
    }

    let _ = child.start_kill();
    let status = child.wait().await;
    let stderr_lines = stderr_task.await.unwrap_or_default();

    if let Some(reason) = early_exit {
        let status = status
            .map(|status| status.to_string())
            .unwrap_or_else(|e| format!("unknown ({e})"));
        return Err(ProducerError::Message(format!(
            "{reason} (status: {status}){}",
            stderr_detail(&stderr_lines)
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::stderr_detail;

    #[test]
    fn stderr_detail_reports_captured_lines() {
        assert_eq!(stderr_detail(&[]), "");
        assert_eq!(
            stderr_detail(&["bad event".to_string(), "second line".to_string()]),
            "; eslogger stderr: bad event; second line"
        );
    }
}
