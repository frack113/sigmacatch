// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Deadline watchdog for grit-lib network operations.
//!
//! grit-lib bounds fetch and push with a cooperative [`CancelToken`] — polled
//! at negotiation rounds, pack-stream rounds and push side-band boundaries —
//! but ships no built-in deadline. [`DeadlineGuard`] fills that gap: it spawns
//! a short-lived thread that cancels the token once the configured timeout
//! elapses, so a slow or hung remote surfaces as a cancellation at the next
//! poll boundary instead of blocking the run forever.
//!
//! Limits inherited from grit-lib's cooperative design (documented in
//! `docs/user/config.md`):
//! - a remote that stalls *inside* a single blocking read is not interrupted
//!   until that read returns — the token is only honoured at poll boundaries;
//! - `Remote::list_refs` takes no cancel token in grit-lib 0.5.x, so ref
//!   discovery is not deadline-bounded.

use crate::{RepoError, Result};
use grit_lib::progress::CancelToken;
use std::sync::mpsc;
use std::time::Duration;

/// Arms a watchdog that cancels a grit-lib [`CancelToken`] at a deadline.
///
/// The guard must stay alive for the whole guarded operation: dropping it
/// disarms the watchdog (the operation finished first). When the deadline wins
/// instead, the token stays cancelled and grit-lib aborts at its next
/// cooperative poll boundary — map the resulting error with
/// [`map_grit_deadline`] so the retry logic sees a transient timeout.
pub(crate) struct DeadlineGuard {
    /// Dropping the sender makes the watchdog's `recv_timeout` return
    /// `Disconnected`, ending the thread without cancelling.
    stopper: Option<mpsc::Sender<()>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl DeadlineGuard {
    /// Arm a watchdog that cancels `token` after `timeout` elapses.
    ///
    /// `token` is cloned for the watchdog; the clone shares the same flag, so
    /// cancelling it is visible everywhere the caller holds a handle.
    pub(crate) fn arm(timeout: Duration, token: CancelToken) -> Result<Self> {
        let (stopper, receiver) = mpsc::channel::<()>();
        let handle = std::thread::Builder::new()
            .name("git-deadline".to_string())
            .spawn(move || {
                match receiver.recv_timeout(timeout) {
                    // Guard dropped (operation finished) or explicit stop: disarm.
                    Err(mpsc::RecvTimeoutError::Disconnected) | Ok(()) => {}
                    // Deadline elapsed: flip the shared flag; grit aborts at its
                    // next cooperative poll boundary.
                    Err(mpsc::RecvTimeoutError::Timeout) => token.cancel(),
                }
            })
            .map_err(|e| {
                RepoError::Io(std::io::Error::new(
                    e.kind(),
                    format!("failed to spawn git deadline watchdog: {e}"),
                ))
            })?;
        Ok(Self {
            stopper: Some(stopper),
            handle: Some(handle),
        })
    }
}

impl Drop for DeadlineGuard {
    fn drop(&mut self) {
        // Disarm first, then reap: the thread observes the disconnect (or has
        // already cancelled and exited) and ends on its own.
        drop(self.stopper.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Map a grit-lib result, translating a deadline cancellation into a
/// "timeout"-bearing [`RepoError`].
///
/// The watchdog owns the only `cancel()` call on the token, so a cancelled
/// operation *is* a timeout. The message carries the literal `timeout`
/// substring that `is_transient_error` keys on, which makes the retry loops
/// re-attempt instead of aborting the run.
pub(crate) fn map_grit_deadline<T, E: std::fmt::Display>(
    result: std::result::Result<T, E>,
    cancel: &CancelToken,
    timeout: Duration,
    operation: &str,
) -> Result<T> {
    match result {
        Ok(value) => Ok(value),
        Err(_) if cancel.is_cancelled() => Err(RepoError::Transport(format!(
            "{operation} timeout after {}s — the remote did not complete within the \
             configured git deadline",
            timeout.as_secs()
        ))),
        Err(e) => Err(RepoError::Grit(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_cancels_the_shared_token_at_the_deadline() {
        let token = CancelToken::new();
        let guard = DeadlineGuard::arm(Duration::from_millis(50), token.clone()).unwrap();
        std::thread::sleep(Duration::from_millis(400));
        assert!(
            token.is_cancelled(),
            "the deadline must flip the shared flag"
        );
        drop(guard);
    }

    #[test]
    fn dropping_the_guard_before_the_deadline_leaves_the_token_uncancelled() {
        let token = CancelToken::new();
        let guard = DeadlineGuard::arm(Duration::from_secs(60), token.clone()).unwrap();
        drop(guard);
        assert!(
            !token.is_cancelled(),
            "a finished operation must not cancel its token"
        );
    }

    #[test]
    fn a_deadline_cancellation_maps_to_a_transient_timeout_error() {
        let token = CancelToken::new();
        token.cancel();
        let err = map_grit_deadline::<(), _>(
            Err(grit_lib::error::Error::Cancelled),
            &token,
            Duration::from_secs(300),
            "git fetch",
        )
        .unwrap_err();
        let msg = err.to_string();
        // `is_transient_error` (lib.rs) keys on this literal substring.
        assert!(
            msg.contains("timeout"),
            "retry logic needs 'timeout': {msg}"
        );
    }

    #[test]
    fn other_errors_pass_through_unchanged() {
        let token = CancelToken::new();
        let err = map_grit_deadline::<(), _>(
            Err("boom".to_string()),
            &token,
            Duration::from_secs(300),
            "git fetch",
        )
        .unwrap_err();
        assert!(matches!(err, RepoError::Grit(m) if m.contains("boom")));
    }
}
