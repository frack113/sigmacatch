// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Fan-in of several event sources into one producer, shared by the Linux and
//! Windows orchestrators.

use async_trait::async_trait;
use sigmacatch_core::types::{Event, EventProducer, ProducerError};
use tokio::sync::{mpsc, watch};

/// Runs several named [`EventProducer`]s concurrently on one channel.
///
/// Every source runs in its own task. A source that fails is logged with its
/// name and the others keep running; the fan-in fails only when no source is
/// left — every one of them failed, or there was none to start.
pub struct FanIn(Vec<(&'static str, Box<dyn EventProducer>)>);

impl FanIn {
    /// Fan in `sources`, each labelled by the name its errors carry.
    pub fn new(sources: Vec<(&'static str, Box<dyn EventProducer>)>) -> Self {
        Self(sources)
    }
}

#[async_trait]
impl EventProducer for FanIn {
    async fn run(
        self: Box<Self>,
        tx: mpsc::Sender<Event>,
        stop: watch::Receiver<bool>,
    ) -> Result<(), ProducerError> {
        let total = self.0.len();
        if total == 0 {
            return Err(ProducerError::Message(
                "no event source available".to_string(),
            ));
        }
        let mut handles = Vec::with_capacity(total);
        for (name, collector) in self.0 {
            let tx = tx.clone();
            let stop = stop.clone();
            handles.push(tokio::spawn(async move {
                collector
                    .run(tx, stop)
                    .await
                    .map_err(|e| ProducerError::Message(format!("{name}: {e}")))
            }));
        }
        let mut failures = Vec::new();
        for handle in handles {
            match handle.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!("collector finished with error: {e}");
                    failures.push(e);
                }
                Err(e) => {
                    tracing::warn!("collector task panicked");
                    failures.push(ProducerError::Message(format!(
                        "collector task panicked: {e}"
                    )));
                }
            }
        }
        if failures.len() == total {
            tracing::error!("all {total} collector(s) failed — no source active anymore");
            return Err(failures.swap_remove(0));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as JsonValue;

    struct FakeProducer {
        events: usize,
        fail: bool,
    }

    impl FakeProducer {
        fn ok(events: usize) -> Box<Self> {
            Box::new(FakeProducer {
                events,
                fail: false,
            })
        }

        fn failing() -> Box<Self> {
            Box::new(FakeProducer {
                events: 0,
                fail: true,
            })
        }
    }

    #[async_trait]
    impl EventProducer for FakeProducer {
        async fn run(
            self: Box<Self>,
            tx: mpsc::Sender<Event>,
            stop: watch::Receiver<bool>,
        ) -> Result<(), ProducerError> {
            if self.fail {
                return Err(ProducerError::Message("fake source gone".to_string()));
            }
            for _ in 0..self.events {
                if *stop.borrow() {
                    break;
                }
                tx.send(Event::new(JsonValue::Null, JsonValue::Null, Vec::new()))
                    .await
                    .ok();
            }
            Ok(())
        }
    }

    async fn drain(mut rx: mpsc::Receiver<Event>) -> usize {
        let mut received = 0;
        while rx.recv().await.is_some() {
            received += 1;
        }
        received
    }

    #[tokio::test]
    async fn fan_in_fans_in_events() {
        let collectors: Vec<(&'static str, Box<dyn EventProducer>)> =
            vec![("a", FakeProducer::ok(2)), ("b", FakeProducer::ok(3))];
        let (tx, rx) = mpsc::channel::<Event>(16);
        let (_stop_tx, stop_rx) = watch::channel(false);

        Box::new(FanIn::new(collectors))
            .run(tx, stop_rx)
            .await
            .unwrap();

        assert_eq!(drain(rx).await, 5);
    }

    #[tokio::test]
    async fn fan_in_empty_bails() {
        let (tx, _rx) = mpsc::channel::<Event>(16);
        let (_stop_tx, stop_rx) = watch::channel(false);

        let result = Box::new(FanIn::new(Vec::new())).run(tx, stop_rx).await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn fan_in_sibling_isolation() {
        let collectors: Vec<(&'static str, Box<dyn EventProducer>)> = vec![
            ("bad", FakeProducer::failing()),
            ("good", FakeProducer::ok(2)),
        ];
        let (tx, rx) = mpsc::channel::<Event>(16);
        let (_stop_tx, stop_rx) = watch::channel(false);

        Box::new(FanIn::new(collectors))
            .run(tx, stop_rx)
            .await
            .unwrap();

        assert_eq!(drain(rx).await, 2);
    }

    #[tokio::test]
    async fn fan_in_all_failed_is_error() {
        let collectors: Vec<(&'static str, Box<dyn EventProducer>)> = vec![
            ("bad1", FakeProducer::failing()),
            ("bad2", FakeProducer::failing()),
        ];
        let (tx, _rx) = mpsc::channel::<Event>(16);
        let (_stop_tx, stop_rx) = watch::channel(false);

        let result = Box::new(FanIn::new(collectors)).run(tx, stop_rx).await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn fan_in_stops_promptly() {
        let collectors: Vec<(&'static str, Box<dyn EventProducer>)> = vec![
            ("a", FakeProducer::ok(usize::MAX)),
            ("b", FakeProducer::ok(usize::MAX)),
        ];
        let (tx, rx) = mpsc::channel::<Event>(16);
        let (stop_tx, stop_rx) = watch::channel(false);

        let drainer = tokio::spawn(drain(rx));
        let runner =
            tokio::spawn(async move { Box::new(FanIn::new(collectors)).run(tx, stop_rx).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        stop_tx.send(true).unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(5), runner)
            .await
            .expect("multi collector must exit promptly on stop")
            .unwrap()
            .unwrap();
        drainer.await.unwrap();
    }
}
