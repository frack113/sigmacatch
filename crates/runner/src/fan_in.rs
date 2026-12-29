// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Fan-in of several event sources into one producer, shared by the Linux and
//! Windows orchestrators.

use std::collections::HashMap;

use async_trait::async_trait;
use sigmacatch_core::types::{Event, EventProducer, ProducerError, SourceEntry};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

/// Runs several named [`EventProducer`]s concurrently on one channel.
///
/// Every source runs in its own task. A source that fails is logged with its
/// name as soon as it stops, and the others keep running; the fan-in fails
/// only when every source failed (or there was none to start) — a mix of
/// successes and failures returns `Ok`. Dropping or aborting the fan-in aborts
/// every source.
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
        // A `JoinSet` aborts its tasks when dropped, so aborting the fan-in
        // (the runner's final flush does after its stop timeout) cannot leave
        // a source running detached.
        let mut tasks = JoinSet::new();
        let mut names = HashMap::with_capacity(total);
        for (name, collector) in self.0 {
            let tx = tx.clone();
            let stop = stop.clone();
            let task = tasks.spawn(async move { collector.run(tx, stop).await });
            names.insert(task.id(), name);
        }
        // `tx` must not outlive the sources: the channel closes when the last
        // of them returns.
        drop(tx);
        let mut failures = Vec::new();
        while let Some(joined) = tasks.join_next_with_id().await {
            match joined {
                Ok((_, Ok(()))) => {}
                Ok((id, Err(e))) => {
                    let e = ProducerError::Message(format!("{}: {e}", names[&id]));
                    tracing::warn!("collector finished with error: {e}");
                    failures.push(e);
                }
                Err(e) => {
                    let name = names.get(&e.id()).copied().unwrap_or("?");
                    tracing::warn!("collector task {name} panicked");
                    failures.push(ProducerError::Message(format!(
                        "{name}: collector task panicked: {e}"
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

    /// Each child's own source list when it has one (a producer that runs
    /// several named sources), else the child's fan-in label with its counter
    /// handle — `None` when it cannot measure its losses.
    fn sources(&self) -> Vec<SourceEntry> {
        self.0
            .iter()
            .flat_map(|(name, producer)| {
                let own = producer.sources();
                if own.is_empty() {
                    vec![(*name, producer.counters())]
                } else {
                    own
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as JsonValue;
    use std::sync::Arc;

    struct FakeProducer {
        events: usize,
        fail: bool,
        counters: Option<Arc<sigmacatch_core::types::SourceCounters>>,
        sources: Vec<sigmacatch_core::types::SourceEntry>,
    }

    impl FakeProducer {
        fn ok(events: usize) -> Box<Self> {
            Box::new(FakeProducer {
                events,
                fail: false,
                counters: None,
                sources: Vec::new(),
            })
        }

        fn failing() -> Box<Self> {
            Box::new(FakeProducer {
                events: 0,
                fail: true,
                counters: None,
                sources: Vec::new(),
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

        fn counters(&self) -> Option<Arc<sigmacatch_core::types::SourceCounters>> {
            self.counters.clone()
        }

        fn sources(&self) -> Vec<sigmacatch_core::types::SourceEntry> {
            self.sources.clone()
        }
    }

    /// `FanIn::sources` keeps the fan-in label for a plain child (with its
    /// counter handle, `None` when it measures nothing) and flattens a child
    /// that names its own sources (an ETW collector runs two sessions).
    #[test]
    fn fan_in_sources_flatten_named_children_and_keep_labels() {
        let driver = sigmacatch_core::types::SourceCounters::driver();
        let etw = sigmacatch_core::types::SourceCounters::etw();
        let children: Vec<(&'static str, Box<dyn EventProducer>)> = vec![
            (
                "driver",
                Box::new(FakeProducer {
                    events: 0,
                    fail: false,
                    counters: Some(Arc::clone(&driver)),
                    sources: Vec::new(),
                }),
            ),
            (
                "etw",
                Box::new(FakeProducer {
                    events: 0,
                    fail: false,
                    counters: None,
                    sources: vec![("etw-process", None), ("etw-main", Some(Arc::clone(&etw)))],
                }),
            ),
            ("winevt", FakeProducer::ok(0)),
        ];
        let fan_in = FanIn::new(children);
        let sources = fan_in.sources();
        assert_eq!(sources.len(), 4);
        assert_eq!(sources[0].0, "driver");
        assert!(sources[0].1.is_some());
        assert_eq!(sources[1].0, "etw-process");
        assert!(sources[1].1.is_none());
        assert_eq!(sources[2].0, "etw-main");
        assert!(sources[2].1.is_some());
        assert_eq!(sources[3].0, "winevt");
        assert!(sources[3].1.is_none());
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
    async fn fan_in_error_names_the_source() {
        let collectors: Vec<(&'static str, Box<dyn EventProducer>)> =
            vec![("lonely", FakeProducer::failing())];
        let (tx, _rx) = mpsc::channel::<Event>(16);
        let (_stop_tx, stop_rx) = watch::channel(false);

        let error = Box::new(FanIn::new(collectors))
            .run(tx, stop_rx)
            .await
            .unwrap_err();

        assert!(error.to_string().starts_with("lonely: "), "{error}");
    }

    #[tokio::test]
    async fn fan_in_abort_stops_every_source() {
        // Sources that ignore `stop` and only end when their task is aborted:
        // the channel closes only if aborting the fan-in reaches them.
        let collectors: Vec<(&'static str, Box<dyn EventProducer>)> = vec![
            ("a", FakeProducer::ok(usize::MAX)),
            ("b", FakeProducer::ok(usize::MAX)),
        ];
        let (tx, mut rx) = mpsc::channel::<Event>(1);
        let (_stop_tx, stop_rx) = watch::channel(false);

        let runner =
            tokio::spawn(async move { Box::new(FanIn::new(collectors)).run(tx, stop_rx).await });
        rx.recv().await.expect("a source is running");
        runner.abort();
        assert!(runner.await.unwrap_err().is_cancelled());

        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while rx.recv().await.is_some() {}
        })
        .await;
        assert!(closed.is_ok(), "aborted sources must drop their senders");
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
