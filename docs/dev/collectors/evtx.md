# One-shot EVTX input

The `evtx` input (`sigmacatch-input-evtx`, feature `evtx`) is a `CollectorKind`
with `live_capture() = false`: it runs through the same shared `run_with_cli`
pipeline as the continuous collectors, in one-shot mode — enumerate `.evtx`
files, parse each event (`sigmacatch-core`'s `evtx_reader`) and feed the
`DetectionEngine`. The crate depends only on `sigmacatch-core` and `walkdir`:
writing `DataFormat::Evtx` regression data (always via the pure-Rust EVTX
writer, never `EvtExportLog`) and committing/pushing belong to the shared runner
through the `sigmacatch-output-regression` and `sigmacatch-repo` sinks.

Because `EventProducer::run()` returns when all files are exhausted, the
process self-terminates. It has no `channels()` and no stop-file poller, but it
keeps the shared 30-second generation cycle (and `--max-runs` bounds it). Its `EventRecordID` field is stripped from the detection view (Event 4688 requires
absence to trigger the imaging rule); the raw view keeps it. Because it is pure
Rust it also builds and runs on Linux.

The user-facing semantics (flags, commit/push, dry-run) are in
[CLI — `--evtx`](../../user/cli.md#-evtx-one-shot-evtx-input-single-run).
