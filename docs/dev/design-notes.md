# Design Notes

The "why" behind the moving parts: graceful shutdown, the skip set, output
layout, collector observability and the memory model.

## Stop file

`config.stop_file` (default `.sigmacatch.stop`) is polled every 500 ms;
when the file exists, collection stops gracefully (drain + flush + commit of the
in-flight cycle) — the signal used to end a continuous (`-r 0`) run without a hard
kill that would lose the cycle's regression data.

## Skip set

**Skip set** = `HashSet<Uuid>` from `SigmahqRegression::get_sigma_id()` (existing info.yml + non-empty data)
∪ `SigmaRepo::pending_regression_rule_ids()` (trees of remote `sigmacatch/*` branches:
unmerged pending PRs — a fresh VM does not re-capture their data), built once at startup.
`--all-rules` disables it. After generation a rule is retired and the engine drops it with
`engine.retire_rules`, which rebuilds from the already-compiled survivors and only falls back to
a full `reload_rules` when a HIR cache is configured. The skip set only requires a data file whose
extension matches the sink format and that is non-empty: a non-empty but structurally broken file
stays in it — `regressiondata-check` is what catches that case, reusing
`DataFormat::cheap_validate` for its structural check.

## Output always in the sigma repo

`<sigma_repo_path>/regression_data/<rule_rel_path>/`
(`info.yml` + data file `.evtx`/`.log`/`.json`; `.json` is optional only for EVTX/log data),
committed to the fork if
`contrib` (local commits otherwise). The rule's repo path is mirrored relative to the
configured `sigma_repo_path` (absolute or relative). The per-rule commit carries only the
data file and `info.yml`: the rule yaml is never touched, because the entry names the rule
by `rules[].id` (SigmaHQ/sigma#6471). The full set format is specified in
[Regression data](../regression_data/index.md).

## Collector observability

The collector excludes non-existent channels once on
`ERROR_EVT_CHANNEL_NOT_FOUND` (a single `error!`). A live channel logs "initial query OK"
only when its initial drain found the channel empty, and "still alive — 0 new events" on each
idle 60 s cycle; a busy channel logs neither. The collector logs a `warn!` when events are
fetched but dropped at render/parse. On Windows the driver is probed once at startup by
`etw_driver::is_available()`: it opens the device, compares the protocol version, and logs the
outcome — `info!` when no kernel sensor is loaded, `warn!` on a protocol mismatch. The probe runs
lazily at build time (after the logger is initialised) and its answer is cached for the run. The
producer repeats the check defensively, but it is only spawned after a `true` answer, so the probe
is where the message comes from. Next to the process session the ETW main session stays optional
and a failure is a `warn!`; in `main_only` mode (driver loaded) it is the whole source, so its
failure is returned: the fan-in logs it and the remaining sources keep running. When every source
has failed, a live run now stops with that error after the final flush instead of idling.
The Linux collectors detect tail-file rotation (inode change) and re-open
the file; the builtin syslog collector excludes lines tagged `sysmon` to avoid double
capture (handled by the dedicated Sysmon-for-Linux collector).

## Memory: `Arc`-shared payloads + single-pass parse

The payload fields of
`Event` and `Alert` (`event_json_raw`, `event_json`, `event_raw`,
`event_json_raw_all`) are `Arc`-shared — cloning an event (per rule match in
the detection engine, per channel hand-off) is a reference-count bump, not a
deep copy of the JSON tree. `parse_winevt_xml_both` parses the Winevt XML once
(raw view for regression + transformed view for detection), and
`Event::from_xml_injected`/`new_injected` inject the logsource fields
(`product`/`service`/`category`) into the detection view **before** the
payload is `Arc`-shared: the per-event path pays for one parse and no deep
clone of the transformed tree. Measured on a constant-volume live stream in
November 2026 (0.12.0 development): −47 % working set on Windows (247→130 MB)
and −19 % RSS on Linux (~204→164 MB). <!-- markdownlint-disable MD033 -->
<iframe src="../media/interactive/event-pipeline.html?embed=1" loading="lazy"
        title="Event pipeline: one parse, shared payload (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1068/512;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*One parse, two views, and a payload shared by reference between the rules.*

## Replay events

`regressiondata-check` and `overlapdata-check` replay samples instead of writing
them back, so their events carry only the detection view:
`Event::from_xml_replay`, `parse_evtx_bytes_replay` and
`parse_auditd_lines_replay` drop `event_json_raw`, `event_raw` and
`event_json_raw_all`. Syslog replay keeps the original line for every event
(`event_raw` — a dateless RFC 3164 line needs it to reconstruct its time) and
nulls `event_json_raw`; an auditd record keeps a minimal `{stamp}` raw view and
drops the group's lines. JSON events are built with
`Event::new_injected(Value::Null, …)`.

A non-correlation sample is replayed through `DetectionEngine::count_matches`,
which evaluates in bounded chunks and counts hits per rule id without building
`Alert`s (no event-payload clone) and without sorting the events by time.

`regressiondata-check` walks `regression_data` once, reads and parses each
`info.yml` once — `load_candidates` keeps the raw text the layout check reads —
and validates and parses a JSON sample in one pass (`parse_json_sample`). Only
the rules the entries name (`SigmahqRules::subset`, plus the base rules of
referenced correlations) are compiled; the full tree is parsed once in parallel
batches merged in walk order, for reference validation. When a HIR cache is
configured, rule files are hashed at load time (`SourceDigests::Load`) from the
same bytes that were parsed and `fingerprint()` hashes those digests, so the
cache key always describes the compiled content; without a cache the hashing is
skipped (`SourceDigests::Skip`).
