# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- eBPF: a write made through a descriptor received from `dup2`, `dup3` or `fcntl(F_DUPFD*)` — the shape a shell redirection hands the file to a command (`echo x > file`, `dd of=file`, `exec 3>file; echo x >&3`) — is reported as a file-change event with the file's path. The probe kept the open path under the descriptor `open` returned; the shell copied it to the standard output and closed the original, so the write went through a descriptor with no kept path and no `/proc` link left when the event was read. The kept path now follows the copy at the exit of `dup2`/`dup3`/`fcntl(F_DUPFD*)`, and the event renderer resolves a relative kept path against the working directory it kept from the live process when the writer has already exited. (#341)

## [0.13.0] - 2027-01-01

### Added

- Detection: a product-less generic `category: network` rule that omits the `service` now covers both taxonomy services instead of staying out of scope. It compiles as two variants under the same rule id — one with `service: connection` for Sysmon EID 3 `network_connection`, one with `service: dns` for EID 22 `dns_query` — because a compiled rule carries one concrete category and logsource pruning matches it exactly; the generic-network pipeline routes and maps each variant, the correlation engine adds both variants of a base rule, and `explain_rule` picks the variant that matches. A rule naming any other service is still counted in `LoadStats::network_rules_out_of_scope` and warned. The HIR cache tag moves to `sigmacatch-hir-cache-v5`. (#257)
- `regressiondata-check` and `overlapdata-check`: replay macOS Endpoint Security JSON samples. A sample whose declared provider (or top-level `Provider`) is `sigmacatch-endpoint-security`, or that already carries `product: macos`, is replayed as `product: macos` with the Sigma `category` of its `EventType` (`exec` → `process_creation`, `create`/`open`/`write`/`unlink` → `file_event`, `rename` → `file_rename`, `kextload` → `driver_load`), rebuilt the way the live collector injects it; the mapping is shared with the macOS collector as `sigmacatch_core::exchange::macos_category`. The `tests/sigma-rules` corpus gains two macOS entries (a single-event `json` sample and a three-event `ndjson` event_count correlation), so CI and the release smoke count 27 entries. (#260)

### Changed

- `list-rules --coverage` counts committed local regression data in every sample format (`.evtx`, `.log`, `.raw`, `.json`/NDJSON), resolved through `test_cases[].path`, instead of `.evtx` only, so a Linux, eBPF or macOS machine no longer reports covered rules as uncovered; the missing-entry audit stays `list-rules --coverage` (`coverage.rules_without_data`). (#261)
- Release cycle: the workspace version is 0.13.0, tagged `v0.13.0`; the `regression-check` and `overlap-check` action defaults move to `v0.13.0` with this release.
- CI: the macOS, Windows, MSRV and stable coverage jobs use a `rust-cache` `shared-key` like the Linux job instead of hashing `Cargo.lock` into the key, so a manifest or lockfile edit restores the previous cache and Cargo rebuilds only the changed crates instead of running cold; the macOS clippy step runs once on arm64; the release workflow builds each Linux and Windows flavour in its own job so the uncached builds run in parallel. (#269)

### Fixed

- Linux file collectors (auditd, builtin syslog, Sysmon tail) no longer lose lines in the shared tail driver. A poll read one 8 KiB buffer per 100 ms tick (about 80 KB/s per file) and a backlog grew without bound until the next rotation discarded it: a poll now reads up to 1 MiB and reads on at once while that budget is spent, so a burst is read at parsing speed and stop stays honoured within one poll. A rotation (new inode at the path) dropped every line appended to the old file since the previous poll: the unread tail of the replaced file is now drained first, within the same budget and before the new file, so lines keep their order and `on_rotate` fires between the two. A `copytruncate` rotation (same inode, truncated in place) went unnoticed and the tail idled until the file outgrew its old offset, resuming mid-line: a file shorter than the read offset now restarts the read at offset 0. The audit event still grouped when the file is replaced is flushed before the grouping state is dropped, where it was lost — one audit event per rotation under load, as measured on the AlmaLinux 10 test VM. An unterminated line is bounded to 1 MiB; a longer one is dropped up to its newline with a warning. (#312)
- CLI: an argument that is not valid UTF-8 (a file name with such bytes) made the binary panic before any parsing; it is now accepted as the value of `--evtx` and `--hir-cache` and rejected with an error line and exit 1 anywhere else, including as a `check-filter`/`list-rules` argument. A flag that takes a value (`--author`, `--branch`, `--evtx`, `--hir-cache`, `--inputs`, `-r`) given twice silently kept the last value; it is now rejected with the reason. An empty `git.author` — `author: ""` in `config.yaml` or `--author ""` — passed validation and the commits were made without an author name; it is now refused with the message that asks for a GitHub username, unless the run is offline. (#313)
- Security: the first run appended a `Host *` block to the user's `~/.ssh/config`, turning host-key checking off for every SSH connection of the user and offering `git.ssh_key_path` to every host, and took the block for present as soon as the file held its two lines anywhere. Sigmacatch now writes one delimited block for the hosts of `sigma_repo_url` and `fork_repo_url` only (GitHub by default), rewrites nothing outside it, and leaves a setting of the user's that already decides host-key checking for one of these hosts in place with a warning. Host-key checking is still turned off for these hosts, which the configuration page now states. A `Host *` block left by an earlier version is reported and left alone. (#319)
- Parsers: an auditd line whose event id is not a wall-clock time (before 2000-01-01, or from 2100-01-01 on) is dropped like an unparsable line. The audit parser multiplies the id's seconds by 1000 unchecked, so an oversized id — `msg=audit(18446744073709551615.0:1)` — panicked under overflow checks, ending the auditd tail thread, and wrapped to a wrong event time elsewhere; the id is now checked before the parser runs, and the line is a seed of the `audit_reader` fuzz corpus. The one-shot EVTX input no longer loses a whole file for one damaged record: a record that cannot be decoded, or whose XML violates the event schema, is skipped and counted with a warning, and the file fails only when none of its records can be read. (#320)
- The one-shot EVTX input decoded a whole file into memory before sending its first event, with no size bound. It now reads the file in steps of 2048 records on a blocking thread and sends the events of each step as soon as they are read: memory holds one step whatever the size of the file, and stop is honoured between two events. The record skipping of #320 applies per record, in every step. (#320)
- Coverage and skip set: `list-rules --coverage` and the runner's existing-data skip decided differently whether a regression entry holds usable data. The report counted an entry whatever the sample format and every rule it names, while the runner required every sample to be in the format of its host and counted only the first rule: a rule whose only sample is a `.log` on a Windows host, or an `.evtx` on a Linux host, was reported as covered and still compiled by the runner. One function in `sigmacatch-core` now answers the question for both — every declared sample present, in any format for the report, in the format of the host for the runner — and the runner skips every rule a covered entry names, not only the first. (#307)
- Run loop: a generation task that panicked ended the run with exit status 0, after logging the loss of the pipeline; the run now exits non-zero and the final diagnostics record carries a `failure` string saying why. A live collector that returns normally ended nothing — the loop idled cycle after cycle on the channel the caller keeps open; the run now ends when it does. The `0 rules loaded` error blamed the filters in every case; it now names the real cause — the rules already having regression data, the filters, both, or an empty rule tree. (#321)
- Event Log channels: a channel query (`EvtQuery`) that failed once was never issued again, and the channel delivered nothing more for the rest of the run, with one warning line at most; since the idle re-read of #276 a fresh query runs after every idle cycle, so a transient failure was likely to hit this path. The XPath of a query is now recorded only once the query succeeds, so the next cycle issues it again. The XML of an event is also converted to text once per event, not twice, on the path of every Event Log event. (#304)
- Run loop: the result of a cycle's upload was discarded, so regression data whose commit or push failed in a cycle was never sent again, and a run could end well with data it had never sent. A failed upload now logs the failure and keeps its batches: they are sent again with the next upload, then by the final flush, and a run that still has unsent data ends with an error naming its rules. The files stay on disk. (#315)
- Detection: with a global filter document in the rule set, a service-less generic `category: network` rule stayed unexpanded on every collection load, so it matched no Sysmon EID 3 or EID 22 event while the same base rule matched through the correlation engine. The accepted rules now reach the filtered load with their routed variants, on the strict, the lenient and the reload paths. With filters, one base rule that fails to compile no longer costs every correlation: it is reported and skipped, and the other correlations load. The placeholder policy runs once per rule on these paths, and HIR is retained only when the HIR cache will be written. (#306)
- Event time: the local UTC offset that reconstructs a dateless RFC3164 syslog line was resolved once at start-up and kept for the whole run, so a continuous run (`-r 0`) that crossed a daylight-saving change read every such line afterwards with the offset in force at start-up — one hour off against the sources that carry an absolute time (auditd, the event log). The offset is now the one in force at the reference instant of each line; the system lookup is memoised per UTC hour, never across a clock change, and a lookup that fails is no longer remembered as UTC for the rest of the run. The reason given for the start-up read — that the offset is only readable from a single-threaded process — does not hold for the `time` crate in use (0.3.55). (#314)
- eBPF input: an `ftruncate` whose path the probe kept from the open of the descriptor now names the right file when that path is relative. For `openat(dfd, "passwd", O_RDWR)` followed by `ftruncate`, the truncate event (EID 506) resolved `TargetFilename` against the working directory: the builder passed a fixed working-directory value instead of the directory descriptor the record carries. The probe also writes `AT_FDCWD` into the descriptor field of every truncate record it does not fill — the zero of a `truncate(path)` record is a valid descriptor number — and the builder never reads the field of a `truncate`, which takes no descriptor, so a path given to `truncate` is not resolved against descriptor 0. (#305)
- eBPF input: a write whose path the probe kept from the open of the descriptor is a file change (EID 2) only when the file is a regular file, like any other write. The kept path was used first and without a check, so `cmd > /dev/null`, a redirect to `/dev/stderr` and a write to a FIFO produced an event, and a descriptor number recycled by `dup2` was reported with the path of the file it used to hold. The link of the descriptor now decides while the process holds it open, which also restores the absolute paths read from `/proc`; the kept path is used only once the descriptor is closed or the process has exited, and only when it names an existing regular file — a relative path whose directory can no longer be read is not resolved against another directory. In the probe, the staged open is copied before it is removed, as its safety comment already claimed; a failed open no longer leaves its staged entry behind; and the exit of a process removes the kept paths of its descriptors numbered below 128, which stayed in the table until the table was full and were reported by a later process reusing the process id. (#309)
- Git layer: the checkout of every non-offline start removed every file that was not in the checked-out commit, so a correlation entry — written and checked locally, never in a pull request — was deleted at the next start and the correlation captured again, and any file the user kept untracked under the sigma clone was deleted with it. The checkout now removes only what sigmacatch would otherwise take for committed regression data: a file of the previous commit that the new one no longer has, and an untracked file under `regression_data/` that was not recorded as local. The run records the files of a correlation entry in `.git/sigmacatch-local-files` as soon as the cycle writes them, and the checkout keeps every other untracked file. (#316)
- Git layer: a stop (the stop file or Ctrl+C) requested during an upload of several rules stopped the upload after a rule commit without pushing it, and the run still logged that the branch was pushed and went on as if it were; the rules that were not committed were "deferred to the next cycle", which never came. The upload now ends the way a complete one does: it pushes the commits it made when contribution mode is on, hands the rules it did not commit back to the run, which sends them again with the next upload and the final flush, and a push that fails still rolls the batch back. The "Branch … pushed to origin" line is printed only after a push that succeeded. The next start no longer discards a commit the fork never received: the working branch and the pull's fast-forward compare the local and remote histories first and keep a local branch that holds commits the remote does not have; a branch that diverged is left alone with a warning that names it. (#317)
- Git layer: three defects of one issue. Without contribution mode the local commits of one day were discarded the next: the default working branch was named after the date, so every day a new branch was created from the default branch and the start-up removed the regression data of the previous days from the disk. A run without contribution mode now works on one branch, `sigmacatch/local` unless another branch is configured, and each start merges the default branch into it: the regression data of the previous days stays checked out and in the history, over the current rules. The skip set of pending pull requests was wrong on two points. A rule with a valid sample on one pending branch and a broken one on another was captured again, because the broken entries of all branches were subtracted from the valid ones of all: a rule is now skipped when one pending branch holds usable data for it. An unreadable ref, commit or tree aborted the whole scan, and the run then captured again every rule with data on a pending pull request: an unreadable branch is skipped and named in a warning. Packing the loose objects wrote the pack and its index in place before deleting the loose files, so a power loss could leave a truncated pack with no loose copy; both files are now written to temporary names, flushed and renamed, and the loose objects are removed only once both are in place. The pack is also named after its content instead of the clock's seconds: two packs written within one second shared a name and the second replaced the first, which lost every object of the first. (#322)

## [0.12.0] - 2026-12-29

### Added

- `overlapdata-check`: standalone binary (`crates/tools/overlapdata-check`, package `overlapdata-check`) that reports which corpus rules also match a proposed Sigma rule or its regression data as evidence — rule id, title, level, logsource, coverage, fired selections and matched fields — never a verdict. `--rule` replays the rule's sample against the corpus (candidate rules prefiltered by a `(logsource, field, value)` index) and the rule against the corpus samples; `--rule-id` resolves the rule by id against the corpus; `--all-entries` lists the rules matching every regression entry (`under_test` for the entry's own rule, `match` for the others). Markdown and JSON renderings; the release ships it as a static musl Linux build, and an `overlap-check` composite action wraps it with the same verified release download as `regression-check`. (#252)
- `regressiondata-check`: `--hir-cache <FILE>` persists the compiled rule subset and warm-starts the engine from it when the key matches (the subset's rule file bytes, the embedded pipelines, the placeholder variables and the version); a cold run writes the cache only when every rule compiled, so a warm start can never hide a compile failure. A cold run with the cache compiles serially (rsigma-eval retains HIR on `Engine::add_rules` only) and a warm run keeps its HIR (~67 MB RSS). (#251)

### Changed

- `regressiondata-check`: scales with the regression data instead of the rule corpus (#251). Only the rules the entries name (475 of 3806 on the SigmaHQ tree) plus the base rules of referenced correlations are compiled; rule files are parsed in parallel and merged in walk order; each `info.yml` is walked, read and parsed once (the raw text feeds the layout check); a JSON sample is validated and parsed in one pass; a non-correlation sample is counted through the engine's chunked evaluation on detection-only events, without building `Alert`s and without time-sorting. `SigmahqRules::subset` selects a replay subset (keeping correlation base rules, with its own counts) and, when a HIR cache is configured, `SigmahqRules::fingerprint` keys it from the digest each rule file got at load from the bytes that were parsed. On that tree (4 vCPU, warm OS page cache, no `--hir-cache`): 0.10–0.13 s and ~58 MB, against 0.38–0.41 s and 263 MB.
- `DetectionEngine::new_lenient_with_options` wires the HIR cache into the lenient constructor; `reload_rules` no longer writes a cache blob when a rule failed to compile. The lenient constructors now report unresolved `|expand` placeholder rejections through `skipped_rules` instead of the compile-failure list, so `regressiondata-check` and `overlapdata-check` count them as skips (and `overlapdata-check` errors when the skipped rule is the one under test).
- `overlapdata-check` replays detection-only events through the replay readers and the detection-view-only JSON constructor, like `regressiondata-check`.
- Documentation: the docs tree was audited against the code and reorganised around the reader (User, Regression Data, Dev, Project, with the test VMs gathered under Dev); new Dev pages for the Archify code analysis and a diagnostics synthesis across the test VMs; the roadmap now links a tracking issue for each item, and the 22 Archify viewers were regenerated (19 re-anchored on `70b6edfe`, the three documentation maps redrawn for the new navigation).
- Dependency updates: `cargo update` over the root workspace refreshes 25 packages within their declared ranges — `async-trait` 0.1.92 → 0.1.95, `cc` 1.14.0 → 1.16.0, `flate2` 1.1.11 → 1.2.0, `libc` 0.2.191 → 0.2.192, `linux-audit-parser` 0.3.0 → 0.3.1, `ssh-key` 0.7.0 → 0.7.1, `thiserror` 2.0.21 → 2.0.27, `tokio` 1.54.2 → 1.55.1 (the Windows bindings move from `windows-sys` to `windows-link`), `uuid` 1.29.3 → 1.30.0, plus patch-level bumps (`block-buffer`, `cipher`, `curve25519-dalek`, `proc-macro2`, `rustix`, `siphasher`, `smallvec`, `ssh-encoding`, `syn`, `toml`, `wasm-bindgen`, …). The `sensor/ebpf` and `sensor/windows` lockfiles are refreshed too. CI actions: `taiki-e/install-action` 2.91.1 → 2.91.5 and `actions/upload-pages-artifact` 5.0.0 → 5.0.1, with `actions.lock` regenerated. The workspace version is 0.12.0; the `regression-check` action default remains `v0.11.0`.

### Fixed

- `DataFormat::Log` structural validation rejected a sample whose 64 KiB read prefix ends inside a multi-byte UTF-8 character: the prefix check tested `valid_up_to() == buf.len()`, which never holds on an error, instead of `error_len().is_none()`; a test covers the cut tail and an invalid byte inside the prefix.
- Sparse checkout now writes `sparseCheckoutCone = true` to a pre-existing clone config that already set `sparseCheckout = true` (the guard checked only the first flag), so the clone gains cone mode too.

## [0.11.0] - 2026-12-27

### Added

- `regressiondata-check`: `--full-report` lists every `info.yml` on disk (`VALID`, `SKIP` or its errors) in the console table, where the default lists only failures. Unparsable `info.yml` files now appear as failures and count in `X` instead of vanishing from both `Y` and `X`.
- `regressiondata-check`: reads the pre-6471 `info.yml` key names (`rule_metadata`, `regression_tests_info`) into the current model instead of rejecting the document — the entry is validated as before, one warning line counts them, and a document mixing both key sets is refused. `--rules <DIR>` (repeatable, relative to `--path`) loads only the named rule directories, reproducing the upstream workflow's `--rules-paths` set. `--json` gains a `test_cases` array with the hit count, expected `match_count` and verdict of every replayed (test case, rule) check. (#210, #238)
- `--diagnostics`: writes `logs/diagnostics.jsonl` for the session, one JSON object per line — a `session` header, one `cycle` object per 30-second generation cycle (process cost, events received/processed/dropped, rules matched/retired/active, regression files written, per-source counters) and a `final` object after the final flush. A driver source reports `events_read`/`mapped`/`map_failed`/`ring_overwritten`/`ring_occupancy`, an ETW source the session's `events_lost`/`realtime_buffers_lost`/`buffers_written`, a source that cannot measure its losses `measurable: false`. A source that reports a loss is logged once per source and per run, with or without the flag. (#236, #240)

### Changed

- `regressiondata-check`: the default output is now a failed-`info.yml` table, one `Y/X Pass` line, `::error` annotations and a `$GITHUB_STEP_SUMMARY` summary; exit 0 iff `X > 0` and no `info.yml` failed, 1 otherwise. `--json` gains `total_files` and `valid_files` and drops `ignored`. The workspace version is 0.11.0.
- `regressiondata-check`: an `info.yml` with no `test_cases` is skipped with a warning instead of failing the file, as the upstream runner does. (#210, #238)
- Windows kernel driver: protocol version bumped to 7; a new `IOCTL_GET_STATS` exposes the ring's pushed, overwritten and occupied counters, so driver and collector must be rebuilt together (a mismatched pair logs a warning and the collector runs on ETW alone). (#236, #240)
- Development builds (`cargo test`, `cargo build`) emit line tables only instead of full DWARF, and the two runner tests that wait out the 30 s generation cycle run under paused tokio time. (#239, #241)

### Fixed

- Detection: the correlation raw-alert buffer is bounded per `group-by` group, like rsigma's own ref buffer, instead of per base rule across all groups. A noisy group (Security 4624/4625 by `TargetUserName`) no longer evicts a quiet group's events and their firing is captured instead of refused with a warning. The buckets are released when their correlation is captured. (#207)

### Removed

- `regressiondata-check`: `--github` (its output is now the default) and `--ignore` (invalid entries always fail). The `regression-check` action drops its `ignore` input accordingly and defaults `version` to `v0.11.0`; with an older tag it still gates on the exit code but emits no annotations or step summary.

## [0.10.2] - 2026-12-22

### Added

- Documentation: ten interactive Archify diagrams (system overview, collector contract, Linux sources, macOS backends, ETW sessions, driver protocol, release pipeline, regression lifecycle, validator pipeline, git lifecycle) and a documentation review fixing stale facts, links and page titles. (#232)

### Changed

- The git transport pins `GIT_SSH=ssh` in the explicit environment it hands grit-lib, and default-branch discovery runs through the same repository instead of capturing the process environment: `GIT_SSH` and `GIT_SSH_COMMAND` stay ignored even if grit-lib's defaults change; `core.sshCommand` in the clone's config still wins. The push and clone tests talk to `git://127.0.0.1:1` instead of spawning `ssh` with the user's config. (#223)
- Windows: the kernel driver availability is evaluated once per run, so `CollectorKind::mode()` reports the same sources that are started. (#223)
- `regressiondata-check`: `run` returns the process exit code instead of exiting itself; `main` exits with it. (#223)
- Workspace reorganisation, no change to captures or regression data (#200): every workspace crate lives under `crates/`, keeping its group (`crates/sigmacatch`, `crates/common/*`, `crates/detection`, `crates/runner`, `crates/collector/*`, `crates/persist/*`, `crates/tools/*`); `sensor/` (outside the workspace) and the `regression-check` action stay at the root, and the replayed test corpus `sigma_rules_test/` becomes `tests/sigma-rules/` (#221). `regressiondata-check` is its own package, `sigmacatch-regressiondata-check` (`crates/tools/regressiondata-check`; build it with `-p sigmacatch-regressiondata-check`); a new `sigmacatch-sysmon-format` crate (`crates/common/sysmon-format`) holds the Sysmon field renderings every input shared (RFC 3339 times, hex, community ID, DNS type names); `CollectorKind` moves to `sigmacatch_core::types`, so the `evtx` and `macos` inputs no longer depend on the runner; `sigmacatch-repo` and `sigmacatch-output-evtx` no longer depend on `sigma-regression`; shared third-party versions live in `[workspace.dependencies]`; the binary's library exposes one path per item (`sigmacatch::runner` is the runner crate). The largest files are split by concern and their unit tests moved to `tests.rs` files; the runner's tests share one fake input in `crates/runner/tests/`.
- Three of the longest functions are split into named steps, with no change to their output: rule loading (`SigmahqRules::new_from_path_with_correlations`), correlation capture (`add_correlation`) and the eBPF input's ring buffer loop, whose record decoding is now unit-tested. (#221)
- The argv is parsed once, in `main`: every input reaches the runner through `run_with_cli` (the Windows orchestrator, `--evtx` and macOS called `parse_args` a second time). (#200)
- Windows: the Event Log collector and the process sources (ETW, kernel sensor) merge through the runner's `FanIn`, like the Linux inputs: a source that stops with an error is logged with its name as soon as it stops, while the others keep running; an ETW source that failed to start was not reported before. (#200)
- `FanIn` runs its sources in a `JoinSet`: aborting it at the end of a run (the final flush's stop timeout) also aborts every source, where the Linux sources used to keep running detached. (#200)
- `ensure_ssh_host_config` warns when `GIT_SSH` or `GIT_SSH_COMMAND` is set: sigmacatch opens its repositories with an explicit environment that omits them, so grit-lib never sees them. `core.sshCommand` in the clone's `.git/config` is still honoured. (#200)

### Fixed

- A live run whose collector fails stops with that error after draining and flushing what it had collected: when every source has failed nothing can produce events anymore, so it no longer idles until Ctrl+C and exits 0. (#223)
- Windows Event Log: the collector fails when every channel it was given failed (unknown channels, COM init failure, a panicked task), so the Windows fan-in reports the source as failed instead of returning success. (#223)
- ETW: in `main_only` mode (driver loaded), a main session that cannot start, or whose consumer fails to spawn, now fails the collector instead of leaving network and DNS capture silently missing. Next to the process session the main session stays optional and a failed spawn is logged. (#223)
- The sigma clone's git index matches its HEAD again. Each regression commit left `.git/index` with only that commit's files, and a clone made by sigmacatch had no index at all, so `git status` in the clone listed every other file as deleted (and a manual `git commit` there would have removed them). The index is now rewritten from HEAD's tree after every checkout and every commit; the commits themselves were always complete. (#226)
- auditd: the capture and the `.log` replay build their events with one builder, `sigmacatch_core::audit_reader::EventGrouper`. A replayed record now carries `node=` in its detection fields, like the capture, and the same raw view and audit event lines. The raw view (`event_json_raw`, used by the JSON regression output) of a record whose type repeats in its audit event, such as the second `PATH`, held the fields of the first one; each record now has its own. (#221)
- Release notes are the tag's hand-written section of `docs/changelog.md`; they were a `git-cliff` list of commit subjects. A tag without a changelog section, or with a version that does not match `Cargo.toml`, now fails the release in a first job, before any build runs. (#200)
- `sigmacatch-input-etw-common` declares the `Win32_System_IO` feature of `windows`: a build of the ETW input alone (`--features etw`, without `driver`) failed to compile.

### Removed

- SignPath code signing: the Foundation declined the application ([#212](https://github.com/frack113/sigmacatch/issues/212)) for lack of public visibility. The dormant `sign-windows` release job, its intermediate `unsigned-*` artifact, the `signpath` action pin and the setup steps in the docs are removed; the Windows executables ship unsigned, as before, and the release job hashes, Sigstore-signs and attests them directly. The `VERSIONINFO` version resource stays. (#212)
- The background unshallow after a shallow clone: it ran a checkout on a runtime worker while the capture continued. In contrib mode the full history is now fetched at startup, before the capture begins (the first push retries it if that fetch failed). (#200)
- Dead code: the ETW file and classic kernel-logger session modes (the collector only runs real-time sessions), the SSH-mode plumbing of `sigmacatch-repo`, and public items nothing referenced. (#200)

## [0.10.1] - 2026-12-20

### Added

- `regressiondata-check`: when the Sigma root holds a `config.yaml`, its `placeholders:` block resolves the `|expand` rules on replay, as the collector did at capture; every other key is ignored, a malformed block fails the run. A SigmaHQ clone has none and is unchanged.
- `placeholders:` values can come from a CSV lookup table: `{file: <csv>, column: <header>}`, relative to `config.yaml`, header row, first column by default, RFC 4180 cells. A missing file or column fails the load.
- `sigma_rules_test/`: four `|expand` placeholder rules (Linux auditd `EXECVE` and sshd, Windows Security 4625), with samples captured on the VMs and their values in CSV lookup tables under `lookups/`; CI replays 25 entries.
- `regressiondata-check`: a JSON test case that declares `pipelines` or `filters` is replayed like the upstream JSON test — the raw documents, the rules it names compiled with exactly those pipelines and filters (rsigma), none of the embedded pipelines. A broken field mapping now fails the test instead of being resolved natively. (#193)
- Windows executables carry a `VERSIONINFO` resource (product name and version), embedded by `sigmacatch/build.rs`. (#212)
- Release: a `sign-windows` job Authenticode-signs the Windows executables through SignPath Foundation before they are hashed, Sigstore-signed and attested. It stays off — the unsigned executables pass through — until the repository variable `SIGNPATH_ORGANIZATION_ID` is set. README gains the code signing policy. (#212)

### Fixed

- Rule ids are compared as UUIDs everywhere — matching alerts, rule lookup and removal, `regressiondata-check` and raw JSON replay: a rule whose `id` is written with uppercase letters keeps its rule path and is counted, instead of falling back to the nil UUID or 0 hits. (#219)
- Windows EVTX samples: records overwritten in a full circular channel (`retention: false`, the Security log of a busy host) between the read and the export made `EvtExportLog` succeed with 0 records, then retry for 17 s. The writer now checks the channel's oldest record before exporting and after an export that misses records: when a record is gone, the sample (single event or correlation) is written from the captured XML by the pure-Rust writer, without retries; a mismatching export logs its XPath query. (#208)

### Removed

- Roadmap: anonymous `https://` cloning of SigmaHQ (#211) — sigmacatch stays SSH-only.

## [0.10.0] - 2026-12-20

### Added

- Release: the unsigned kernel driver image ships as `sigmacatch_driver.sys`. The release calls the `Driver` workflow (`workflow_call`, `release: true`), which builds it with the pinned WDK and LLVM and no Actions cache. The project does not sign the driver: users test-sign it, as documented in the driver page's Distribution section. (#190)
- `regressiondata-check`: `--version`/`-V`; `--github` adds one `::error` annotation per failure on its `info.yml` and appends a summary to `$GITHUB_STEP_SUMMARY`; the JSON payload carries `version` and a `file` per failure, and an empty corpus still prints one. The release ships it as a static musl build (no glibc requirement). (#187)
- Action `regression-check` (`frack113/sigmacatch/regression-check`): downloads a release's `regressiondata-check`, verifies it against a pinned `sha256` or its GitHub build provenance (the release now attests every binary with `actions/attest`), with no unverified mode, and runs it with `--github`. CI tests its script against a local release server; a weekly workflow runs it against the latest release. (#187)
- CI: the Windows job runs `cargo test` (workspace, then `winevt,evtx,etw,driver`), the only run of the `#[cfg(windows)]` tests; the Linux job replays the 21 entries of `sigma_rules_test/`, and markdownlint covers its README. (#187)
- `regressiondata-check`: correlation entries are replayed. Every file of `path` is read with its format and merged by `Event::event_time` (fallback reference: the `info.yml` date), only the correlations the entry names are compiled from the rules tree, the clock advances past pending absence deadlines at the end (`last_ts + timespan + rsigma.absence_grace + rsigma.absence_max_lag + 1`), and `match_count` counts correlation firings (not base events). Correlation ids now resolve in `rules[].id` reference validation; mixed-format path lists are rejected; events are ordered by the same time the correlation engine sees (`event_time_or_fallback`), and a correlation entry whose `date` is not `YYYY-MM-DD` fails. (#196)
- Detection: correlation rules loaded with `regression.correlation: true` are evaluated by a separate rsigma `CorrelationEngine` in `sigmacatch-detection` (fed with sigmacatch's own detections via `process_with_detections` and the explicit `Event::event_time` value; `reorder_window` stays 0). Each event gets an internal `u64` sequence id through `IndexedEvent::event_id()`, and a raw-alert buffer bounded per base rule (`correlation_max_timespan`, `event_count_max + 1` alerts) maps rsigma `Refs` back to each correlation's own base-rule `Alert`s. rsigma reports `event_count_max + 1` refs, so a window holding more events than a sample may carry is refused rather than captured truncated, and a firing resets its window (`action_on_match: reset`) so a sample fires once on replay. Live capture advances the correlation clock to the wall clock (60 s lag) after every batch so pending absences fire during quiet periods, and clamps event times more than 60 s ahead of the wall clock; one-shot EVTX input never jumps to the wall clock. `Alert` gains `contributing: Option<Vec<Alert>>` (with `is_correlation()`); base rules referenced by an uncaptured correlation are locked (`is_locked_rule` / `locked_rule_ids`, released by `mark_correlation_captured`), and internal base rules of multi-document correlation files emit no detection alert of their own. `advance_correlation_clock` fires pending absence deadlines. (#196)
- Regression output: a correlation firing writes one data file per Path in its rule directory — EVTX per channel (`Security.evtx`, `Microsoft-Windows-Sysmon%4Operational.evtx`), one `.log` for auditd (`audit.log`) and one `.json` per provider — plus an `info.yml` naming only the correlation rule, `path` as a list and `match_count: 1`. EVTX samples use a multi-record pure-Rust writer, records numbered `1..=n` in sample order, the file header naming the last chunk (or one `EvtExportLog` query on Windows when every event has a live record id: consecutive ids collapse into range terms, at most 20 terms, the export must hold exactly the expected records, and a query over budget or a failed export falls back to the pure-Rust writer); JSON samples with several events are NDJSON. Formats are never mixed (a firing across formats is refused); correlation files are written locally, never added to automatic PR batches, and the runner retires the correlation and unlocks its base rules (an already-written or internal base rule is then retired too). A correlation that keeps failing is blocked after `max_failed_cycles` like a rule (an unreadable existing `info.yml` counts as a failure; an already-complete entry marks the correlation captured). A correlation whose YAML file also holds another document that writes its own entry (a second correlation, or a rule none of the file's correlations references) is written to its own `<file stem>/<correlation id>/` subdirectory. Each Path file is held to the 64 MiB bound, and a failed write removes only the files it wrote — a pre-existing rule directory is kept. (#196)
- `info.yml`: `test_cases[].path` accepts a string or a list. A single path still serializes as a plain string (existing entries are byte-identical); a list (one sample per Path, same `type`, no glob) is the shape for a correlation test. Validation checks every declared path. (#196)
- Event time: `Event::event_time()` in `sigmacatch-core` reads the event's own timestamp on every source (Winevt/EVTX/ETW/Sysmon-Linux `System.TimeCreated`, eBPF/macOS `UtcTime`, auditd `stamp.timestamp`), and `Event::event_time_or_fallback()` reconstructs an RFC3164 syslog line's year and local offset from the host clock (previous year when more than a day ahead — the Dec 31 → Jan 1 rollover), falling back to the reference time (a `Feb 29` line in a non-leap reference year is read in the previous year). The local offset is resolved once at startup, before any thread starts (`event_time::init_local_offset`), because the `time` crate refuses it in a multi-threaded process. Shared by the live runner and `regressiondata-check` so a replayed correlation sees the same event times. (#196)
- Config: new `regression.correlation` (default `false`), `regression.correlation_max_timespan` (default `15m`) and `regression.event_count_max` (default `100`). With `correlation: true`, the rule loader keeps correlation rules instead of dropping them and skips (with a warning and a `LoadStats` counter) deadman correlations, correlations over `correlation_max_timespan`, those needing more than `event_count_max` events, and unsupported absence shapes; base rules of a correlation in the same multi-document YAML are marked internal (no regression entry of their own). A correlation without a valid UUID `id` is skipped. A base rule that already has regression data stays loaded as an internal rule while a correlation references it (instead of taking the correlation down with it), and an internal rule whose correlation is filtered out is dropped. (#196)
- CI: a `MSRV (1.97.1)` job builds and tests the workspace with exactly the declared MSRV (`rust-version = "1.97.1"`) instead of running every job on `stable`, so a dependency or language feature that raises the floor fails CI immediately.
- Rule loading: correlation documents are no longer dropped silently. The loader counts them in the new `LoadStats::correlation_rules_dropped` counter, warns once per correlation with its title and path (plus a summary), reports the count in the `Loaded ...` line, and `--dry-run` prints a warning — the same visibility as parse failures and ignored timeframes.
- Rule loading: global `filter:` documents are no longer dropped silently. The loader counts them in the new `LoadStats::filter_rules_dropped` counter, warns once per filter with its title and path (plus a summary), reports the count in the `Loaded ...` line, and `--dry-run` prints a warning — the same visibility as dropped correlations. Filters are still not applied, so the targeted rules evaluate without their filter conditions. (#197)
- Detection: Sigma v2.1.0's product-less generic `category: network` logsource is routed onto the collected Sysmon-schema network telemetry. Rules with `service: connection` or `service: dns` stay through the product filter on Windows and Linux, and a new priority-5 embedded pipeline adds the Sysmon EventID condition (EID 3 network_connection / EID 22 dns_query), maps the generic fields to their `Event.EventData` paths (`source.ip` → `SourceIp`, `source.port` → `SourcePort`, `destination.ip` → `DestinationIp`, `destination.port` → `DestinationPort`, `network.transport` → `Protocol`, `network.type` → `NetworkType`, `network.community_id` → `CommunityId`, `dns.question.name` → `QueryName`, `dns.question.type` → `QueryType`, `dns.answers.data` → `QueryResults`) and rewrites the logsource to `category: network_connection` / `dns_query` with `service: sysmon` (product stays unset so the rule matches both Windows and Linux events). The Windows channel resolver includes product-less rules, so such a rule pulls in the Sysmon channel, and the HIR cache key hashes the new pipeline (`sigmacatch-hir-cache-v4`). Generic network rules without a routable service remain out of scope: they are counted in the new `LoadStats::network_rules_out_of_scope` counter, warned once per rule (plus a summary), reported in the `Loaded ...` line and in `--dry-run`. Fields with no collected equivalent (`event.duration`, byte/packet counters, `network.state`, `network.history`, DNS ids/flags/answers TTL, …) stay unmapped and never match. Product-scoped `category: network` rules are unaffected. (#198)
- Collectors: network and DNS telemetry enriched for the generic vocabulary. Linux eBPF resolves the socket from the `/proc/<pid>/net` table that holds it, so `Protocol` is `tcp` or `udp` instead of a hard-coded `tcp` (UDP sends also resolve their local source endpoint), and EID 3 events gain `CommunityId` (Community ID v1, `common/core/src/util.rs` `community_id`) and `NetworkType` (`ipv4`/`ipv6`). Windows ETW network events gain `CommunityId` and `NetworkType`; Windows EID 22 adds `QueryType` from the DNS-Client `QueryType`, and Linux eBPF EID 22 parses the question QTYPE into `QueryType` (`dns_type_name`). macOS Endpoint Security exposes no IP network event, so macOS network telemetry stays out of scope without a new input.
- Detection: `|expand` placeholders are resolved from the new `placeholders:` block of `config.yaml` — name without the surrounding `%…%` mapped to a non-empty list, a scalar string, or a comma-separated list (split and trimmed, the common form), custom names accepted, the five standard names (`Administrators`, `JumpServers`, `Workstations`, `Servers`, `DomainControllers`) documented in the config reference. Unconfigured placeholders still reject the rule at load time and are skipped with a warning that now points at `placeholders:` (the engine and `--dry-run` texts replace the old "sigmacatch ships no placeholder variables"). Configured values are hashed into the HIR cache key (`sigmacatch-hir-cache-v3`), so changing them invalidates a warm-start cache instead of reusing stale expansions. (#194)

### Changed

- Release: assets are bare binaries instead of archives — `sigmacatch-linux-sysmon`, `sigmacatch-linux-ebpf`, `regressiondata-check` (Linux only), `sigmacatch-windows-sysmon.exe`, `sigmacatch-windows-etw.exe`, `sigmacatch-macos-arm`, `sigmacatch-macos-x86` and `sigmacatch_driver.sys` — each with a `<file>.sha256` and a Sigstore `<file>.bundle`. The `.tar.gz`/`.zip` archives and the `SHA256SUMS.*` files are gone, and the Windows and macOS releases no longer carry `regressiondata-check`. (#187)

### Fixed

- Detection: classic PowerShell rules (`ps_classic_start`, `ps_classic_provider_start`, `ps_classic_script`) never matched. Their `Data|contains` is mapped by the Windows field pipeline to `Event.EventData.Data`, but the joined text of the unnamed `<Data>` elements was injected at the root `Data` key; it is now written to `Event.EventData.Data` of the detection view, and also for `ps_classic_provider_start` (600). (#196)
- Correlation: each batch is merged by event time before it feeds the correlation engine. The collectors of one batch deliver their sources one after the other (an initial Windows drain reads a whole channel, then the next), so a channel's recent events evicted the correlation window before another channel's older events arrived. (#196)
- `regressiondata-check`: the correlation replay is no longer bounded by the wall clock (rsigma `clamp_future_timestamps` off). A fresh sample captured east of UTC, whose dateless syslog lines are read in UTC, lies ahead of the clock and its events were skipped; the live capture keeps the bound. (#196)
- Event time: auditd `stamp.timestamp` is the `linux-audit-parser` event id timestamp in integer milliseconds, not seconds; `Event::event_time` now divides it by 1000 (a fractional value is still read as seconds). Every auditd event time was 1000× too large, so the live clamp pinned auditd events to the wall clock and auditd correlations could not be replayed. (#196)
- `regressiondata-check`: a `.log` sample made only of RFC3164 syslog lines is replayed with the syslog reader (plain lines, or Sysmon-for-Linux XML bodies) instead of the auditd parser, which read no event from it. The RFC3164 parser and the syslog/Sysmon event builders moved to `sigmacatch-core` (`syslog_reader`) and the syslog and Sysmon-tail collectors use them, so replay and capture build the same events. A syslog line's `info.yml` provider is now its Sigma service (`sshd`, `auth`, …) instead of `auditd`, and the replay restores the `auth`/`cron` fallback service from it (or from a correlation's `auth.log`/`cron.log` file name). (#196)
- Correlation replay reads a dateless RFC3164 line in UTC on every host (`Event::replay_event_time`), and the capture refuses a correlation sample that mixes dateless lines with timed events on a host whose UTC offset is not zero — its replay would depend on the time zone. (#196)
- eBPF: the `sys_enter_init_module` and `sys_exit_init_module` tracepoints are attached again. Legacy `init_module` loads (no fd; `ImageLoaded` is `-`) are captured as EID 6 `driver_load` again alongside `finit_module`. Both probes attach cleanly on the AlmaLinux 10 VM (kernel 6.12.0-211.55.1.el10_2, aya 0.16, 99 tracepoints) and a failed `init_module` syscall exercises both handlers without a crash. (#189)

## [0.9.1] - 2026-12-18

### Added

- Git timeouts are enforced. `git.clone_timeout_secs` bounds the clone fetch
  phase and `git.fetch_timeout_secs` bounds fetch, pull, unshallow and push
  (push reuses the fetch budget — same network path). A watchdog thread
  cancels the grit-lib `CancelToken` when the deadline elapses; grit aborts at
  its next cooperative poll boundary and the cancellation surfaces as a
  transient "timeout" error, so the retry loops re-attempt instead of blocking
  the run on a hung remote. Limits, documented in `docs/user/config.md`:
  grit-lib honours cancellation at cooperative poll boundaries only (a remote
  stalled inside one blocking read is not interrupted until it returns), and
  `Remote::list_refs` (ref discovery) takes no cancel token in grit-lib 0.5.x.

### Changed

- Dependencies: sigmacatch drops its direct `chrono` dependency — every use was mechanical (unix timestamps, RFC 3339 formatting, FILETIME/SYSTEMTIME decoding, local dates) and moves to `time` (already in the graph via grit-lib) or `std::time`. The rendered strings are byte-identical (fixed-precision RFC 3339 with nine or six fractional digits, `YYYY-MM-DD HH:MM:SS.mmm` Sysmon `UtcTime`, `YYYY-MM-DD` regression dates); the ETW and eBPF renderers are pinned by unit tests that run in CI. `chrono` stays in the lockfile because rsigma-eval (0.30 and 0.31) requires it non-optional, so the `RUSTSEC-2026-0543` ignore in `deny.toml` stays until upstream rsigma drops it — the comment now says exactly that. Patch bumps: `tokio` 1.54.1 → 1.54.2, `roxmltree` 0.21.2 → 0.21.3, `tracing-appender` 0.2.5 → 0.2.6, `walkdir` 3.1.0 → 3.1.1. A follow-up lockfile refresh bumps `autocfg` 1.5.1 → 1.5.2, `indexmap` 2.14.2 → 2.15.0, `indoc` 2.0.8 → 2.0.9, `keccak` 0.2.3 → 0.2.4, `mio` 1.2.5 → 1.2.6, `module-lattice` 0.2.6 → 0.2.7, `similar` 3.2.1 → 3.3.0, `ssh-derive`/`ssh-encoding` 0.4.1 → 0.4.2, `tracing` 0.1.44 → 0.1.45, `tracing-attributes` 0.1.31 → 0.1.32, `tracing-core` 0.1.36 → 0.1.37, `tracing-subscriber` 0.3.23 → 0.3.24, `tree-sitter` 0.27.2 → 0.27.3, `tzdb` 0.7.3 → 0.7.4, `tzdb_data` 0.2.6 → 0.2.7 and `zlib-rs` 0.6.9 → 0.6.10; `sensor/windows/Cargo.lock` bumps `rustc-hash` 2.1.4 → 2.1.5 and the `tracing` family. `cargo upgrade` aligns the manifests with the lock: `serde` 1.0.229 → 1.0.230, `serde_json` 1.0.154 → 1.0.157, `sha2` 0.11.2 → 0.11.3, `tracing` 0.1.44 → 0.1.45 and `tracing-subscriber` 0.3.23 → 0.3.24. `cargo upgrade --incompatible` also bumps `rsigma-eval`/`rsigma-parser`/`rsigma-ir` 0.30 → 0.31 (API- and MSRV-compatible for sigmacatch: MSRV stays 1.97.1), `evtx` 0.16.1 → 0.17.0 and `linux-audit-parser` 0.2.8 → 0.3.0; `aya` stays at 0.16.0. The workspace version is 0.9.1.

### Fixed

- ATT&CK tag handling follows the v2.1.0 tags appendix: `attack_techniques()` takes `attack.t*` IDs and bare `attack.<tactic>` tags, and skips the non-technique identifier namespaces `attack.ds*` (data sources), `attack.m*` (mitigations), `attack.a*` (assets), `attack.g*` (groups) and `attack.s*` (software) as well as other namespaces such as `d3fend`. Tactics like `stealth` are no longer dropped by the `s*` prefix check; `attack.ds0005` (one corpus rule) no longer lands in the ART link. `list-rules` uppercases only the leading `t` of technique IDs, leaving tactic tags such as `credential-access` intact.

## [0.9.0] - 2026-12-17

### Added

- `regressiondata-check`: the console output is CI-shaped by default — one `[i/n]` line per `info.yml` entry streamed as entries complete, then a compact summary and the failed-rules list (`--json` stays the machine-readable alternative). The docs gain a worked GitHub Actions example that replaces SigmaHQ's pinned Python toolchain with a single pinned `regressiondata-check` release download.
- `info.yml`: the optional top-level `modified` date is accepted as informational — upstream ships it in some entries (SigmaHQ/sigma#6471) and its runner ignores it; sigmacatch reads and keeps it, never invents it when absent.

### Changed

- Regression data follows SigmaHQ/sigma#6471: `info.yml` now declares the rule(s) it tests under `rules` (by `id`; the carried-over `title` is kept as informational) instead of `rule_metadata`, and its samples under `test_cases` instead of `regression_tests_info`; a document-level `pipelines` list is read as the fallback for test cases that declare none. Pre-6471 keys (`rule_metadata`, `regression_tests_info`) are unknown fields: the document is rejected with an error naming the key and the entry must be rewritten — nothing converts one shape into the other, and the run is read-only, so a rejected file is left byte‑identical. A generated set no longer appends `regression_tests_path:` to the rule file — the rule is left byte-for-byte untouched — so the per-rule commit is the data file plus `info.yml`. A generated entry never overwrites an `info.yml` that names another rule (the format allows one entry to list several, while sigmacatch mirrors one rule per directory).
- `regressiondata-check`: the bidirectional `regression_tests_path` validation is replaced by id-reference validation (`rules[].id` must resolve to a loaded rule), reported as `missing_rule`. The reverse direction — every `test`/`stable` rule named by some `info.yml` — was dropped with it: coverage is a corpus audit, outside the tool's scope of validating the entries that exist. `match_count` is now exact — any divergence fails, including too many hits — and an omitted `match_count` means "at least one hit". Every `test_cases[].path` is resolved from the entry directory upwards (upstream's `get_absolute_path` walk) instead of assuming `<rule_id>.<ext>`, and every (test case, rule) pair is replayed rather than only the first; the document-level `pipelines` fallback and the per-case format resolution are covered by tests. An `info.yml` that fails to parse, or declares no `rules`, is now reported with a warning instead of vanishing from the skip set silently.
- Dependencies: `rsigma-eval` / `rsigma-parser` 0.27 → 0.28 (API-compatible for sigmacatch; upstream MSRV 1.97.1). `anyhow` 1.0.105, `sha2` 0.11.2, `crc32fast` 1.5.6, `libc` 0.2.191; lockfile refreshed (`getrandom` 0.3.4 → 0.4.3, `pest` 2.9.7, `serde_with` 3.25, `sonic-rs` 0.5.12, `zeroize` 0.8.66). Matching verified unchanged against the pre-bump binary on the SigmaHQ regression corpus and on live Windows/Linux captures. (#173)
- Build: the workspace declares `rust-version = "1.97.1"`, opts into `resolver = "3"`, and denies three more clippy lints (`undocumented_unsafe_blocks`, `todo`, `dbg_macro`; the `[workspace.lints]` groups move to `priority = -1`). `sigmacatch-repo` drops its own `rand_core` dev-dependency for `ssh_key::rand_core::OsRng` (ssh-key `getrandom` feature). (#173)
- CI: `sensor/windows` ships its own `Cargo.lock`, and the Driver workflow builds with `--locked`. `deny.toml` drops what left the graph (`RUSTSEC-2021-0153` for `encoding`, `getrandom` 0.3.4 / `r-efi` skips, unmatched `ISC` / `CDLA-Permissive-2.0` allowances and the `ring` clarification) and corrects the chrono note. (#173)
- Dependencies and CI tooling: `rsigma-eval` / `rsigma-parser` 0.28 → 0.30 (API-compatible; 0.29 adds absence/deadman correlations and input hardening, 0.30 late/delayed event tolerance), `evtx` 0.15 → 0.16, `walkdir` 2 → 3, `ssh-key` 0.6 → 0.7 (the `rand_core::OsRng` re-export is gone: test keys now use `getrandom::SysRng` via `rand_core::UnwrapErr`; the dormant rsa ignore is dropped and `RUSTSEC-2026-0620` no longer fires), `windows` 0.62 → 0.101 (`HRESULT::from_win32` replaced by `HRESULT::from(WIN32_ERROR(..))`). The MSRV floor stays 1.97.1 and all three lockfiles were refreshed. Actions: `taiki-e/install-action` 2.90.19, `cosign-installer` 4.1.4, `markdownlint-cli2-action` 25.1.0, `cargo-deny` 0.22.3, `cargo-llvm-cov` 0.9.4, `zensical` 0.1.6; `actions.lock` regenerated. `deny.toml` ratchets the legacy `windows` chain from `iana-time-zone-haiku`. Verified with `cargo test --locked` on the auditd/builtin/sysmon/evtx feature set, `cargo xwin build --release --target x86_64-pc-windows-msvc`, `cargo deny --all-features check`, and the docs gates.
- `regressiondata-check`: the write, CI and coverage flags are removed — `--fix` (renamed `--lint` earlier in this cycle), `--lint`, `--ci`, `--ci-jsonl` and `--ignore-validation`. The run is read-only under every flag: formatting problems are reported as failures to fix in the data, never repaired by the run. The rule-coverage direction (`test`/`stable` rules no entry names) is out of scope: the tool validates the `info.yml` entries that exist, it does not audit which rules lack one. Removed flags exit 2 as unknown arguments, and the `[i/n]` streaming output plus compact summary become the standard console output (they used to be opt-in via `--ci`).

### Fixed

- `regressiondata-check`: `pass_rate` no longer double-counts skipped checks — the denominator is the evaluated checks (`total - skipped`), not `total + skipped`. A skipped check is already counted in `total` (`total == passed + failed_count + skipped`), so the old formula understated the rate whenever one existed.
- Regression: a folded-scalar continuation line in `info.yml` is now recognised by YAML's own key rule — a colon must be followed by a space or end the line. Continuations carrying a colon (a URL inside a wrapped `description:`) used to be reported as an "info.yml key not expected" failure; they are skipped like colon-free continuations.
- Detection: a rule matching on an `|expand` placeholder (`Attributes|contains|expand: '%known_cdcs%'`) is rejected at load time and skipped with a warning naming the rule and its file. It used to reach the engine, where rsigma-eval fills the placeholder from the event at match time — a missing field becomes `""`, `contains ""` matches every value, and `not filter` then hides every hit, so the rule silently never fired. SigmaHQ's `rules-placeholder` bucket and the CVE-2026-54121 ADCS rules are out of the evaluated set (27 of 3804 rules on the current corpus); the embedded pipelines gain a priority-0 `value_placeholders` transformation. (#129)
- Validation: `--dry-run` lists every rule the engine rejects, with its path and reason, and still exits 0; a warm start from the HIR cache replays the policy so the report stays complete on later runs. (#129)

## [0.8.0] - 2026-11-28

### Added

- macOS: Endpoint Security collector (`macos` feature, `MacosEsCollector`) — the sole macOS input. Two backends: the native `endpoint-sec` client, and Apple's first-party `eslogger` (`/usr/bin/eslogger`) as an automatic fallback. On a stock machine with SIP enabled the native client is killed by AMFI (the `com.apple.developer.endpoint-security.client` entitlement is not Apple-signed), so the `eslogger` path is the one that works. Runs with SIP enabled — no kernel extension, no DTrace.
- macOS: the `User` account name is resolved on both backends — from the ES notification's `to_username` / `username` fields, falling back to `getpwuid_r` on `UserId` when the source carries no account name.

### Changed

- CI and releases: macOS is covered by the build, test, lint (clippy) and release workflows on a `macos-15-intel` runner; releases now ship a `sigmacatch-macos-x86_64.tar.gz` archive with its `SHA256SUMS.macos`.
- Security audit: `RUSTSEC-2026-0543` (chrono v0.4.45, unmaintained but required by rsigma-eval v0.26.0) is ignored in `deny.toml`.

### Fixed

- macOS: when `eslogger` exits before the capture is stopped, the backend now reports it as an error carrying the exit status and its stderr (entitlement/permission messages) instead of blocking on the closed stream.

## [0.7.0] - 2026-11-15

### Added

- Windows without Sysmon: the native ETW collector (`etw`, two realtime sessions + live-process facts) and the `sigmacatch` kernel driver (`driver`: process, file, registry rename, image, pipe and thread callbacks + minifilter) emit Sysmon-schema events (EID 1-29 and 500-511 where a source exists) under the `sigmacatch` provider / `sigmacatch/Operational` channel, mapped to `service: sysmon`. The Windows orchestrator runs the Event Log channels next to exactly one process source (driver when loaded, ETW otherwise).
- Windows: image and driver load events carry SHA1/SHA256/MD5/IMPHASH hashes, PE version fields and Authenticode status (embedded signature and security catalogs).
- Docs: new pages for Windows without Sysmon (ETW, kernel driver, driver events, Sysmon coverage, measurements, dev VM), one page per input family under `dev/collectors/`, and separate pages for the `regressiondata-check` validator and the diagnostic subcommands.
- eBPF input: `execveat` is now captured for process creation (EID 1) alongside `execve`.
- eBPF input: fork/clone lineage is tracked so parent process resolution has a lineage fallback.
- eBPF input: credential and capability changes are captured as sigmacatch extensions EID 501 (`credential_change`: setuid/setgid/setgroups family) and EID 502 (`capability_change`: `capset`, `prctl`).
- eBPF input: `process_creation` events are enriched with session/tty, cgroup and namespace identifiers (best-effort).
- eBPF input: file rename is captured as sigmacatch extension EID 503 (`file_rename`: `rename`, `renameat`, `renameat2`).
- eBPF input: chmod/chown/truncate are captured as sigmacatch extensions EID 504 (`file_chmod`), EID 505 (`file_chown`) and EID 506 (`file_truncate`).
- eBPF input: file writes are captured as EID 2 `file_change` (`write`/`pwrite64`/`writev`/`pwritev`/`pwritev2`, on success; best-effort, potentially noisy).
- eBPF input: inbound connections accepted via `accept`/`accept4` are captured as EID 3 `network_connection` with `Initiated=false` (best-effort remote endpoint).
- eBPF input: inbound DNS responses on UDP port 53 (`recvfrom`) are captured as sigmacatch extension EID 508 (`dns_response`, queried name only).
- eBPF input: kernel module unload (`delete_module`) is captured as sigmacatch extension EID 507 (`module_unload`).
- eBPF taxonomy: each event now carries its Sysmon event ID (`sysmon_eid`).
- eBPF input: accepted sockets keep their descriptor so userspace can resolve both endpoints through `/proc` when `accept`/`accept4` was called with `NULL` sockaddr.
- eBPF input: DNS responses received with `src_addr=NULL` are emitted and validated against the connected socket's peer port in userspace.
- eBPF input: the probe object carries an ABI map (`EVENTS_ABI_V2`); a prebuilt `SIGMACATCH_EBPF_OBJECT` without it is rejected instead of decoding records with the wrong layout.

### Removed

- eBPF input: the `pipe_connect` (EID 18) capability is removed — it was declared but never emitted by the probe. The ring buffer tag is reserved; generic Sysmon EID 17/18 handling for non-eBPF sources is kept.

### Fixed

- Runner: an explicit `filter.product` in `config.yaml` is preserved; the collector product is only applied when the key is absent.
- eBPF input: fork lineage is cleaned on every task exit, bounded at 16 384 entries, and the fallback parent is keyed by the parent tgid rather than a thread id.
- eBPF input: write events are emitted only when the descriptor resolves to a regular file; socket, pipe and terminal writes no longer produce EID 2.
- eBPF input: every new event field (`Syscall`, `Result`, `Mode`, `Owner`, `Group`, `Length`, `ModuleName`, `BytesWritten`, `TargetUid*`, `GroupCount`, `Option`, `Arg2-4`, session/cgroup/namespace fields) is mapped by the Linux field pipeline.
- eBPF input: `execveat(..., "", ..., AT_EMPTY_PATH)` falls back to `/proc/<pid>/exe` and then `argv[0]` instead of emitting an empty `Image`.
- eBPF input: `dns_response` reports the DNS RCODE in `QueryStatus` instead of always claiming success.
- Regression data: eBPF JSON output is a `type: json` document for one event and `type: ndjson` for several; auditd alerts stay `.log` even when the Linux collector also has eBPF active, and `regression.add_json_output` does not duplicate the eBPF data file. `regressiondata-check` stream-parses both JSON layouts and re-injects the correct Linux logsource instead of the Windows default.

### Changed

- Docs: the tree is English-only and one topic per page (`user/`, `regression_data/`, `dev/collectors/`, `dev/windows/`), the CLI/troubleshooting/pipeline pages are split by subject, the diagrams are interactive Archify viewers embedded as iframes (Flow/Live motion) instead of static images, the reading grid follows the window (`min(96rem, 92vw)`) and the README is a landing page pointing at the docs.
- Git: the per-rule commit patches only the trees along the changed paths instead of rewriting the whole HEAD tree.
- Git: checkout skips files that already match the tree, and the fixed 200 ms sleep in repository init is gone.
- EVTX input: binary XML is rendered on all cores (`num_threads(0)`) and the XML to event conversion runs in parallel over bounded chunks, preserving record order. The EventRecordID strip edits the unique JSON in place instead of deep-copying every event.
- regressiondata-check: entries are evaluated in parallel and reported in index order; output is unchanged. New `DetectionEngine::evaluate(&self, &[Event])`.
- Regression: the regression index reads and parses each `info.yml` once, in parallel (it was parsed twice, serially).
- Rules: rule files are read and parsed in parallel and merged in sorted-path order, so the duplicate-id winner no longer depends on `read_dir` order. `SigmahqRules::remove_ids` removes the skip set in one pass.
- Runner: retiring matched rules no longer recompiles the whole engine. The surviving compiled rules are kept and only the engine indexes are rebuilt (`DetectionEngine::retire_rules`). With a HIR cache configured the full reload is kept, since the cache must be rewritten.
- Detection: events are evaluated through a dotted-path index (`IndexedEvent`) borrowing the detection JSON, so rsigma field probes are one hash lookup instead of a path parse. Arrays, bracket paths and dotted keys fall back to the previous lookup; matches are unchanged.
- HIR cache: the cache key hashes the rule file bytes (ignoring the `regression_tests_path:` annotation) instead of re-serializing every rule, is computed once per start, and includes the sigmacatch version. Cold start with `--hir-cache` is about 1 s cheaper, a warm start about 0.3 s; the cache is still not faster than no cache.
- Detection: rules are lowered and compiled in parallel (rayon) when no HIR cache is configured; the compiled rules and their order are unchanged.
- Detection: the rsigma-eval cross-rule Aho-Corasick and bloom prefilters are now opt-in through a new `engine:` block (`cross_rule_ac`, `bloom_prefilter`, both default `false`). On the SigmaHQ Windows ruleset they cost more engine build and evaluation time than they skip; matches are unchanged.

## [0.6.4] - 2026-11-08

### Changed

- Dependency updates: `rsigma-eval` / `rsigma-parser` / `rsigma-ir` 0.25 → 0.26 (API-compatible for sigmacatch; `cargo test --lib` clean). `grit-lib` 0.5.28 → 0.5.31: git plumbing migrated to the public `Repository`/`Remote`/`RefStore` APIs (refs, fetch/push, clone sparse-checkout helper replicated locally). Cargo.toml minimums raised across direct dependencies to the resolved/tested versions (workspace: `thiserror` 2.0.21, `tracing` 0.1.44, `tracing-subscriber` 0.3.23; sigmacatch: `anyhow` 1.0.104, `async-trait` 0.1.92, `chrono` 0.4.45, `crc32fast` 1.5.4, `dunce` 1.0.5, `flate2` 1.1.11, `hex` 0.4.3, `linux-audit-parser` 0.2.8, `phf` 0.14.0, `rayon` 1.12.0, `regex` 1.13.1, `roxmltree` 0.21.2, `serde` 1.0.229, `serde_json` 1.0.154, `serde_yaml` 0.10.7, `sha1` 0.11.0, `sha2` 0.11.1, `ssh-key` 0.6.7, `tokio` 1.54.1, `tracing-appender` 0.2.5, `uuid` 1.29.1, `walkdir` 2.5.0, `windows` 0.62.2, `bytemuck` 1.25.2, `aya` 0.14.0, dev `rand_core` 0.6.4, `tempfile` 3.27.0, `grit-lib` 0.5.31). Lockfile refreshed (`cargo update`): `cc` 1.11.1, `fancy-regex` 0.20.0, `flate2` 1.1.11, `jiff` 0.2.40, `smallvec` 1.16.5, `tree-sitter` 0.27.2, `uuid` 1.29.1; removed stale `defmt` transitive entries.

### Fixed

- Detection: EventData `<Data>` values are kept verbatim in the detection and raw views. They were trimmed, so a value ending with a space matched `|endswith` rules that the SigmaHQ checker (which reads the EVTX verbatim) does not match, and the committed regression set failed in CI. (#133)
- Detection: an `EventID` carrying a `Qualifiers` attribute (`<EventID Qualifiers="16384">7045</EventID>`, Service Control Manager and most classic System/Application providers) is now a number in the detection view. It was an object, so `EventID: <n>` never matched and almost every `service: system` / `service: application` rule was dead. The raw view keeps the qualifier. (#132)
- Detection: the Windows field map now maps `Attributes` (ADCS 4886/4887), `Entry` (4891) and `OperationType` (5136) to `Event.EventData.*`. Rules selecting on them never matched, without any error. (#131)

## [0.6.3] - 2026-11-04

### Added

- Git: clone/fetch phase timings in the log (`connect`, `Fetch done`, `Checkout done`, `Clone finished`) so a slow first run can be diagnosed from the log alone.

### Changed

- Dependency updates: `grit-lib` 0.5.21 → 0.5.28. `FetchOptions` is now `#[non_exhaustive]` (built with `FetchOptions::new()` + field assignment); `PushRefSpec`/`PushOptions` gain `hook_src_ref`, `no_verify` and `resumable_threshold` fields, set to their disabled defaults. Ref updates now verify the target object exists — stricter, and the test fixtures were updated to point refs at real objects. Received packs are now indexed with a reverse index (`.rev`) alongside the V2 index.
- Dependency updates: `rsigma-eval` / `rsigma-parser` / `rsigma-ir` 0.24 → 0.25. Two API changes adapted: `SigmaCollection::errors` is now `diagnostics: Vec<CollectionDiagnostic>` (a dropped document is a `DiagnosticSeverity::Error`, a kept-with-ignored-value document a `Warning`, so partial-parse handling matches on severity); HIR retention is no longer on by default, so the engine enables `Engine::set_retain_hir(true)` only when a `--hir-cache` path is configured — `save_hir` and the mid-run `reload_rules` rewrite both require it. The HIR cache schema moves 3 → 4, invalidating existing caches for a one-time cold start.
- Dependency updates: `rsigma-eval` / `rsigma-parser` / `rsigma-ir` 0.22 → 0.23 (API-compatible for sigmacatch; HIR cache schema moves 1 → 2, the existing load fallback covers the one-time cold start); lockfile patches within semver ranges (`tokio 1.53.2`, `libc 0.2.190`, `cc 1.6.0`, `uuid 1.27.0`, `serde_with 3.24.0`, `yoke-derive 0.8.4` resolving its yanked-version warning, `quinn-proto 0.11.19`, `quinn-udp 0.5.16`, `mio 1.2.4`, `lazy_static 1.5.1`, `tokio-rustls 0.26.6`)
- Git transport: SSH-only. Clone/fetch run against `sigma_repo_url` (upstream, default `git@github.com:SigmaHQ/sigma.git`); push and `sigmacatch/*` fetch run against `fork_repo_url` (default `git@github.com:<author>/sigma.git`). Legacy HTTPS URLs in an existing `.git/config` are migrated to SSH at load time.

### Removed

- Debug leftovers from the bloom/pruning session: `BUILD_TIME` build-date stamp (never set, always logged as `unknown`), `ebpf_script_trace.txt` / `ebpf_build_failure.txt` `OUT_DIR` traces (read by nothing), and the three `debug_*` registry isolation tests (the real matching test remains)
- Git: the GitHub token path. Config keys `github_token`, `transport`, `http_timeout_secs` and `partial_clone` are removed — loading a config that still sets one fails with a migration hint; the HTTP transport (the `reqwest` and `zeroize` dependencies) and the GitHub API client are gone. The `clone_timeout_secs`, `fetch_timeout_secs` and `max_retries` keys remain and now apply to the SSH commands.

### Fixed

- Git clone: the clone now fetches the branch the remote advertises as its `HEAD` symref, instead of a hard-coded `master`/`main` pair. grit-lib resolves explicit fetch refspecs strictly, so a refspec for a branch the remote does not have failed the whole clone with `remote has no ref matching fetch source` (SigmaHQ/sigma only has `master`).

## [0.6.2] - 2026-09-26

### Added

- Git performance: shallow clone (`shallow_clone`, default `true`) with deferred background unshallow before push; partial clone with blobless filter (`partial_clone`, default `false`) via git CLI (`--filter=blob:none --depth=1`) with graceful fallback; configurable timeouts (`clone_timeout_secs`, `fetch_timeout_secs`, `http_timeout_secs`) and retry logic (`max_retries`, default 3) (#96)
- Detection engine warm-start: persistent HIR cache (`--hir-cache` / `hir_cache` config) fingerprinted by rule set + pipelines + schema; skips per-rule re-compilation on large rule sets; invalidates on any rule/pipeline/schema change (#94)
- Regression data validation: companion `coverage-ebpf` CI job on nightly + bpf-linker measuring host-side ebpf code (measured 78.43%, bar 77); reports out-of-spec types (`log`, `raw`) as advisory; validates every declared test entry (path, pipelines, filters) (#97)

### Changed

- Parallel evaluation enabled via rsigma-eval `parallel` feature (rayon work-stealing pool); removed unused `set_include_event(true)`; bloom filter raised to 16 MB (#94)
- CI workflow optimizations: combined `regressiondata-check` builds with base flavors using `--all-targets`; added cache keys with `Cargo.lock` hashes; `regression-check` depends on `linux` job to reuse artifacts
- Git config: `shallow_clone`, `sparse_checkout` (default `true`), `partial_clone`, timeout and retry fields added to `config.yaml`; working branch outside `sigmacatch/*` namespace now explicitly fetched (#95, #96)
- Documentation: FR/EN config.md and git.md updated for shallow/partial clone, retry, timeouts, working branch fix (#96)
- Regression data: `type` always describes the data file (extension), never the auxiliary JSON export; streaming parser (`get_json_records`) handles both single-record JSON and multi-record ndjson; unknown types fall back to extension (#97)
- Regression data format docs: canonical 4-space indentation for pipelines sequences; `log`/`raw` documented as sigmacatch extensions outside SigmaHQ spec (#97)
- Dependency updates: `evtx 0.12.3`, `thiserror 2.0.21`, `zerocopy 0.8.59`, `pest 2.9.2`, `crc32fast 1.5.2`; removed unused `base64`/`multiversion` transitive deps
- Code quality: eliminated 2 non-test `unwrap()` calls in git clone path; removed last `#[ignore]` test (SSH signature oracle now runs in normal suite); split long functions (`Config::validate` 8 helpers, `cli.rs` 5 extractors, `evtx_writer.rs` 3 helpers, `regression/mod.rs` 4 helpers); resolved `clippy::too_many_lines` warnings (#97)

### Fixed

- Windows regression: `type: ndjson` (auxiliary export) no longer written to `regression_tests_info` when data file is `.evtx`; SigmaHQ now accepts generated entries (#97)
- Regression validation: multi-record JSON export now parsed correctly (was silently disabling `match_count` cross-check); unrecognized `type` no longer defaults to `Json` causing misleading "EMPTY" errors (#97)
- Git sparse checkout: preserved when partial-clone fallback engages (was discarding `sparse_checkout` request, materializing full tree) (#96)
- Git clone: `repo_exists` check retries 3× with 200 ms delay to handle filesystem race after external clean (#96)
- Deterministic rule-set fingerprint for HIR cache: canonicalized via recursively key-sorted JSON (was non-deterministic due to `HashMap` iteration order) (#94)

### Security

- Supply-chain: removed stale `cargo-deny` skip entries for `base64 0.22.1` and `foldhash 0.1.5`

## [0.6.1]

### Added

- Configurable working branch: `--branch` flag and `git.working_branch` config option control which git branch regression commits target (#89)
- Configuration reference (FR + EN) in the docs: every `config.yaml` field, defaults, and validation rules

### Changed

- Restore the standalone Linux `regressiondata-check` release asset for direct download by CI workflows (#87)
- README `Releases` section deduplicated against CHANGELOG (release process kept, version history centralized in CHANGELOG); version dates corrected
- Documentation: factual/grammar drift corrected across FR/EN, cross-language links repaired; CLI/Workspace content deduped into docs
- CI: anti-regression coverage gate added, and the coverage-gate flag corrected to `--fail-under-lines`
- Broad test-coverage additions (runner pipeline loop, detection-engine error/HIR branches, repo plumbing + EVTX input, logging init); signing test key is now generated at runtime instead of a committed private key

### Fixed

- auditd regression data: per-record NDJSON fidelity preserved (#88)
- Bare `check-filter` / `list-rules` invocations now run in human mode instead of printing help
- Quality fixes: unwrap-free live interval, empty-alerts guard, unreachable invariant (Q2.1/Q2.4)

## [0.6.0] - 2026-09-11

### Added

- Single-package architecture: the multi-crate workspace (15 crates) folds into one package `sigmacatch` — one library plus two binaries (`sigmacatch`, `regressiondata-check`); inputs are cargo features (`winevt` default, `evtx`, `auditd`, `builtin`, `sysmon`, `ebpf`), runtime dispatch in `main.rs`/`inputs::mod.rs` (#84, #85)
- One-shot EVTX input routed through the shared pipeline: `--evtx <PATH>` runs the EVTX writer as a `CollectorKind` with `live_capture() = false` and exits once the directory is drained; the pure-Rust writer emits proper TemplateInstance records (parse-identical in the Rust reader and Velocidex evtx) (#83, #85)
- Deterministic tail startup for tests: one-shot READY barrier and injectable poll interval
- Committed sigma regression fixture in the repo, guarded by a CI job covering the happy path, the empty/negative path and `--fix`
- Release pipeline: per-flavour archives (Linux `sigmacatch-linux`/`-sysmon`/`-ebpf`, Windows `sigmacatch-winevt.exe`/`-evtx.exe`, plus `regressiondata-check`), per-platform `SHA256SUMS` and Sigstore keyless cosign signing
- Absolute `sigma_repo_path` accepted in config and all binaries
- Offline mode allows empty author/email in config validation

### Changed

- rsigma 0.21 → 0.22 (`rsigma-parser`, `rsigma-eval`, `rsigma-ir`, daachorse 3 → 5); MSRV 1.95.0
- Optimized evaluation pipeline over rsigma-eval: single-pass `EvtRender`, persistent `EvtQuery`, structural EVTX validation
- Shared Linux tail driver (`tail.rs`): rotation detection, partial-line buffering, per-collector `LineHandler`
- `regressiondata-check` keeps the trailing newline when replaying auditd `.log` regression data
- ETW collector removed (`ferrisetw`) and ETW references dropped from docs and CI (#80)
- CI: jobs bounded with `timeout-minutes: 15`; Linux matrix gains a `regressiondata-check` flavour; pinned GitHub Action versions refreshed

### Fixed

- eBPF CI leg embeds a real probe (nightly + bpf-linker, fail-fast)
- `cargo deny` warnings eliminated — stale `skip` entries (windows 0.57, zerocopy 0.7.35, foldhash 0.1.5, num-derive 0.3.3, windows-result 0.1.2) purged

### Security

- Release archives signed with Sigstore keyless signing (`cosign verify-blob --bundle <archive>.bundle <archive>`)

## [0.5.4] - 2026-09-04

### Added

- `DetectionEngine::new_lenient()` — compiles rules but logs failures instead of erroring; suitable for validation tools
- JSONL (JSON Lines) support for auxiliary `.json` files in `regressiondata-check`
- Explicit validation for empty/missing `regression_tests_info` in `info.yml`
- CLI help note about JSONL support
- Workspace dependencies for `tracing` and `tracing-subscriber`

### Changed

- `regressiondata-check` now uses `DetectionEngine::new_lenient()` to allow validation past bad rules
- Tracing subscriber writes to stderr with default filter `warn,regressiondata_check=info` for cleaner `--json` output
- Empty JSON files are now rejected in auxiliary validation
- Error message for empty `regression_tests_info` now says "empty or missing"

### Fixed

- `new_lenient` now returns failed rules programmatically for caller inspection
- Added test coverage for `new_lenient` behavior

## [0.5.3] - 2026-09-02

### Added

- Standalone `regressiondata-check` binary for SigmaHQ regression data validation
- `--fix` mode for normalizing JSON trailing newlines and YAML indentation
- `--json` output for machine-readable results
- `--ignore` flag to skip invalid entries

### Changed

- Renamed `sigmacatch-check` to `regressiondata-check`

### Fixed

- Various validation edge cases

---

*See git history for earlier versions.*
