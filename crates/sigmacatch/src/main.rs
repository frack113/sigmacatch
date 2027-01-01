// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! `sigmacatch` — single binary. The input is chosen at runtime:
//! - `--evtx <PATH>` → one-shot EVTX collector (feature `evtx`);
//! - otherwise the Winevt live collector (feature `winevt`, Windows);
//! - otherwise the Linux collectors (features `auditd`, `builtin`, `sysmon`,
//!   `ebpf`), optionally narrowed by `--inputs`;
//! - otherwise the macOS Endpoint Security collector (feature `macos`).
//!
//! Cargo features select which inputs are compiled in; requesting an unbuilt
//! input is a clear startup error.
//!
//! CLI parsing is single-sourced in [`sigmacatch::config::parse_args`]
//! (`CliArgs`): the `--evtx` presence test and the EVTX path both come from
//! the same parse, never an ad-hoc `argv` scan.

use anyhow::Result;
use sigmacatch::config::parse_args;
use sigmacatch::output_factory::regression_sink_factory;

fn main() -> Result<()> {
    // At start-up, so an unavailable local UTC offset (dateless syslog
    // times) is reported before the collectors start; it is read again for
    // each event afterwards, since it changes at a clock change.
    sigmacatch_core::event_time::init_local_offset();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main())
}

async fn async_main() -> Result<()> {
    // Diagnostics first: the subcommands must work on machines with no local
    // log source; only the collection loop requires one.
    if let Some(code) = sigmacatch::cli::dispatch() {
        std::process::exit(code);
    }
    // Single argument parse for the whole run (help/unknown flags, --evtx…).
    let cli = parse_args();
    let factory = regression_sink_factory();
    if cli.evtx_path.is_some() {
        if cli.inputs.is_some() {
            anyhow::bail!("--inputs cannot be combined with --evtx");
        }
        return run_evtx(cli, factory).await;
    }
    dispatch_collector(cli, factory).await
}

#[allow(unused_variables)]
async fn run_evtx(
    cli: sigmacatch::config::CliArgs,
    factory: &dyn sigmacatch::RegressionSinkFactory,
) -> Result<()> {
    #[cfg(feature = "evtx")]
    {
        let collector = sigmacatch::orchestrators::evtx::collector(cli.evtx_path.clone())?;
        sigmacatch::runner::run_with_cli(&collector, cli, "config.yaml".into(), factory).await
    }
    #[cfg(not(feature = "evtx"))]
    {
        anyhow::bail!(
            "--evtx requested but the `evtx` input is not compiled in; \
             rebuild with `--features evtx`"
        )
    }
}

/// Dispatch to the compiled-in platform input. Each arm is `#[cfg]`-gated; on
/// a given build either one platform arm consumes `factory` or no arm is live,
/// in which case the trailing bail is reached. The `#[allow]` covers both
/// build-dependent unused bindings.
#[allow(unreachable_code, unused_variables)]
async fn dispatch_collector(
    cli: sigmacatch::config::CliArgs,
    factory: &dyn sigmacatch::RegressionSinkFactory,
) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    if cli.inputs.is_some() {
        anyhow::bail!("--inputs is only supported by the Linux collectors");
    }
    #[cfg(all(target_os = "windows", feature = "winevt"))]
    {
        return sigmacatch::orchestrators::windows::run(factory, cli).await;
    }
    #[cfg(all(target_os = "macos", feature = "macos"))]
    {
        let collector = sigmacatch::orchestrators::macos_es::MacosEsCollector::new();
        return sigmacatch::runner::run_with_cli(&collector, cli, "config.yaml".into(), factory)
            .await;
    }
    #[cfg(all(
        target_os = "linux",
        any(
            feature = "auditd",
            feature = "builtin",
            feature = "sysmon",
            feature = "ebpf"
        )
    ))]
    {
        return sigmacatch::orchestrators::linux::run(factory, cli).await;
    }
    anyhow::bail!(
        "no usable input compiled into this build — rebuild with the default features \
         (every stable input for the host), or add one of:\n  \
         --features winevt           Windows, live Event Log\n  \
         --features evtx             one-shot EVTX files, any platform\n  \
         --features macos            macOS Endpoint Security\n  \
         --features auditd,builtin   Linux inputs; append ,sysmon or ,ebpf"
    )
}
