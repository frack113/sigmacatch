// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! `regressiondata-check`: validate a Sigma root's regression data against its
//! rules. The checker lives in the library; see its documentation.

fn main() -> anyhow::Result<std::process::ExitCode> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new("warn,regressiondata_check=info")
            }),
        )
        .init();
    // At start-up, so an unavailable local UTC offset (dateless syslog
    // times) is reported before the replay starts.
    sigmacatch_core::event_time::init_local_offset();

    regressiondata_check::run(std::env::args().collect())
}
