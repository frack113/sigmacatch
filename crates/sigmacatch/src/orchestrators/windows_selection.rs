// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Pure source selection for a Windows run: no platform imports, so the
//! decision table is unit-tested on any host.

/// The process source of a Windows run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessSource {
    /// No process source is compiled in (`etw` feature off).
    None,
    /// The ETW collector runs its process and main sessions.
    EtwSessions,
    /// Only the main session runs; the kernel sensor owns processes.
    EtwMainOnly,
}

/// The sources a Windows run starts, decided from the compiled features and
/// whether the kernel driver is loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceSelection {
    /// The kernel sensor is started (`driver` feature, driver loaded).
    pub driver: bool,
    /// The ETW collector is started (`etw` feature).
    pub etw: bool,
    /// The process source (a loaded driver replaces the ETW process session
    /// with the ETW main session; only one of them ever runs).
    pub process: ProcessSource,
}

/// Choose the Windows sources.
///
/// `etw` and `driver` are the compiled-in features, `driver_loaded` is what
/// the driver probe answered. The Event Log source is always present.
pub fn select_sources(etw: bool, driver: bool, driver_loaded: bool) -> SourceSelection {
    let driver = driver && etw && driver_loaded;
    let process = if !etw {
        ProcessSource::None
    } else if driver {
        ProcessSource::EtwMainOnly
    } else {
        ProcessSource::EtwSessions
    };
    SourceSelection {
        driver,
        etw,
        process,
    }
}

impl SourceSelection {
    /// The source names in startup-mode order, Event Log first.
    pub fn mode_names(&self) -> Vec<&'static str> {
        let mut names = vec!["winevt"];
        if self.driver {
            names.push("driver");
        }
        if self.etw {
            names.push("etw");
        }
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selection(
        etw: bool,
        driver: bool,
        driver_loaded: bool,
    ) -> (bool, bool, ProcessSource, Vec<&'static str>) {
        let s = select_sources(etw, driver, driver_loaded);
        (s.driver, s.etw, s.process, s.mode_names())
    }

    #[test]
    fn without_etw_only_the_event_log_runs() {
        assert_eq!(
            selection(false, false, false),
            (false, false, ProcessSource::None, vec!["winevt"])
        );
        assert_eq!(
            selection(false, true, true),
            (false, false, ProcessSource::None, vec!["winevt"])
        );
    }

    #[test]
    fn without_a_loaded_driver_etw_runs_both_sessions() {
        assert_eq!(
            selection(true, false, false),
            (
                false,
                true,
                ProcessSource::EtwSessions,
                vec!["winevt", "etw"]
            )
        );
        assert_eq!(
            selection(true, false, true),
            (
                false,
                true,
                ProcessSource::EtwSessions,
                vec!["winevt", "etw"]
            )
        );
        assert_eq!(
            selection(true, true, false),
            (
                false,
                true,
                ProcessSource::EtwSessions,
                vec!["winevt", "etw"]
            )
        );
    }

    #[test]
    fn a_loaded_driver_adds_the_kernel_sensor_and_etw_main_only() {
        assert_eq!(
            selection(true, true, true),
            (
                true,
                true,
                ProcessSource::EtwMainOnly,
                vec!["winevt", "driver", "etw"]
            )
        );
    }
}
