// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Wire protocol shared between the kernel sensor (`sensor/windows`) and
//! the user-mode collector.
//!
//! The driver depends on this crate by Cargo path (`sigmacatch-driver-protocol`)
//! so both sides share one layout; every type is plain `#[repr(C)]` and
//! `no_std` so the layout is the contract across the IOCTL boundary.
//!
//! The record is *kind-tagged*: one fixed layout carries every event the
//! driver produces, so the ring buffer and the read IOCTL do not care what
//! kind they carry. `primary`/`secondary` are the two wide strings most kinds
//! need; `detail` is a per-kind scalar. The mapping from a record to a
//! Sysmon-schema event happens on the user-mode side.
//!
//! `CTL_CODE(FILE_DEVICE_UNKNOWN, function, METHOD_BUFFERED, access)`:
//! method `0` contributes nothing, access `FILE_READ_DATA` contributes
//! `1 << 14` (the IOCTLs below use access 0, `FILE_ANY_ACCESS`), function
//! contributes `function << 2`.

/// Bumped whenever the layout or the IOCTL set changes; the user-mode
/// collector refuses to use a driver whose reported version differs.
pub const SIGMACATCH_PROTOCOL_VERSION: u32 = 7;

/// `CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
pub const IOCTL_GET_VERSION: u32 = 0x0022_2000;
/// `CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
pub const IOCTL_READ_EVENTS: u32 = 0x0022_2004;
/// `CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
pub const IOCTL_GET_STATS: u32 = 0x0022_2008;

/// Ring counters returned by [`IOCTL_GET_STATS`].
///
/// `overwritten` is the driver's information loss: the ring is fixed-size and
/// [`SensorEvent`] records pushed while it was full replace the oldest one.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SensorStats {
    /// Records pushed into the ring since the driver loaded.
    pub pushed: u64,
    /// Records silently overwritten because the ring was full.
    pub overwritten: u64,
    /// Records held in the ring at the time of the query.
    pub occupancy: u64,
}

/// Event kinds carried by [`SensorEvent::kind`].
#[allow(dead_code)]
pub mod kind {
    /// Process created (`PsSetCreateProcessNotifyRoutineEx`, create path).
    pub const PROCESS_CREATE: u32 = 1;
    /// Process exited (same callback, null `CreateInfo`).
    pub const PROCESS_EXIT: u32 = 2;
    /// File created / opened for overwrite (minifilter, D2).
    pub const FILE_CREATE: u32 = 3;
    /// File deleted (minifilter, D2).
    pub const FILE_DELETE: u32 = 4;
    /// File renamed: `primary` = old path, `secondary` = new path (D2).
    pub const FILE_RENAME: u32 = 5;
    /// File security change (ACL or owner): `detail` 0 = ACL (chmod, EID 504),
    /// 1 = owner (chown, EID 505) (D2).
    pub const FILE_SET_SECURITY: u32 = 6;
    /// File truncated: `detail` = new size low bits (D2).
    pub const FILE_TRUNCATE: u32 = 7;
    /// Cross-process access (EID 10): `parent_pid` = target process, `detail` =
    /// granted access mask; `primary` is unused — userspace resolves the
    /// target image from `parent_pid`.
    pub const PROCESS_ACCESS: u32 = 8;
    /// Image loaded (EID 7): `primary` = image path.
    pub const IMAGE_LOAD: u32 = 9;
    /// Driver loaded (EID 6): `primary` = image path.
    pub const DRIVER_LOAD: u32 = 10;
    /// File creation time changed (EID 2): `primary` = path, `value_a` =
    /// previous creation time, `value_b` = new creation time (FILETIME).
    pub const FILE_CREATION_TIME: u32 = 11;
    /// Raw volume read (EID 9): `primary` = volume device name.
    pub const RAW_READ: u32 = 12;
    /// Named pipe created (EID 17): `primary` = pipe name.
    pub const PIPE_CREATE: u32 = 13;
    /// Named pipe connected (EID 18): `primary` = pipe name.
    pub const PIPE_CONNECT: u32 = 14;
    /// Alternate data stream created (EID 15): `primary` = path with the
    /// stream.
    pub const FILE_STREAM: u32 = 15;
    /// Remote thread created (EID 8): `pid` = source process, `parent_pid` =
    /// target process, `detail` = new thread id.
    pub const PROCESS_REMOTE_THREAD: u32 = 16;
    /// Registry key renamed (EID 14): `primary` = old path, `secondary` = the
    /// new leaf name.
    pub const REGISTRY_RENAME: u32 = 17;
    /// File written without being cached (EID 510): `primary` = path,
    /// `detail` = the write length.
    pub const FILE_WRITE: u32 = 21;
    /// File opened for writing without being created (EID 509): `primary` =
    /// path, `detail` = the requested access mask.
    pub const FILE_OPEN: u32 = 20;
    /// File delete, the *detected* variant (EID 26): same shape as
    /// [`FILE_DELETE`]. Sysmon reports both ids for one delete — 23 is the
    /// archived delete, 26 the detection without a backup — and sigmacatch
    /// keeps no archive either.
    pub const FILE_DELETE_DETECTED: u32 = 19;
}

/// One event record, as the driver observed it.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SensorEvent {
    /// `SIGMACATCH_PROTOCOL_VERSION` the producer was built with.
    pub version: u32,
    /// One of [`kind`].
    pub kind: u32,
    /// Process id that produced the event (or the subject process).
    pub pid: u32,
    /// Creating process id for process creation, target process id for access
    /// and remote-thread events, 0 otherwise.
    pub parent_pid: u32,
    /// UTF-16 code units stored in [`SensorEvent::primary`].
    pub primary_length: u16,
    /// UTF-16 code units stored in [`SensorEvent::secondary`].
    pub secondary_length: u16,
    /// Kind-dependent: process → image path; file → the path; image → image
    /// path (unused for `PROCESS_ACCESS`, resolved user-mode from
    /// `parent_pid`).
    pub primary: [u16; 512],
    /// Kind-dependent: process → command line; rename → new path.
    pub secondary: [u16; 2048],
    /// Kind-dependent scalar (access mask, ACL-vs-owner, new size).
    pub detail: u32,
    /// Event time as FILETIME ticks (100 ns since 1601), from the kernel.
    pub timestamp: u64,
    /// Kind-dependent 64-bit value: EID 2 → previous creation time (FILETIME).
    pub value_a: u64,
    /// Kind-dependent 64-bit value: EID 2 → new creation time (FILETIME).
    pub value_b: u64,
}

impl SensorEvent {
    /// All-zero record, usable in a const context.
    pub const fn empty() -> Self {
        Self {
            version: 0,
            kind: 0,
            pid: 0,
            parent_pid: 0,
            primary_length: 0,
            secondary_length: 0,
            primary: [0; 512],
            secondary: [0; 2048],
            detail: 0,
            timestamp: 0,
            value_a: 0,
            value_b: 0,
        }
    }
}

/// Max records the ring can hold between user-mode reads.
pub const RING_CAPACITY: usize = 1024;
