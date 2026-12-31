// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! sigmacatch kernel sensor: process, image, registry and minifilter file
//! events into a ring buffer.
//!
//! The user-mode collector produces most Sysmon-schema telemetry from ETW and
//! the live process table. This driver supplies the events that cannot be
//! produced that way on a host without Sysmon: process creation at the instant
//! it happens (EID 1/5), `ObRegisterCallbacks`-grade process access (EID 10),
//! remote threads (EID 8), image and driver loads (EID 6/7), registry renames
//! (EID 14), named pipes (EID 17/18) and the minifilter file events (create
//! EID 11/17/18, creation time EID 2, delete EID 23/26, rename EID 503,
//! security EID 504/505, truncate EID 506, stream EID 15, open/write EID
//! 509/510, raw read EID 9).
//!
//! Process create/exit go through `PsSetCreateProcessNotifyRoutineEx`, the
//! rest through the registered notify routines and the minifilter; every
//! record lands in a fixed ring read by the collector through
//! `IOCTL_READ_EVENTS`. The record layout is shared with user mode through
//! `sigmacatch-driver-protocol`.
//!
//! Build: Windows host with the WDK and LLVM, `cargo build --release`
//! (`.github/workflows/driver.yml` is the reference). See README.md.

#![no_std]

#[cfg(not(test))]
extern crate wdk_panic;

use wdk::println;
use wdk_sys::_OB_PREOP_CALLBACK_STATUS::OB_PREOP_SUCCESS;
use wdk_sys::ntddk::{
    CmCallbackGetKeyObjectIDEx, CmCallbackReleaseKeyObjectIDEx, CmRegisterCallbackEx,
    CmUnRegisterCallback, ObRegisterCallbacks, ObUnRegisterCallbacks, PsGetCurrentProcessId,
    PsGetProcessCreateTimeQuadPart, PsGetProcessId, PsLookupProcessByProcessId,
    PsRemoveCreateThreadNotifyRoutine, PsRemoveLoadImageNotifyRoutine,
    PsSetCreateProcessNotifyRoutineEx, PsSetCreateThreadNotifyRoutine, PsSetLoadImageNotifyRoutine,
};
use wdk_sys::{
    _WDF_DEVICE_IO_TYPE, _WDF_IO_QUEUE_DISPATCH_TYPE, BOOLEAN, HANDLE, NTSTATUS,
    OB_CALLBACK_REGISTRATION, OB_FLT_REGISTRATION_VERSION, OB_OPERATION_HANDLE_CREATE,
    OB_OPERATION_HANDLE_DUPLICATE, OB_OPERATION_REGISTRATION, OB_PREOP_CALLBACK_STATUS,
    PCUNICODE_STRING, PDRIVER_OBJECT, PEPROCESS, PIMAGE_INFO, POB_POST_OPERATION_INFORMATION,
    POB_PRE_OPERATION_INFORMATION, POBJECT_TYPE, PPS_CREATE_NOTIFY_INFO, PUNICODE_STRING, PVOID,
    PWDFDEVICE_INIT, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
    UNICODE_STRING, WDF_DRIVER_CONFIG, WDF_IO_QUEUE_CONFIG, WDF_NO_OBJECT_ATTRIBUTES, WDFDEVICE,
    WDFDRIVER, WDFMEMORY, WDFQUEUE, WDFREQUEST, WDFSPINLOCK, call_unsafe_wdf_function_binding,
};

use sigmacatch_driver_protocol::{
    IOCTL_GET_STATS, IOCTL_GET_VERSION, IOCTL_READ_EVENTS, RING_CAPACITY,
    SIGMACATCH_PROTOCOL_VERSION, SensorEvent, SensorStats, kind,
};

// `PsProcessType` is not bound by wdk-sys; it is an exported kernel variable.
unsafe extern "C" {
    static PsProcessType: POBJECT_TYPE;
}

mod flt;

/// `\Device\sigmacatch`, NUL-terminated.
static DEVICE_NAME: [u16; 19] = [
    b'\\' as u16,
    b'D' as u16,
    b'e' as u16,
    b'v' as u16,
    b'i' as u16,
    b'c' as u16,
    b'e' as u16,
    b'\\' as u16,
    b's' as u16,
    b'i' as u16,
    b'g' as u16,
    b'm' as u16,
    b'a' as u16,
    b'c' as u16,
    b'a' as u16,
    b't' as u16,
    b'c' as u16,
    b'h' as u16,
    0,
];

/// `\DosDevices\sigmacatch`, NUL-terminated.
static SYMBOLIC_LINK: [u16; 24] = [
    b'\\' as u16,
    b'D' as u16,
    b'o' as u16,
    b's' as u16,
    b'D' as u16,
    b'e' as u16,
    b'v' as u16,
    b'i' as u16,
    b'c' as u16,
    b'e' as u16,
    b's' as u16,
    b'\\' as u16,
    b's' as u16,
    b'i' as u16,
    b'g' as u16,
    b'm' as u16,
    b'a' as u16,
    b'c' as u16,
    b'a' as u16,
    b't' as u16,
    b'c' as u16,
    b'h' as u16,
    0,
    0,
];

/// Security descriptor for the control device: SYSTEM and Administrators get
/// full access, everyone else nothing. The same as `SDDL_DEVOBJ_SYS_ALL_ADM_ALL`.
static SDDL: [u16; 35] = [
    b'O' as u16,
    b':' as u16,
    b'S' as u16,
    b'Y' as u16,
    b'G' as u16,
    b':' as u16,
    b'S' as u16,
    b'Y' as u16,
    b'D' as u16,
    b':' as u16,
    b'(' as u16,
    b'A' as u16,
    b';' as u16,
    b';' as u16,
    b'G' as u16,
    b'A' as u16,
    b';' as u16,
    b';' as u16,
    b';' as u16,
    b'S' as u16,
    b'Y' as u16,
    b')' as u16,
    b'(' as u16,
    b'A' as u16,
    b';' as u16,
    b';' as u16,
    b'G' as u16,
    b'A' as u16,
    b';' as u16,
    b';' as u16,
    b';' as u16,
    b'B' as u16,
    b'A' as u16,
    b')' as u16,
    0,
];

/// Callback registration altitude (informational for object callbacks).
static ALTITUDE: [u16; 7] = [
    b'3' as u16,
    b'7' as u16,
    b'0' as u16,
    b'0' as u16,
    b'0' as u16,
    b'0' as u16,
    0,
];

/// Handle returned by `ObRegisterCallbacks`, released on unload.
static mut OB_REGISTRATION_HANDLE: PVOID = core::ptr::null_mut();

/// True once the object callbacks are registered.
static mut OB_REGISTERED: bool = false;

/// True once the image-load notify routine is registered.
static mut IMAGE_NOTIFY_REGISTERED: bool = false;

/// Process-handle rights worth reporting as EID 10 (the "injection" set).
const INTERESTING_ACCESS: u32 = 0x0001 // TERMINATE
    | 0x0002 // CREATE_THREAD
    | 0x0008 // VM_OPERATION
    | 0x0010 // VM_READ
    | 0x0020 // VM_WRITE
    | 0x0040 // DUP_HANDLE
    | 0x0080 // CREATE_PROCESS
    | 0x0200 // SET_INFORMATION
    | 0x0800; // SUSPEND_RESUME

/// The process-event ring, guarded by [`EVENT_LOCK`].
struct Ring {
    events: [SensorEvent; RING_CAPACITY],
    head: usize,
    count: usize,
    /// Records pushed since the driver loaded, and how many of them replaced
    /// an unread one — reported by [`IOCTL_GET_STATS`].
    pushed: u64,
    overwritten: u64,
}

// SAFETY: every access is guarded by `EVENT_LOCK` (producer = the notify
// callback at PASSIVE_LEVEL, consumer = the sequential queue at PASSIVE_LEVEL).
static mut RING: Ring = Ring {
    events: [SensorEvent::empty(); RING_CAPACITY],
    head: 0,
    count: 0,
    pushed: 0,
    overwritten: 0,
};

/// KMDF spinlock serialising [`RING`]. Created in `evt_device_add`, before
/// the notify routine is registered.
static mut EVENT_LOCK: WDFSPINLOCK = core::ptr::null_mut();

/// True once the notify routine is registered (device add runs once).
static mut NOTIFY_REGISTERED: bool = false;

/// Wrap a static UTF-16 buffer as a counted `UNICODE_STRING`.
fn unicode_string(buffer: &'static [u16]) -> UNICODE_STRING {
    let length = buffer
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(buffer.len());
    UNICODE_STRING {
        Length: (length * 2) as u16,
        MaximumLength: (buffer.len() * 2) as u16,
        Buffer: buffer.as_ptr().cast_mut(),
    }
}

/// Copy a counted wide string into a fixed buffer, reporting the characters
/// copied. Silently truncates to the buffer (the consumer also bounds reads).
pub(crate) unsafe fn copy_wide(source: &UNICODE_STRING, destination: &mut [u16], copied: &mut u16) {
    if source.Buffer.is_null() || source.Length == 0 {
        *copied = 0;
        return;
    }
    let units = (source.Length as usize) / 2;
    let count = units.min(destination.len());
    // SAFETY: `source.Buffer` points to `units` wide chars, valid for the
    // duration of the callback; `destination` is at least `count` wide.
    unsafe {
        core::ptr::copy_nonoverlapping(source.Buffer, destination.as_mut_ptr(), count);
    }
    *copied = count as u16;
}

/// Append one record, overwriting the oldest when full.
pub(crate) unsafe fn ring_push(event: &SensorEvent) {
    // SAFETY: the spinlock is created before the notify routine runs.
    unsafe { call_unsafe_wdf_function_binding!(WdfSpinLockAcquire, EVENT_LOCK) };
    // SAFETY: the lock is held.
    unsafe {
        let ring = &mut *core::ptr::addr_of_mut!(RING);
        let slot = (ring.head + ring.count) % RING_CAPACITY;
        ring.events[slot] = *event;
        ring.pushed += 1;
        if ring.count < RING_CAPACITY {
            ring.count += 1;
        } else {
            ring.head = (ring.head + 1) % RING_CAPACITY;
            ring.overwritten += 1;
        }
    }
    // SAFETY: paired with the acquire above.
    unsafe { call_unsafe_wdf_function_binding!(WdfSpinLockRelease, EVENT_LOCK) };
}

/// `PsSetCreateProcessNotifyRoutineEx` callback: copy the create/exit record.
unsafe extern "C" fn process_notify(
    _process: PEPROCESS,
    process_id: HANDLE,
    create_info: PPS_CREATE_NOTIFY_INFO,
) {
    let mut event = SensorEvent::empty();
    event.version = SIGMACATCH_PROTOCOL_VERSION;
    event.pid = process_id as usize as u32;
    if !create_info.is_null() {
        event.kind = kind::PROCESS_CREATE;
        // SAFETY: `create_info` is valid for the duration of the callback.
        let info = unsafe { &*create_info };
        event.parent_pid = info.ParentProcessId as usize as u32;
        // The creation time the kernel recorded for the process. The create
        // notification carries none (`PS_CREATE_NOTIFY_INFO` has no time
        // field); it is read from the process object itself. The user-mode
        // mapper uses it as the event time when the process is already gone,
        // which it often is when the record is drained.
        // SAFETY: `_process` is the process being created, valid for the
        // duration of the callback.
        event.timestamp = unsafe { PsGetProcessCreateTimeQuadPart(_process) }.cast_unsigned();
        // `ImageFileName` and `CommandLine` are `PCUNICODE_STRING` here; both
        // may be null, and the strings are copied out immediately.
        // SAFETY: the pointers and their UNICODE_STRING values are valid for the
        // duration of the callback.
        unsafe {
            if !info.ImageFileName.is_null() {
                copy_wide(
                    &*info.ImageFileName,
                    &mut event.primary,
                    &mut event.primary_length,
                );
            }
            if !info.CommandLine.is_null() {
                copy_wide(
                    &*info.CommandLine,
                    &mut event.secondary,
                    &mut event.secondary_length,
                );
            }
        }
    } else {
        event.kind = kind::PROCESS_EXIT;
        // The callback carries no exit time; the kernel clock is read here, at
        // PASSIVE_LEVEL, so the record carries its own time like the others.
        let mut now = wdk_sys::LARGE_INTEGER::default();
        // SAFETY: the call only writes into the local `now`.
        unsafe { wdk_sys::ntddk::KeQuerySystemTimePrecise(&raw mut now) };
        // SAFETY: `LARGE_INTEGER` is a union and the call above filled `QuadPart`.
        event.timestamp = unsafe { now.QuadPart }.cast_unsigned();
    }
    // SAFETY: the callback runs at PASSIVE_LEVEL, where the spinlock is legal.
    unsafe { ring_push(&event) };
}

/// `ObRegisterCallbacks` pre-op: pass every handle operation through.
unsafe extern "C" fn process_access_pre_op(
    _context: PVOID,
    _information: POB_PRE_OPERATION_INFORMATION,
) -> OB_PREOP_CALLBACK_STATUS {
    OB_PREOP_SUCCESS
}

/// `ObRegisterCallbacks` post-op: report interesting process-handle access.
unsafe extern "C" fn process_access_post_op(
    _context: PVOID,
    information: POB_POST_OPERATION_INFORMATION,
) {
    // SAFETY: `information` is valid for the duration of the callback.
    let info = unsafe { &*information };
    // `Object` is the target process (PEPROCESS) for handle-create/duplicate.
    // SAFETY: `info` is live and `CreateHandleInformation` is the active
    // member for a handle operation.
    let granted = unsafe { (*info.Parameters).CreateHandleInformation.GrantedAccess };
    if granted & INTERESTING_ACCESS == 0 {
        return;
    }
    // SAFETY: both run in the opening process's context.
    let source_pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    let target_pid = unsafe { PsGetProcessId(info.Object as PEPROCESS) } as usize as u32;
    if source_pid == target_pid {
        return;
    }
    let mut event = SensorEvent::empty();
    event.version = SIGMACATCH_PROTOCOL_VERSION;
    event.kind = kind::PROCESS_ACCESS;
    event.pid = source_pid;
    event.parent_pid = target_pid;
    event.detail = granted;
    // SAFETY: the callback runs at PASSIVE_LEVEL, where the spinlock is legal.
    unsafe { ring_push(&event) };
}

/// `PsSetLoadImageNotifyRoutine` callback: image and driver loads.
unsafe extern "C" fn image_notify(
    full_image_name: PUNICODE_STRING,
    process_id: HANDLE,
    image_info: PIMAGE_INFO,
) {
    if full_image_name.is_null() {
        return;
    }
    let mut event = SensorEvent::empty();
    event.version = SIGMACATCH_PROTOCOL_VERSION;
    event.pid = process_id as usize as u32;
    // SAFETY: the callback arguments are valid for the callback's duration.
    unsafe {
        copy_wide(
            &*full_image_name,
            &mut event.primary,
            &mut event.primary_length,
        );
        // `SystemModeImage` (bit 8 of Properties) marks a kernel image. This
        // callback only fires on load; unloads come from `Kernel-Process`
        // (EID 507), see the `sigmacatch-input-etw` router.
        let properties = if image_info.is_null() {
            0
        } else {
            (*image_info).__bindgen_anon_1.Properties
        };
        event.kind = if properties & 0x100 != 0 {
            kind::DRIVER_LOAD
        } else {
            kind::IMAGE_LOAD
        };
        ring_push(&event);
    }
}

/// Guard so the thread notify routine is registered once.
static mut THREAD_NOTIFY_REGISTERED: bool = false;

/// Age below which a thread in `pid` is the process's own initial thread.
///
/// `CreateProcess` creates the first thread of the new process from the
/// parent's context, so the thread callback sees "creator != target" for every
/// process start. The window is generous because thread creation happens
/// microseconds after the process object exists.
const INITIAL_THREAD_WINDOW: i64 = 20_000_000; // 2 s in 100 ns units

/// True when `pid` was created less than [`INITIAL_THREAD_WINDOW`] ago.
unsafe fn is_fresh_process(pid: u32) -> bool {
    let mut process: PEPROCESS = core::ptr::null_mut();
    // SAFETY: the caller holds no reference; the object is dereferenced below.
    if unsafe { PsLookupProcessByProcessId(pid as HANDLE, &raw mut process) } != STATUS_SUCCESS {
        return false;
    }
    let created = unsafe { PsGetProcessCreateTimeQuadPart(process) };
    let mut now = wdk_sys::LARGE_INTEGER::default();
    // SAFETY: the call only writes into the local `now`.
    unsafe { wdk_sys::ntddk::KeQuerySystemTimePrecise(&raw mut now) };
    // SAFETY: the reference taken by `PsLookupProcessByProcessId` is released
    // exactly once.
    unsafe { wdk_sys::ntddk::ObfDereferenceObject(process.cast()) };
    // SAFETY: `LARGE_INTEGER` is a union and the call above filled `QuadPart`.
    let age = unsafe { now.QuadPart } - created;
    (0..INITIAL_THREAD_WINDOW).contains(&age)
}

/// `PsSetCreateThreadNotifyRoutine` callback: remote thread creation (EID 8).
///
/// The routine runs in the context of the thread that created the new one, so
/// a mismatch between the current process and the new thread's process is a
/// thread injected into another process. `StartAddress` is not available
/// through this callback, so those Sysmon fields stay absent.
unsafe extern "C" fn thread_notify(process_id: HANDLE, thread_id: HANDLE, create: BOOLEAN) {
    if create == 0 {
        return;
    }
    let target = process_id as usize as u32;
    // SAFETY: the callback runs in a thread context; the call only reads the current pid.
    let source = unsafe { PsGetCurrentProcessId() } as usize as u32;
    let thread = thread_id as usize as u32;
    if target <= 4 || source <= 4 || target == source || thread == target {
        return;
    }
    // A thread created in a process that has just come up is that process's
    // own first thread, created from the parent's context by `CreateProcess`.
    // SAFETY: the callback runs at PASSIVE_LEVEL, where the callee's process lookup is legal.
    if unsafe { is_fresh_process(target) } {
        return;
    }
    let mut event = SensorEvent::empty();
    event.version = SIGMACATCH_PROTOCOL_VERSION;
    event.kind = kind::PROCESS_REMOTE_THREAD;
    event.pid = source;
    event.parent_pid = target;
    event.detail = thread_id as usize as u32;
    // SAFETY: the ring lock exists by the time this callback can fire.
    unsafe { ring_push(&event) };
}

/// The WDM driver object, kept for `CmRegisterCallbackEx` (called from
/// `create_device`, called directly by `driver_entry` — there is no
/// `EvtDriverDeviceAdd`).
static mut WDM_DRIVER: *mut wdk_sys::DRIVER_OBJECT = core::ptr::null_mut();

/// `CmRegisterCallbackEx` cookie, released on unload.
static mut REGISTRY_COOKIE: wdk_sys::LARGE_INTEGER = wdk_sys::LARGE_INTEGER { QuadPart: 0 };
/// Guard so the registry callback is registered once.
static mut REGISTRY_REGISTERED: bool = false;

/// Registry altitude, between the file-system filters and the WDK samples.
const REGISTRY_ALTITUDE: &[u16] = &[
    b'3' as u16,
    b'8' as u16,
    b'5' as u16,
    b'2' as u16,
    b'0' as u16,
    b'0' as u16,
];

/// `CmRegisterCallbackEx` callback: registry key renames (EID 14).
///
/// The ETW provider has no rename record, so this is the only source. The old
/// path comes from `CmCallbackGetKeyObjectIDEx`, which returns the full key
/// name; `REG_RENAME_KEY_INFORMATION.NewName` is the new *leaf*, which the
/// mapper joins back onto the old parent.
unsafe extern "C" fn registry_notify(
    _context: PVOID,
    argument1: PVOID,
    argument2: PVOID,
) -> NTSTATUS {
    // `RegNtPreRenameKey` — the only class this callback acts on.
    if argument1 as usize as i32 != 4 || argument2.is_null() {
        return STATUS_SUCCESS;
    }
    // SAFETY: `argument2` is a REG_RENAME_KEY_INFORMATION for this class.
    let Some(info) =
        (unsafe { (argument2 as *const wdk_sys::_REG_RENAME_KEY_INFORMATION).as_ref() })
    else {
        return STATUS_SUCCESS;
    };
    let mut object_id: u64 = 0;
    let mut name: PCUNICODE_STRING = core::ptr::null();
    // SAFETY: the cookie is ours and `info.Object` is the key being renamed.
    let status = unsafe {
        CmCallbackGetKeyObjectIDEx(
            &raw mut REGISTRY_COOKIE,
            info.Object,
            &raw mut object_id,
            &raw mut name,
            0,
        )
    };
    if status != STATUS_SUCCESS || name.is_null() {
        return STATUS_SUCCESS;
    }
    // SAFETY: `name` was filled by the call above and released below.
    unsafe {
        if let Some(old) = name.as_ref() {
            let mut event = SensorEvent::empty();
            event.version = SIGMACATCH_PROTOCOL_VERSION;
            event.kind = kind::REGISTRY_RENAME;
            event.pid = PsGetCurrentProcessId() as usize as u32;
            copy_wide(old, &mut event.primary, &mut event.primary_length);
            // `NewName` is a pointer in the callback's structure.
            if let Some(new_name) = info.NewName.as_ref() {
                copy_wide(new_name, &mut event.secondary, &mut event.secondary_length);
            }
            ring_push(&event);
        }
        CmCallbackReleaseKeyObjectIDEx(name);
    }
    STATUS_SUCCESS
}

/// Register the process-access object callbacks.
fn register_ob_callbacks() -> NTSTATUS {
    let mut operation = OB_OPERATION_REGISTRATION {
        // SAFETY: `PsProcessType` is a kernel global initialized before driver load.
        ObjectType: unsafe { PsProcessType } as *mut POBJECT_TYPE,
        Operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
        PreOperation: Some(process_access_pre_op),
        PostOperation: Some(process_access_post_op),
    };
    let mut registration = OB_CALLBACK_REGISTRATION {
        Version: OB_FLT_REGISTRATION_VERSION as u16,
        OperationRegistrationCount: 1,
        Altitude: unicode_string(&ALTITUDE),
        RegistrationContext: core::ptr::null_mut(),
        OperationRegistration: &raw mut operation,
    };
    let mut handle: PVOID = core::ptr::null_mut();
    // SAFETY: the registration struct and operation outlive the call.
    let status = unsafe { ObRegisterCallbacks(&raw mut registration, &raw mut handle) };
    if status == STATUS_SUCCESS {
        // SAFETY: written before any callback can fire.
        unsafe { OB_REGISTRATION_HANDLE = handle };
    }
    status
}

/// Driver entry point, called by the I/O manager when the service starts.
///
/// KMDF requires the exported symbol to be named `DriverEntry`.
#[unsafe(link_section = "INIT")]
#[unsafe(export_name = "DriverEntry")]
extern "system" fn driver_entry(
    driver: &mut wdk_sys::DRIVER_OBJECT,
    registry_path: PCUNICODE_STRING,
) -> NTSTATUS {
    // SAFETY: written once, before `create_device` (called below) reads it.
    unsafe { WDM_DRIVER = driver as *mut wdk_sys::DRIVER_OBJECT };
    let mut config = WDF_DRIVER_CONFIG {
        Size: core::mem::size_of::<WDF_DRIVER_CONFIG>() as u32,
        EvtDriverUnload: Some(evt_driver_unload),
        ..WDF_DRIVER_CONFIG::default()
    };
    let mut driver_handle: WDFDRIVER = core::ptr::null_mut();

    // SAFETY: standard KMDF entry sequence; `driver` and `registry_path` come
    // from the I/O manager and stay valid for the call.
    let status = unsafe {
        call_unsafe_wdf_function_binding!(
            WdfDriverCreate,
            driver as PDRIVER_OBJECT,
            registry_path,
            WDF_NO_OBJECT_ATTRIBUTES,
            &raw mut config,
            &mut driver_handle,
        )
    };
    if status != STATUS_SUCCESS {
        println!("sigmacatch: WdfDriverCreate failed {status:#010X}");
        return status;
    }

    // SAFETY: `driver` is the I/O manager's object, valid for the load.
    let flt_status = unsafe { flt::register(driver as *mut wdk_sys::DRIVER_OBJECT) };
    if flt_status != STATUS_SUCCESS {
        // Temporary: surface the minifilter failure through `sc start`.
        println!("sigmacatch: FltRegisterFilter failed {flt_status:#010X}");
        return flt_status;
    }

    // A legacy `sc create type= kernel` service is not Plug-and-Play enumerated, so
    // `EvtDriverDeviceAdd` would never run: allocate the control device here.
    let sddl = unicode_string(&SDDL);
    // SAFETY: `driver_handle` came from `WdfDriverCreate`; the SDDL string is
    // copied by the call.
    let device_init = unsafe {
        call_unsafe_wdf_function_binding!(
            WdfControlDeviceInitAllocate,
            driver_handle,
            &raw const sddl
        )
    };
    if device_init.is_null() {
        println!("sigmacatch: WdfControlDeviceInitAllocate failed");
        return wdk_sys::STATUS_INSUFFICIENT_RESOURCES;
    }

    create_device(device_init)
}

/// Remove the notify routine before the driver is unloaded.
unsafe extern "C" fn evt_driver_unload(_driver: WDFDRIVER) {
    // SAFETY: removes the routine registered in `create_device`.
    unsafe {
        if NOTIFY_REGISTERED {
            let _ = PsSetCreateProcessNotifyRoutineEx(Some(process_notify), 1);
            NOTIFY_REGISTERED = false;
        }
        if THREAD_NOTIFY_REGISTERED {
            let _ = PsRemoveCreateThreadNotifyRoutine(Some(thread_notify));
            THREAD_NOTIFY_REGISTERED = false;
        }
        if REGISTRY_REGISTERED {
            let _ = CmUnRegisterCallback(REGISTRY_COOKIE);
            REGISTRY_REGISTERED = false;
        }
        if OB_REGISTERED {
            ObUnRegisterCallbacks(OB_REGISTRATION_HANDLE);
            OB_REGISTERED = false;
        }
        if IMAGE_NOTIFY_REGISTERED {
            let _ = PsRemoveLoadImageNotifyRoutine(Some(image_notify));
            IMAGE_NOTIFY_REGISTERED = false;
        }
        // Releases the fltmgr registration created in `driver_entry`.
        flt::unregister();
    }
}

/// Create the control device, its queue and lock, and register the notify
/// routine.
fn create_device(mut device_init: PWDFDEVICE_INIT) -> NTSTATUS {
    let name = unicode_string(&DEVICE_NAME);
    let link = unicode_string(&SYMBOLIC_LINK);

    // SAFETY: `device_init` is owned by KMDF for the duration of the callback.
    unsafe {
        let mut status = call_unsafe_wdf_function_binding!(
            WdfDeviceInitAssignName,
            device_init,
            &raw const name,
        );
        if status != STATUS_SUCCESS {
            println!("sigmacatch: WdfDeviceInitAssignName failed {status:#010X}");
            return status;
        }

        // Buffered I/O: the user-mode side sends and receives fixed small
        // structures, so the kernel copies them for us.
        call_unsafe_wdf_function_binding!(
            WdfDeviceInitSetIoType,
            device_init,
            _WDF_DEVICE_IO_TYPE::WdfDeviceIoBuffered,
        );

        let mut device: WDFDEVICE = core::ptr::null_mut();
        status = call_unsafe_wdf_function_binding!(
            WdfDeviceCreate,
            &raw mut device_init,
            WDF_NO_OBJECT_ATTRIBUTES,
            &mut device,
        );
        if status != STATUS_SUCCESS {
            println!("sigmacatch: WdfDeviceCreate failed {status:#010X}");
            return status;
        }

        status = call_unsafe_wdf_function_binding!(
            WdfDeviceCreateSymbolicLink,
            device,
            &raw const link,
        );
        if status != STATUS_SUCCESS {
            println!("sigmacatch: WdfDeviceCreateSymbolicLink failed {status:#010X}");
            return status;
        }

        // Default queue: every request reaches `evt_io_device_control`.
        let mut queue_config = WDF_IO_QUEUE_CONFIG {
            Size: core::mem::size_of::<WDF_IO_QUEUE_CONFIG>() as u32,
            DefaultQueue: u8::from(true),
            DispatchType: _WDF_IO_QUEUE_DISPATCH_TYPE::WdfIoQueueDispatchSequential,
            EvtIoDeviceControl: Some(evt_io_device_control),
            ..WDF_IO_QUEUE_CONFIG::default()
        };
        let mut queue: WDFQUEUE = core::ptr::null_mut();
        status = call_unsafe_wdf_function_binding!(
            WdfIoQueueCreate,
            device,
            &raw mut queue_config,
            WDF_NO_OBJECT_ATTRIBUTES,
            &mut queue,
        );
        if status != STATUS_SUCCESS {
            println!("sigmacatch: WdfIoQueueCreate failed {status:#010X}");
            return status;
        }

        // The spinlock and the notify routine must exist before any process
        // event can be produced, and only here is the device fully built.
        let mut lock: WDFSPINLOCK = core::ptr::null_mut();
        status = call_unsafe_wdf_function_binding!(
            WdfSpinLockCreate,
            WDF_NO_OBJECT_ATTRIBUTES,
            &mut lock
        );
        if status != STATUS_SUCCESS {
            println!("sigmacatch: WdfSpinLockCreate failed {status:#010X}");
            return status;
        }
        EVENT_LOCK = lock;

        if !NOTIFY_REGISTERED {
            let result = PsSetCreateProcessNotifyRoutineEx(Some(process_notify), 0);
            if result != STATUS_SUCCESS {
                println!("sigmacatch: PsSetCreateProcessNotifyRoutineEx failed {result:#010X}");
                return result;
            }
            NOTIFY_REGISTERED = true;
        }

        if !REGISTRY_REGISTERED {
            let altitude = UNICODE_STRING {
                Length: (REGISTRY_ALTITUDE.len() * 2) as u16,
                MaximumLength: (REGISTRY_ALTITUDE.len() * 2) as u16,
                Buffer: REGISTRY_ALTITUDE.as_ptr().cast_mut(),
            };
            let status = CmRegisterCallbackEx(
                Some(registry_notify),
                &raw const altitude,
                WDM_DRIVER as *mut core::ffi::c_void,
                core::ptr::null_mut(),
                &raw mut REGISTRY_COOKIE,
                core::ptr::null_mut(),
            );
            if status != STATUS_SUCCESS {
                println!("sigmacatch: CmRegisterCallbackEx failed {status:#010X}");
            } else {
                REGISTRY_REGISTERED = true;
            }
        }

        if !THREAD_NOTIFY_REGISTERED {
            let status = PsSetCreateThreadNotifyRoutine(Some(thread_notify));
            if status != STATUS_SUCCESS {
                println!("sigmacatch: PsSetCreateThreadNotifyRoutine failed {status:#010X}");
            } else {
                THREAD_NOTIFY_REGISTERED = true;
            }
        }

        // Start filtering only now: the first create callback needs the ring
        // lock (and the queue) to exist.
        let flt = flt::start();
        if flt != STATUS_SUCCESS {
            println!("sigmacatch: FltStartFiltering failed {flt:#010X}");
        }

        if !OB_REGISTERED {
            let result = register_ob_callbacks();
            if result != STATUS_SUCCESS {
                println!("sigmacatch: ObRegisterCallbacks failed {result:#010X}");
                return result;
            }
            OB_REGISTERED = true;
        }

        if !IMAGE_NOTIFY_REGISTERED {
            let result = PsSetLoadImageNotifyRoutine(Some(image_notify));
            if result != STATUS_SUCCESS {
                println!("sigmacatch: PsSetLoadImageNotifyRoutine failed {result:#010X}");
                return result;
            }
            IMAGE_NOTIFY_REGISTERED = true;
        }

        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicode_string_finds_null_terminator() {
        static BUF: [u16; 5] = [b'a' as u16, b'b' as u16, b'c' as u16, 0, b'x' as u16];
        let us = unicode_string(&BUF);
        assert_eq!(us.Length, 6); // 3 chars * 2
        assert_eq!(us.MaximumLength, 10); // 5 units * 2
    }

    #[test]
    fn unicode_string_without_null_uses_full_length() {
        static BUF: [u16; 3] = [b'a' as u16, b'b' as u16, b'c' as u16];
        let us = unicode_string(&BUF);
        assert_eq!(us.Length, 6);
        assert_eq!(us.MaximumLength, 6);
    }

    #[test]
    fn copy_wide_copies_and_truncates() {
        static SRC: [u16; 4] = [b'h' as u16, b'i' as u16, b'!' as u16, 0];
        let src = UNICODE_STRING {
            Length: 6, // "hi!" in UTF-16 code units (3 * 2 bytes)
            MaximumLength: 8,
            Buffer: SRC.as_ptr().cast_mut(),
        };
        let mut dest = [0u16; 1]; // only room for 1 char
        let mut copied = 0u16;
        // SAFETY: `SRC` outlives the call and `dest` holds the single copied unit.
        unsafe { copy_wide(&src, &mut dest, &mut copied) };
        assert_eq!(copied, 1);
        assert_eq!(dest[0], b'h' as u16);
    }

    #[test]
    fn copy_wide_null_buffer_is_noop() {
        let src = UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        };
        let mut dest = [0u16; 4];
        let mut copied = 99u16;
        // SAFETY: `src.Buffer` is null with zero length, so no source bytes are read.
        unsafe { copy_wide(&src, &mut dest, &mut copied) };
        assert_eq!(copied, 0);
        assert_eq!(dest, [0u16; 4]);
    }
}

/// IOCTL dispatch.
unsafe extern "C" fn evt_io_device_control(
    _queue: WDFQUEUE,
    request: WDFREQUEST,
    _output_buffer_length: usize,
    _input_buffer_length: usize,
    io_control_code: u32,
) {
    // SAFETY: KMDF owns the request for the duration of the callback.
    unsafe {
        if io_control_code == IOCTL_GET_VERSION {
            // The output buffer is written through WDF's own copy routine
            // rather than through a raw pointer: the pointer
            // `WdfRequestRetrieveOutputBuffer` returns is only valid under a
            // contract static analysis cannot see, and `WdfMemoryCopyFromBuffer`
            // enforces it at run time.
            let mut memory: WDFMEMORY = core::ptr::null_mut();
            let status = call_unsafe_wdf_function_binding!(
                WdfRequestRetrieveOutputMemory,
                request,
                &mut memory,
            );
            if status != STATUS_SUCCESS {
                call_unsafe_wdf_function_binding!(WdfRequestComplete, request, status);
                return;
            }
            let version: u32 = SIGMACATCH_PROTOCOL_VERSION;
            let status = call_unsafe_wdf_function_binding!(
                WdfMemoryCopyFromBuffer,
                memory,
                0,
                (&raw const version).cast_mut().cast::<core::ffi::c_void>(),
                core::mem::size_of::<u32>(),
            );
            if status != STATUS_SUCCESS {
                call_unsafe_wdf_function_binding!(WdfRequestComplete, request, status);
                return;
            }
            call_unsafe_wdf_function_binding!(
                WdfRequestCompleteWithInformation,
                request,
                STATUS_SUCCESS,
                core::mem::size_of::<u32>() as u64,
            );
            return;
        }

        if io_control_code == IOCTL_GET_STATS {
            let mut memory: WDFMEMORY = core::ptr::null_mut();
            let status = call_unsafe_wdf_function_binding!(
                WdfRequestRetrieveOutputMemory,
                request,
                &mut memory,
            );
            if status != STATUS_SUCCESS {
                call_unsafe_wdf_function_binding!(WdfRequestComplete, request, status);
                return;
            }
            call_unsafe_wdf_function_binding!(WdfSpinLockAcquire, EVENT_LOCK);
            // SAFETY: the lock is held, and the counters are plain values.
            let stats = {
                let ring = &*core::ptr::addr_of!(RING);
                SensorStats {
                    pushed: ring.pushed,
                    overwritten: ring.overwritten,
                    occupancy: ring.count as u64,
                }
            };
            call_unsafe_wdf_function_binding!(WdfSpinLockRelease, EVENT_LOCK);
            let status = call_unsafe_wdf_function_binding!(
                WdfMemoryCopyFromBuffer,
                memory,
                0,
                (&raw const stats).cast_mut().cast::<core::ffi::c_void>(),
                core::mem::size_of::<SensorStats>(),
            );
            if status != STATUS_SUCCESS {
                call_unsafe_wdf_function_binding!(WdfRequestComplete, request, status);
                return;
            }
            call_unsafe_wdf_function_binding!(
                WdfRequestCompleteWithInformation,
                request,
                STATUS_SUCCESS,
                core::mem::size_of::<SensorStats>() as u64,
            );
            return;
        }

        if io_control_code == IOCTL_READ_EVENTS {
            let mut buffer: *mut core::ffi::c_void = core::ptr::null_mut();
            let mut length: usize = 0;
            let status = call_unsafe_wdf_function_binding!(
                WdfRequestRetrieveOutputBuffer,
                request,
                core::mem::size_of::<SensorEvent>(),
                &mut buffer,
                &mut length,
            );
            if status != STATUS_SUCCESS {
                call_unsafe_wdf_function_binding!(WdfRequestComplete, request, status);
                return;
            }
            if buffer.is_null() {
                call_unsafe_wdf_function_binding!(
                    WdfRequestComplete,
                    request,
                    STATUS_INVALID_PARAMETER,
                );
                return;
            }
            // SAFETY: non-null, and `capacity` bounds every write below.
            let output = buffer.cast::<SensorEvent>();
            let capacity = length / core::mem::size_of::<SensorEvent>();

            call_unsafe_wdf_function_binding!(WdfSpinLockAcquire, EVENT_LOCK);
            // SAFETY: the lock is held.
            let ring = &mut *core::ptr::addr_of_mut!(RING);
            let count = ring.count.min(capacity);
            // Drain the oldest `count` records.
            for index in 0..count {
                let source = ring.events[(ring.head + index) % RING_CAPACITY];
                // SAFETY: `index < count <= capacity`, so the slot is inside
                // the buffer WDF handed us.
                output.add(index).write(source);
            }
            ring.head = (ring.head + count) % RING_CAPACITY;
            ring.count -= count;
            call_unsafe_wdf_function_binding!(WdfSpinLockRelease, EVENT_LOCK);

            call_unsafe_wdf_function_binding!(
                WdfRequestCompleteWithInformation,
                request,
                STATUS_SUCCESS,
                (count * core::mem::size_of::<SensorEvent>()) as u64,
            );
            return;
        }

        call_unsafe_wdf_function_binding!(
            WdfRequestComplete,
            request,
            STATUS_INVALID_DEVICE_REQUEST,
        );
    }
}
