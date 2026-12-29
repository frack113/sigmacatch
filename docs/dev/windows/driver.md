# Kernel driver

<!-- markdownlint-configure-file { "MD046": { "style": "fenced" } } -->
<!-- markdownlint-disable MD046 -->
!!! danger "Lab only — never in production"
    The sigmacatch kernel driver is an experimental, home-made driver. It is
    **not** signed by Microsoft, not certified, and comes with **no guarantee
    that it will not crash or damage the operating system**: a kernel bug is a
    blue screen. Loading it requires test-signing, which lowers the security
    of the whole host.

    Use it only on a lab machine you can lose, ideally a VM restored from a
    snapshot. **Do not install it on a production host.** The project
    supports no other use.
<!-- markdownlint-enable MD046 -->

`sensor/windows/` is a KMDF driver whose crate is outside the cargo workspace
(its `protocol/` sub-crate is a workspace member), built by
`.github/workflows/driver.yml` on a `windows-latest` runner (WDK + LLVM). It
supplies what user-mode ETW cannot reach and publishes Sysmon-schema events
through a versioned ring buffer that the collector drains on
`\\.\sigmacatch`.

The per-id result is [Sysmon coverage](coverage.md); the event-by-event
implementation notes are [Driver events](driver-events.md); how it was verified is in [Measurements](evidence.md#vm-validation).

## Why the driver replaces Sysmon

The driver delivers the sigmacatch taxonomy — the Sysmon-schema ids plus the
5xx extensions — in place of Sysmon, for the ids user mode cannot reach.

The project exists **to produce Sysmon-schema telemetry on hosts that do not
have Sysmon**. "Hosts without Sysmon" is therefore the target environment, not
an edge case: relying on Sysmon's channel for EID 10/17/18/2/15/26 would
defeat the purpose.

Two layers, same output:

- **User-mode path (`etw`)** — no driver, no signature, works on any elevated
  Windows host: ETW kernel providers + live-process facts. It produces EID 1
  (live process), 3, 12/13, 19/20/21, 22, 25, 500, 507 and 511. This stays the
  portable fallback and the reference the driver output is compared against.
- **Driver path (`driver`)** — a `sigmacatch` kernel component that closes what
  user mode cannot: EID 1/5 (process), 2 (creation time), 6/7 (image and driver
  load), 8 (remote thread), 9 (raw read), 10 (`GrantedAccess`), 11/15/17/18/
  23/26 (files, streams, pipes, deletes), 14 (key rename), 29 (PE written),
  503-506 (rename/chmod/chown/truncate) and 509/510 (open for write, write).
  With the driver loaded, the ETW **main** session alone still runs (network,
  DNS, WMI, registry 12/13, image/driver unload):
  `crates/sigmacatch/src/orchestrators/windows.rs` starts one process source, the two
  producers share the pid→image cache, and nothing is reported twice.

Constraints accepted up front:

- the WDK is **not** in the `cargo xwin` chain: the driver builds on a Windows
  host (or a Windows CI runner) with the WDK, in its own crate outside this
  workspace, like `sensor/ebpf`;
- every build needs its own signature; the project does not sign it, so
  every host test-signs it (`bcdedit /set testsigning on`, Secure Boot off,
  self-signed cert) — see [Distribution](#distribution);
- a kernel bug is a BSOD, so the driver never becomes a hard dependency: the
  user-mode path keeps working when the driver is absent, refused by HVCI, or
  not loaded.

## How the pieces fit

```text
sensor/windows/                 # kernel sensor (outside the workspace)
├── src/lib.rs                    # DriverEntry, control device \Device\sigmacatch,
│                                 #   IOCTLs, ring buffer, process/image/thread/registry callbacks
├── src/flt.rs                    # hand-written fltmgr FFI + minifilter (file/pipe events)
└── protocol/                     # sigmacatch-driver-protocol, workspace member
    └── src/protocol.rs           # wire record + IOCTLs (v7), shared with the client

crates/collector/etw-common/src/ # sigmacatch-input-etw-common: NT paths,
                                 #   signature and PE version helpers
crates/collector/etw-driver/src/lib.rs  # client: open device, check version,
                                         #   drain IOCTL_READ_EVENTS, map kind → Sysmon event
```

The ring record is kind-tagged: one fixed layout carries every event, and the
mapping to a Sysmon id happens in user mode. The version check is one-sided:
the collector compares the version `IOCTL_GET_VERSION` returns with its own protocol version
(`is_available`, then again in the producer), logs a warning and disables the
driver path so the run continues on ETW alone. The driver does not validate the
client; it only stamps every record with the version it was built for.

## Protocol at a glance

<!-- markdownlint-disable MD033 -->
<iframe src="../../media/interactive/driver-protocol.html?embed=1" loading="lazy"
        title="Kernel driver and collector protocol, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:879/888;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*Kernel callbacks and the minifilter append kind-tagged records to the ring
buffer; the user-mode client drains them over IOCTLs and maps each kind to a
Sysmon event.*

## Build and load

On a Windows host with WDK 10.0.22621, LLVM 17.0.6 and the Visual Studio C++
workload:

```pwsh
cargo build --locked --release --target x86_64-pc-windows-msvc   # inside sensor/windows/
```

The artifact is `sigmacatch_driver.dll`; rename it to `.sys` for the service.
Loading needs test-signing (`bcdedit /set testsigning on`, Secure Boot off, a
self-signed certificate). The [Dev VM](vm.md) automates the loop with a
maintainer-local script, and [Build](../build.md#kernel-driver) has the
collector-side features.

## Distribution

The driver is not signed by Microsoft, and the project does not plan to sign
it. A Microsoft signature needs an EV code-signing certificate and a Partner
Center account; attestation signing then loads on Windows 10/11 desktop only,
while Windows Server 2016 and later accept only HLK-tested filter drivers
([driver signing offerings](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings)).
The supported path is a test-signed driver on a host you control:

- each release attaches `sigmacatch_driver.sys`: the image the `Driver`
  workflow builds with its pinned WDK and LLVM, **unsigned**, with
  `sigmacatch_driver.sys.sha256` and a Sigstore `sigmacatch_driver.sys.bundle`
  like the other release binaries;
- or build it locally, see [Build and load](#build-and-load).

Then, elevated, on a **lab** host whose Secure Boot is off in the firmware
(the same steps as the [test VM validation](evidence.md)) — take a snapshot
first:

```pwsh
bcdedit /set testsigning on   # then reboot

# A self-signed code-signing certificate, trusted on this host only
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=sigmacatch test' `
    -CertStoreLocation Cert:\LocalMachine\My
Export-Certificate -Cert $cert -FilePath sigmacatch-test.cer
Import-Certificate -FilePath sigmacatch-test.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath sigmacatch-test.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
Set-AuthenticodeSignature -FilePath C:\sigmacatch\sigmacatch_driver.sys -Certificate $cert `
    -HashAlgorithm SHA256

# Service, plus the minifilter instance (altitude 380000)
sc.exe create sigmacatch type= kernel start= demand binPath= C:\sigmacatch\sigmacatch_driver.sys
$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services\sigmacatch'
New-Item "$svc\Instances\sigmacatch Instance" -Force | Out-Null
Set-ItemProperty "$svc\Instances" -Name DefaultInstance -Value 'sigmacatch Instance'
Set-ItemProperty "$svc\Instances\sigmacatch Instance" -Name Altitude -Value '380000'
Set-ItemProperty "$svc\Instances\sigmacatch Instance" -Name Flags -Value 0 -Type DWord
sc.exe start sigmacatch
```

`sigmacatch-windows-etw.exe` then uses the driver; without it, the run
continues on native ETW.

To remove it: `sc.exe stop sigmacatch`, `sc.exe delete sigmacatch`, delete the
`CN=sigmacatch test` certificate from the `My`, `Root` and `TrustedPublisher`
stores of `LocalMachine` (its private key would let any local administrator
sign code this host trusts), then `bcdedit /set testsigning off` and reboot.
