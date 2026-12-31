# Telemetry coverage

Which Sigma log sources sigmacatch can feed, on every platform and in every
mode, against the log sources the SigmaHQ rules use. The per-source pages give
the machinery ([Windows](windows/index.md), [Linux](linux/index.md),
[macOS](macos/index.md), [Collectors](collectors/index.md)); this page is the
inventory.

The counts come from the SigmaHQ clone at `e1471b4cc` (`rules/` and
`rules-emerging-threats/`): 3637 rules carry a log source, on 136 distinct
log sources. 3068 of these rules sit on a log source that at least one mode
can capture; the rest sit on products no mode reads (cloud, network devices,
applications).

## Modes

| Mode | Platform | Sources of sigmacatch | Cargo feature | Needs |
|---|---|---|---|---|
| Windows native | Windows | Event Log channels, native ETW | `winevt`, `etw` | an elevated token for the ETW session |
| Windows with Sysmon | Windows | Event Log channels, including the Sysmon channel | `winevt` | Sysmon installed on the host |
| Windows with the driver | Windows | Event Log channels, ETW main session, kernel driver | `winevt`, `etw`, `driver` | an elevated token, the driver service loaded |
| Linux native | Linux | auditd, builtin syslog | `auditd`, `builtin` | read access to the tailed files |
| Linux with Sysmon | Linux | auditd, builtin syslog, Sysmon tail | `auditd`, `builtin`, `sysmon` | Sysmon for Linux writing to syslog |
| Linux with the sensor | Linux | auditd, builtin syslog, eBPF probe | `auditd`, `builtin`, `ebpf` | root or `CAP_BPF`+`CAP_PERFMON`, a kernel with BTF |
| macOS | macOS | Endpoint Security | `macos` | root; the `eslogger` backend works without the Apple entitlement |

Windows runs exactly one process source: the kernel driver when its service is
loaded, otherwise the ETW process session. Linux makes the eBPF sensor and the
Sysmon tail alternatives in the same way (`--inputs` refuses both together).
In the "with Sysmon" modes, sigmacatch reads the events that Sysmon writes.

## How to read the tables

| Cell | Meaning |
|---|---|
| `ETW`, `driver`, `user mode` | sigmacatch produces the event itself, live, under the `sigmacatch` provider with the Sysmon event ids and field names |
| `channel` | sigmacatch reads the Windows Event Log channel the rule names. Only what the channel held at the start of sigmacatch is read: events written later are not collected until the next start ([#276](https://github.com/frack113/sigmacatch/issues/276)). The channel must also exist and be enabled on the host. |
| `yes` | the Linux source is tailed live: auditd, a syslog file, or the Sysmon tail |
| `any` | the rule names neither a category nor a service, so every event of the product can match |
| `no` | no event of that log source reaches the engine in this mode |
| Sysmon column | what Sysmon wrote, which depends on the Sysmon configuration of the host; not measured by sigmacatch |

## Windows log sources

| Product | Log source | Rules | Windows native | Windows with Sysmon | Windows with the driver | Linux native | Linux with Sysmon | Linux with the sensor | macOS |
|---|---|---|---|---|---|---|---|---|---|
| windows | no category, no service | 1 | any | any | any | no | no | no | no |
| windows | `application` (Application) | 32 | channel | channel | channel | no | no | no | no |
| windows | `applocker` (AppLocker (4 channels)) | 2 | channel | channel | channel | no | no | no | no |
| windows | `appmodel-runtime` (AppModel-Runtime/Admin) | 1 | channel | channel | channel | no | no | no | no |
| windows | `appxdeployment-server` (AppXDeploymentServer/Operational) | 9 | channel | channel | channel | no | no | no | no |
| windows | `appxpackaging-om` (AppxPackaging/Operational) | 1 | channel | channel | channel | no | no | no | no |
| windows | `bits-client` (Bits-Client/Operational) | 7 | channel | channel | channel | no | no | no | no |
| windows | `capi2` (CAPI2/Operational) | 1 | channel | channel | channel | no | no | no | no |
| windows | `certificateservicesclient-lifecycle-system` (CertificateServicesClient-Lifecycle-System/Operational) | 1 | channel | channel | channel | no | no | no | no |
| windows | `codeintegrity-operational` (CodeIntegrity/Operational) | 10 | channel | channel | channel | no | no | no | no |
| windows | `diagnosis-scripted` (Diagnosis-Scripted/Operational) | 1 | channel | channel | channel | no | no | no | no |
| windows | `dns-client` (DNS Client Events/Operational) | 6 | channel | channel | channel | no | no | no | no |
| windows | `dns-server` (DNS Server) | 2 | channel | channel | channel | no | no | no | no |
| windows | `dns-server-analytic` (DNS-Server/Analytical) | 1 | channel | channel | channel | no | no | no | no |
| windows | `driver-framework` (DriverFrameworks-UserMode/Operational) | 1 | channel | channel | channel | no | no | no | no |
| windows | `firewall-as` (Windows Firewall With Advanced Security/Firewall) | 8 | channel | channel | channel | no | no | no | no |
| windows | `iis-configuration` (IIS Configuration/Operational) | 4 | channel | channel | channel | no | no | no | no |
| windows | `ldap` (LDAP-Client/Debug) | 1 | channel | channel | channel | no | no | no | no |
| windows | `lsa-server` (LSA/Operational) | 1 | channel | channel | channel | no | no | no | no |
| windows | `microsoft-servicebus-client` (Microsoft-ServiceBus-Client/Operational ¹) | 1 | channel | channel | channel | no | no | no | no |
| windows | `msexchange-management` (MSExchange Management) | 8 | channel | channel | channel | no | no | no | no |
| windows | `ntlm` (NTLM/Operational) | 3 | channel | channel | channel | no | no | no | no |
| windows | `openssh` (OpenSSH/Operational) | 1 | channel | channel | channel | no | no | no | no |
| windows | `powershell-classic` (Windows PowerShell) | 3 | channel | channel | channel | no | no | no | no |
| windows | `printservice-admin` (PrintService/Admin) | 1 | channel | channel | channel | no | no | no | no |
| windows | `printservice-operational` (PrintService/Operational) | 1 | channel | channel | channel | no | no | no | no |
| windows | `security` (Security) | 165 | channel | channel | channel | no | no | no | no |
| windows | `security-mitigations` (Security-Mitigations (2 channels)) | 2 | channel | channel | channel | no | no | no | no |
| windows | `shell-core` (Shell-Core/Operational) | 1 | channel | channel | channel | no | no | no | no |
| windows | `smbclient-connectivity` (SmbClient/Connectivity ²) | 1 | channel | channel | channel | no | no | no | no |
| windows | `smbclient-security` (SmbClient/Security) | 1 | channel | channel | channel | no | no | no | no |
| windows | `smbserver-connectivity` (SmbServer/Connectivity ²) | 1 | channel | channel | channel | no | no | no | no |
| windows | `sysmon` (Microsoft-Windows-Sysmon/Operational) | 4 | channel | channel | channel | no | no | no | no |
| windows | `system` (System) | 74 | channel | channel | channel | no | no | no | no |
| windows | `taskscheduler` (TaskScheduler/Operational) | 4 | channel | channel | channel | no | no | no | no |
| windows | `terminalservices-localsessionmanager` (TerminalServices-LocalSessionManager/Operational) | 1 | channel | channel | channel | no | no | no | no |
| windows | `windefend` (Microsoft-Windows-Windows Defender/Operational) | 17 | channel | channel | channel | no | no | no | no |
| windows | `wmi` (Microsoft-Windows-WMI-Activity/Operational) | 2 | channel | channel | channel | no | no | no | no |
| windows | **`create_remote_thread`** | 12 | no | channel | driver | no | no | no | no |
| windows | `create_stream_hash` | 9 | no | channel | driver | no | no | no | no |
| windows | **`dns_query`** | 29 | ETW | channel | ETW | no | no | no | no |
| windows | `driver_load` | 10 | no | channel | driver | no | no | no | no |
| windows | `file_access` | 7 | no | channel | no | no | no | no | no |
| windows | **`file_change`** | 1 | no | channel | driver | no | no | no | no |
| windows | **`file_delete`** | 13 | no | channel | driver | no | no | no | no |
| windows | **`file_event`** | 212 | no | channel | driver | no | no | no | no |
| windows | **`file_executable_detected`** | 1 | no | channel | user mode | no | no | no | no |
| windows | `file_rename` | 1 | no | channel | extension 503 | no | no | no | no |
| windows | **`image_load`** | 116 | no | channel | driver | no | no | no | no |
| windows | **`network_connection`** | 53 | ETW | channel | ETW | no | no | no | no |
| windows | **`pipe_created`** | 19 | no | channel | driver | no | no | no | no |
| windows | **`process_access`** | 25 | no | channel | driver | no | no | no | no |
| windows | **`process_creation`** | 1368 | ETW | channel | driver | no | no | no | no |
| windows | `process_tampering` | 1 | ETW | channel | driver | no | no | no | no |
| windows | `ps_classic_provider_start` (Windows PowerShell) | 1 | channel | channel | channel | no | no | no | no |
| windows | **`ps_classic_start`** (Windows PowerShell) | 9 | channel | channel | channel | no | no | no | no |
| windows | `ps_module` (PowerShell/Operational) | 33 | channel | channel | channel | no | no | no | no |
| windows | `ps_script` (PowerShell/Operational) | 169 | channel | channel | channel | no | no | no | no |
| windows | **`raw_access_thread`** | 1 | no | channel | driver | no | no | no | no |
| windows | **`registry_add`** | 3 | ETW | channel | driver | no | no | no | no |
| windows | **`registry_delete`** | 10 | ETW | channel | driver | no | no | no | no |
| windows | `registry_event` | 39 | ETW (add, set, delete) | channel | driver | no | no | no | no |
| windows | **`registry_set`** | 222 | ETW | channel | driver | no | no | no | no |
| windows | `sysmon_error` | 1 | none | channel | none | no | no | no | no |
| windows | `sysmon_status` | 1 | none | channel | none | no | no | no | no |
| windows | `wmi_event` | 3 | ETW | channel | ETW | no | no | no | no |

¹ `microsoft-servicebus-client` is the service name of the SigmaHQ rules;
  sigmacatch's channel table names it `servicebus-client`
  (`crates/common/core/src/exchange/logsource_tables.rs`). Whether a rule of
  this service resolves its channel has not been checked.
² These two services have no entry in sigmacatch's channel table: no channel
  is read for them.

`extension 503` in the `file_rename` row means the rename is a sigmacatch
extension with no Sysmon category; the stock `file_rename` rule does not match
it.

## Linux and macOS log sources

| Product | Log source | Rules | Windows native | Windows with Sysmon | Windows with the driver | Linux native | Linux with Sysmon | Linux with the sensor | macOS |
|---|---|---|---|---|---|---|---|---|---|
| linux | no category, no service | 16 | no | no | no | any | any | any | no |
| linux | **`service: auditd`** | 54 | no | no | no | yes | yes | yes | no |
| linux | `service: auth` | 1 | no | no | no | yes | yes | yes | no |
| linux | `service: clamav` | 1 | no | no | no | yes | yes | yes | no |
| linux | `service: cron` | 1 | no | no | no | yes | yes | yes | no |
| linux | `service: guacamole` | 1 | no | no | no | yes | yes | yes | no |
| linux | `service: sshd` | 3 | no | no | no | yes | yes | yes | no |
| linux | `service: sudo` | 1 | no | no | no | yes | yes | yes | no |
| linux | `service: syslog` | 2 | no | no | no | yes | yes | yes | no |
| linux | `service: vsftpd` | 1 | no | no | no | yes | yes | yes | no |
| linux | **`file_event`** | 16 | no | no | no | no | yes | yes | no |
| linux | **`network_connection`** | 5 | no | no | no | no | yes | yes | no |
| linux | **`process_creation`** | 143 | no | no | no | no | yes | yes | no |
| macos | **`file_event`** | 4 | no | no | no | no | no | no | yes |
| macos | **`process_creation`** | 69 | no | no | no | no | no | no | yes |

`service: auth` and `service: sudo` come from the tailed syslog files; a
line tagged with a known program keeps its own service (`sshd`, `sudo`, …).

## Log sources no mode captures

| Product | Rules | Log sources |
|---|---|---|
| no product | 167 | category `antivirus`; category `database`; category `dns`; category `firewall`; category `proxy`; category `webserver`; service `apache`; service `nginx` |
| `azure` | 123 | service `activitylogs`; service `auditlogs`; service `pim`; service `riskdetection`; service `signinlogs` |
| `aws` | 58 | service `cloudtrail` |
| `gcp` | 26 | service `gcp.audit`; service `google_workspace.admin`; service `google_workspace.login` |
| `zeek` | 24 | service `dce_rpc`; service `dns`; service `http`; service `kerberos`; service `rdp`; service `smb_files`; service `x509` |
| `opencanary` | 24 | category `application` |
| `okta` | 22 | service `okta` |
| `m365` | 19 | service `audit`; service `exchange`; service `threat_detection`; service `threat_management` |
| `cisco` | 17 | service `aaa`; service `bgp`; service `duo`; service `ldp`; service `syslog` |
| `rpc_firewall` | 17 | category `application` |
| `kubernetes` | 16 | category `application`, service `audit`; service `audit` |
| `github` | 15 | service `audit` |
| `bitbucket` | 14 | service `audit` |
| `fortigate` | 7 | service `event` |
| `jvm` | 5 | category `application` |
| `onelogin` | 2 | service `onelogin.events` |
| `paloalto` | 2 | category `appliance`, service `globalprotect`; category `file_event`, service `globalprotect` |
| `spring` | 2 | category `application` |
| `huawei` | 1 | service `bgp` |
| `juniper` | 1 | service `bgp` |
| `fortios` | 1 | service `sslvpnd` |
| `ruby_on_rails` | 1 | category `application` |
| `python` | 1 | category `application` |
| `sql` | 1 | category `application` |
| `velocity` | 1 | category `application` |
| `nodejs` | 1 | category `application` |
| `django` | 1 | category `application` |

These products are outside what an endpoint collector reads: cloud audit
logs, identity providers, network and security devices, web servers and
application frameworks. sigmacatch has no input for them.

## What each mode delivers

### Windows

- **native ETW** builds the process creation from the live process: the
  command line and the user are read from the process itself, so a
  fast-exiting process may lack them.
- **the driver** reports NT paths (`\??\C:\…` for `Image`,
  `\Device\HarddiskVolume…\…` for `TargetFilename`); the ETW sessions report
  DOS paths (`C:\Windows\…`). `User` is `DOMAIN\user` on process and network
  events and absent on the DNS and file create events. Registry events name
  the key under `HKU\<SID>`, not `HKCU`.
- `ProcessGuid` and `LogonGuid` are absent everywhere by design, and a
  catalog-signed image carries no `Signature`. The event-by-event comparison
  with Sysmon is in [Sysmon coverage](windows/coverage.md).

### Linux

- **auditd** events carry `type` and the record fields (`a0`, `a1`, `argc`
  for `EXECVE`; `acct`, `res`, `uid`, `auid`, `exe` elsewhere). The rules
  need auditd to log the executions of the user: the test VM does
  (`-a always,exit -S execve -F key=exec`).
- **builtin syslog** events carry `message`, `program` and an optional
  `host`; the Sigma `service` comes from the program tag or from the tailed
  file.
- **the eBPF sensor and the Sysmon tail** both deliver the Sysmon schema, so
  one rule matches either. `Image` differs: the sensor reports the path as
  typed by the caller (`/bin/echo`), Sysmon for Linux and auditd report the
  resolved path (`/usr/bin/echo`). The sensor adds the namespaces and the
  cgroup of the process to its events.

### macOS

The events are flat JSON with the Sigma field names, under `product: macos`.

- **`exec`** carries `Image`, `CommandLine`, `ParentImage`, `User`,
  `ProcessId`, `ParentProcessId` and `UserId`. On every `exec` event
  `ParentProcessId` equals `ProcessId`; only `ParentImage` carries the parent.
- **file events** (`create`, `unlink`, `rename`) carry `Image`,
  `TargetFilename` and `SourceFilename`, and no `CommandLine` or
  `ParentImage`. Paths are canonical (`/private/tmp/…` for `/tmp/…`).
- The sensor also sees **`setuid`, `sudo`, kernel extension load and console
  login**, which carry no Sigma category, so no SigmaHQ log source names
  them. `open` and `write` are not subscribed by default.

## State of the measurement round at 0.13.0

The diagnostics measurement round (`diags/` in the repository) fires one marked
event per rule on the test VMs and writes its regression data when the event
was captured with the fields the rule expects. The count below is the number
of rules whose regression data a live round wrote.

| Platform | Mode | Written | Stays active | Defect that explains a missing entry |
|---|---|---|---|---|
| macOS 26 x86_64, macOS 27 arm64 | `eslogger` backend, root | 11 of 11 | the control rule | none |
| AlmaLinux 10 | eBPF sensor, root (the payload as root too) | 14 of 14 | the control rule | none |
| AlmaLinux 10 | Sysmon tail, regular user | 7 of 14 | the control rule and the 7 rules the Sysmon configuration of the VM does not report | none: the configuration of the VM reports neither the file create nor the seven newer events |
| Windows 11 | driver and ETW main session, elevated | 18 of 19 (driver built since the process time fix, #282) | the control rule and the registry key rename | the driver reports no event for the key rename; the PowerShell channel entry comes from the replay of an earlier run only ([#276](https://github.com/frack113/sigmacatch/issues/276)) |
| Windows 11 | ETW process and main sessions, elevated | 7 of 7 | the control rule and the 13 rules that need the driver | none: the other rules need the kernel driver |

A Windows round is clean only on a VM started since the previous payload: at
its next start sigmacatch reads the Event Log channels again and evaluates the
previous payload's events. The driver service cannot be stopped once loaded;
the VM has to be restarted to leave driver mode.

Two more findings of these runs are tracked:
`regression.files_written` omits the files of the correlation entry
([#279](https://github.com/frack113/sigmacatch/issues/279)), and the `session`
line of the diagnostics file names the eBPF probe `sysmon`, like the Sysmon
tail, so the mode of a Linux run is not read from `sources`.

## Log sources exercised by the round

The round wrote a sample for these log sources, marked in bold in the tables:

- Windows: `process_creation`, `network_connection`, `dns_query`,
  `file_event`, `file_change`, `file_delete`, `file_executable_detected`,
  `image_load`, `pipe_created`, `process_termination`, `process_access`,
  `create_remote_thread`, `raw_access_thread`, `registry_add`,
  `registry_set` and `registry_delete`. The PowerShell channel start is
  written through the replay of an earlier run only.
- Linux: `process_creation`, `process_termination`, `network_connection`,
  `dns_query`, `file_event`, `file_delete`, `file_rename` (the sigmacatch
  extension) and `service: auditd`.
- macOS: `process_creation`, `file_event` and `file_rename`.

The round also fired the sigmacatch extensions that have a category
(`file_chmod`, `network_listen` on Linux), an `event_count` correlation on the
three platforms, a `temporal` and a `temporal_ordered` correlation on macOS,
and a `sudo` event on macOS, which carries no category.

Every other log source marked as captured was not exercised by a round.
