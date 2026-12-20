// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Static Windows logsource tables: channel ↔ service, category, provider.
//!
//! Every logsource mapping table lives here, the single source of truth the
//! detection engine's channel resolver reads.

/// Channel → Sigma service name.
pub static CHANNEL_TO_SERVICE: phf::Map<&'static str, &'static str> = phf::phf_map! {
    "Application" => "application",
    "System" => "system",
    "Security" => "security",
    "Microsoft-Windows-Sysmon/Operational" => "sysmon",
    "Linux-Sysmon/Operational" => "sysmon",
    "sigmacatch/Operational" => "sysmon",
    "DNS Server" => "dns-server",
    "Microsoft-Windows-DNS-Server/Analytical" => "dns-server-analytic",
    "Microsoft-Windows-DNS-Server/Audit" => "dns-server-audit",
    "Microsoft-Windows-DNS Client Events/Operational" => "dns-client",
    "Microsoft-Windows-DHCP-Server/Operational" => "dhcp",
    "Microsoft-Windows-DriverFrameworks-UserMode/Operational" => "driver-framework",
    "Microsoft-Windows-Hyper-V-Worker" => "hyper-v-worker",
    "Microsoft-IIS-Configuration/Operational" => "iis-configuration",
    "Microsoft-Windows-Kernel-EventTracing" => "kernel-event-tracing",
    "Microsoft-Windows-Kernel-ShimEngine/Operational" => "kernel-shimengine",
    "Microsoft-Windows-Kernel-ShimEngine/Diagnostic" => "kernel-shimengine",
    "Microsoft-Windows-LDAP-Client/Debug" => "ldap",
    "Microsoft-Windows-LSA/Operational" => "lsa-server",
    "Microsoft-Windows-NTLM/Operational" => "ntlm",
    "Microsoft-Windows-Ntfs/Operational" => "ntfs",
    "OpenSSH/Operational" => "openssh",
    "Microsoft-Windows-PrintService/Admin" => "printservice-admin",
    "Microsoft-Windows-PrintService/Operational" => "printservice-operational",
    "Microsoft-Windows-AppLocker/EXE and DLL" => "applocker",
    "Microsoft-Windows-AppLocker/MSI and Script" => "applocker",
    "Microsoft-Windows-AppLocker/Packaged app-Deployment" => "applocker",
    "Microsoft-Windows-AppLocker/Packaged app-Execution" => "applocker",
    "Microsoft-Windows-AppModel-Runtime/Admin" => "appmodel-runtime",
    "Microsoft-Windows-AppXDeploymentServer/Operational" => "appxdeployment-server",
    "Microsoft-Windows-AppxPackaging/Operational" => "appxpackaging-om",
    "Microsoft-Windows-Application-Experience/Program-Telemetry" => "application-experience",
    "Microsoft-Windows-Application-Experience/Program-Compatibility-Assistant" => "application-experience",
    "Microsoft-Windows-BitLocker/BitLocker Management" => "bitlocker",
    "Microsoft-Windows-Bits-Client/Operational" => "bits-client",
    "Microsoft-Windows-CAPI2/Operational" => "capi2",
    "Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational" => "certificateservicesclient-lifecycle-system",
    "Microsoft-Windows-CodeIntegrity/Operational" => "codeintegrity-operational",
    "Microsoft-Windows-SENSE/Operational" => "sense",
    "Microsoft-ServiceBus-Client/Operational" => "servicebus-client",
    "Microsoft-ServiceBus-Client/Admin" => "servicebus-client",
    "Microsoft-Windows-Shell-Core/Operational" => "shell-core",
    "Microsoft-Windows-Security-Mitigations/Kernel Mode" => "security-mitigations",
    "Microsoft-Windows-Security-Mitigations/User Mode" => "security-mitigations",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" => "terminalservices-localsessionmanager",
    "Microsoft-Windows-VHDMP/Operational" => "vhdmp",
    "Microsoft-Windows-Windows Defender/Operational" => "windefend",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall" => "firewall-as",
    "Microsoft-Windows-Diagnosis-Scripted/Operational" => "diagnosis-scripted",
    "MSExchange Management" => "msexchange-management",
    "Microsoft-Windows-SmbClient/Security" => "smbclient-security",
    "Windows PowerShell" => "powershell-classic",
    "Microsoft-Windows-PowerShell/Operational" => "powershell",
    "PowerShellCore/Operational" => "powershell",
    "Microsoft-Windows-TaskScheduler/Operational" => "taskscheduler",
    "Microsoft-Windows-WMI-Activity/Operational" => "wmi",

};

/// Service → Windows event channels. Covers every `service:` seen in
/// Windows Sigma rules; the sysmon category routing is implied by the
/// `windows` pipeline instead of being duplicated here.
pub static SERVICE_CHANNELS: phf::Map<&'static str, &'static [&'static str]> = phf::phf_map! {
    "application" => &["Application"],
    "application-experience" => &[
        "Microsoft-Windows-Application-Experience/Program-Telemetry",
        "Microsoft-Windows-Application-Experience/Program-Compatibility-Assistant",
    ],
    "applocker" => &[
        "Microsoft-Windows-AppLocker/EXE and DLL",
        "Microsoft-Windows-AppLocker/MSI and Script",
        "Microsoft-Windows-AppLocker/Packaged app-Deployment",
        "Microsoft-Windows-AppLocker/Packaged app-Execution",
    ],
    "appmodel-runtime" => &["Microsoft-Windows-AppModel-Runtime/Admin"],
    "appxdeployment-server" => &["Microsoft-Windows-AppXDeploymentServer/Operational"],
    "appxpackaging-om" => &["Microsoft-Windows-AppxPackaging/Operational"],
    "bitlocker" => &["Microsoft-Windows-BitLocker/BitLocker Management"],
    "bits-client" => &["Microsoft-Windows-Bits-Client/Operational"],
    "capi2" => &["Microsoft-Windows-CAPI2/Operational"],
    "certificateservicesclient-lifecycle-system" => &[
        "Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational",
    ],
    "codeintegrity-operational" => &["Microsoft-Windows-CodeIntegrity/Operational"],
    "dhcp" => &["Microsoft-Windows-DHCP-Server/Operational"],
    "diagnosis-scripted" => &["Microsoft-Windows-Diagnosis-Scripted/Operational"],
    "dns-client" => &["Microsoft-Windows-DNS Client Events/Operational"],
    "dns-server" => &["DNS Server"],
    "dns-server-analytic" => &["Microsoft-Windows-DNS-Server/Analytical"],
    "dns-server-audit" => &["Microsoft-Windows-DNS-Server/Audit"],
    "driver-framework" => &["Microsoft-Windows-DriverFrameworks-UserMode/Operational"],
    "firewall-as" => &[
        "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    ],
    "hyper-v-worker" => &["Microsoft-Windows-Hyper-V-Worker"],
    "iis-configuration" => &["Microsoft-IIS-Configuration/Operational"],
    "kernel-event-tracing" => &["Microsoft-Windows-Kernel-EventTracing"],
    "kernel-shimengine" => &[
        "Microsoft-Windows-Kernel-ShimEngine/Operational",
        "Microsoft-Windows-Kernel-ShimEngine/Diagnostic",
    ],
    "ldap" => &["Microsoft-Windows-LDAP-Client/Debug"],
    "lsa-server" => &["Microsoft-Windows-LSA/Operational"],
    "msexchange-management" => &["MSExchange Management"],
    "ntfs" => &["Microsoft-Windows-Ntfs/Operational"],
    "ntlm" => &["Microsoft-Windows-NTLM/Operational"],
    "openssh" => &["OpenSSH/Operational"],
    "powershell" => &[
        "Microsoft-Windows-PowerShell/Operational",
        "PowerShellCore/Operational",
    ],
    "powershell-classic" => &["Windows PowerShell"],
    "printservice-admin" => &["Microsoft-Windows-PrintService/Admin"],
    "printservice-operational" => &["Microsoft-Windows-PrintService/Operational"],
    "security" => &["Security"],
    "security-mitigations" => &[
        "Microsoft-Windows-Security-Mitigations/Kernel Mode",
        "Microsoft-Windows-Security-Mitigations/User Mode",
    ],
    "sense" => &["Microsoft-Windows-SENSE/Operational"],
    "servicebus-client" => &[
        "Microsoft-ServiceBus-Client/Operational",
        "Microsoft-ServiceBus-Client/Admin",
    ],
    "shell-core" => &["Microsoft-Windows-Shell-Core/Operational"],
    "smbclient-security" => &["Microsoft-Windows-SmbClient/Security"],
    "sysmon" => &["Microsoft-Windows-Sysmon/Operational"],
    "system" => &["System"],
    "taskscheduler" => &["Microsoft-Windows-TaskScheduler/Operational"],
    "terminalservices-localsessionmanager" => &[
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    ],
    "vhdmp" => &["Microsoft-Windows-VHDMP/Operational"],
    "windefend" => &["Microsoft-Windows-Windows Defender/Operational"],
    "wmi" => &["Microsoft-Windows-WMI-Activity/Operational"],
};

/// Category → Windows event channels for categories the `windows` pipeline
/// does not route (no EventID mapping). Sysmon categories are intentionally
/// absent — the pipeline rewrites them to `service: sysmon`.
pub static CATEGORY_CHANNELS: phf::Map<&'static str, &'static [&'static str]> = phf::phf_map! {
    "ps_classic_provider_start" => &["Windows PowerShell"],
    "ps_classic_script" => &["Windows PowerShell"],
    "ps_classic_start" => &["Windows PowerShell"],
    "ps_module" => &[
        "Microsoft-Windows-PowerShell/Operational",
        "PowerShellCore/Operational",
    ],
    "ps_script" => &[
        "Microsoft-Windows-PowerShell/Operational",
        "PowerShellCore/Operational",
    ],
};

/// Provider name → Windows event channel, used to route generic
/// (non-Sysmon) events. This mapping enables the two-step logsource
/// resolution (provider → channel → service) for events where the
/// channel is not directly mapped in CHANNEL_TO_SERVICE.
pub static PROVIDER_TO_CHANNEL: phf::Map<&'static str, &'static str> = phf::phf_map! {
    "Microsoft-Windows-Security-Auditing" => "Security",
    "Microsoft-Windows-Windows Defender" => "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-Windows Firewall With Advanced Security" => "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "NTLM Security Protocol" => "Microsoft-Windows-NTLM/Operational",
    "Microsoft-Windows-SMBClient" => "Microsoft-Windows-SmbClient/Security",
    "Local Security Authority (LSA)" => "Microsoft-Windows-LSA/Operational",
    "Microsoft-Windows-Bits-Client" => "Microsoft-Windows-Bits-Client/Operational",
    "Microsoft-Windows-CAPI2" => "Microsoft-Windows-CAPI2/Operational",
    "Microsoft-Windows-CodeIntegrity" => "Microsoft-Windows-CodeIntegrity/Operational",
    "Microsoft-Windows-DNS-Client" => "Microsoft-Windows-DNS Client Events/Operational",
    "Microsoft-Windows-PowerShell" => "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-WMI-Activity" => "Microsoft-Windows-WMI-Activity/Operational",
    "Service Control Manager" => "System",
    "Microsoft-Windows-TaskScheduler" => "Microsoft-Windows-TaskScheduler/Operational",
    "OpenSSH" => "OpenSSH/Operational",
    "Microsoft-Windows-SENSE" => "Microsoft-Windows-SENSE/Operational",
    "Microsoft-Windows-Shell-Core" => "Microsoft-Windows-Shell-Core/Operational",
    "Microsoft-Windows-TerminalServices-LocalSessionManager" => "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-DriverFrameworks-UserMode" => "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
    "Microsoft-Windows-Hyper-V-Worker" => "Microsoft-Windows-Hyper-V-Worker",
    "Microsoft-Windows-Ntfs" => "Microsoft-Windows-Ntfs/Operational",
    "Microsoft-Windows-LDAP-Client" => "Microsoft-Windows-LDAP-Client/Debug",
    "Microsoft-Windows-Diagnosis-Scripted" => "Microsoft-Windows-Diagnosis-Scripted/Operational",
    "Microsoft-Windows-PrintService" => "Microsoft-Windows-PrintService/Operational",
    "Microsoft-Windows-DHCP-Server" => "Microsoft-Windows-DHCP-Server/Operational",
    "Microsoft-Windows-Kernel-EventTracing" => "Microsoft-Windows-Kernel-EventTracing",
    "Microsoft-Windows-Kernel-ShimEngine" => "Microsoft-Windows-Kernel-ShimEngine/Operational",
    "Microsoft-Windows-AppModel-Runtime" => "Microsoft-Windows-AppModel-Runtime/Admin",
    "Microsoft-Windows-AppXDeploymentServer" => "Microsoft-Windows-AppXDeploymentServer/Operational",
    "Microsoft-Windows-AppxPackagingOM" => "Microsoft-Windows-AppxPackaging/Operational",
    "Microsoft-Windows-Application-Experience" => "Microsoft-Windows-Application-Experience/Program-Telemetry",
    "Microsoft-Windows-BitLocker" => "Microsoft-Windows-BitLocker/BitLocker Management",
    "Microsoft-Windows-CertificateServicesClient-Lifecycle-System" => "Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational",
    "Microsoft-Windows-IIS-Configuration" => "Microsoft-IIS-Configuration/Operational",
    "Microsoft-ServiceBus-Client" => "Microsoft-ServiceBus-Client/Operational",
    "Microsoft-Windows-VHDMP" => "Microsoft-Windows-VHDMP/Operational",
    "Microsoft-Windows-Security-Mitigations" => "Microsoft-Windows-Security-Mitigations/User Mode",
    "Microsoft-Windows-DNS-Server" => "DNS Server",
    "Microsoft-Windows-DNS-Server-Analytical" => "Microsoft-Windows-DNS-Server/Analytical",
    "Microsoft-Windows-DNS-Server-Audit" => "Microsoft-Windows-DNS-Server/Audit",
    "Microsoft-Windows-AppLocker" => "Microsoft-Windows-AppLocker/EXE and DLL",
    "MSExchange Management" => "MSExchange Management",
    "Windows PowerShell" => "Windows PowerShell",
    // Sysmon provider — falls back from unknown channels (e.g. ForwardedEvents)
    // to the real Sysmon channel so inject_logsource_fields derives service=sysmon.
    "Microsoft-Windows-Sysmon" => "Microsoft-Windows-Sysmon/Operational",
    // sigmacatch's own Sysmon-schema provider (the Windows collector writes
    // Sysmon-schema events under this name, not Microsoft-Windows-Sysmon).
    "sigmacatch" => "sigmacatch/Operational",
};

/// Channel:EventID → Sigma category.
static CHANNEL_EVENT_TO_CATEGORY: phf::Map<&'static str, &'static str> = phf::phf_map! {
    "Microsoft-Windows-Sysmon/Operational:1" => "process_creation",
    "Microsoft-Windows-Sysmon/Operational:2" => "file_change",
    "Microsoft-Windows-Sysmon/Operational:3" => "network_connection",
    "Microsoft-Windows-Sysmon/Operational:4" => "sysmon_status",
    "Microsoft-Windows-Sysmon/Operational:5" => "process_termination",
    "Microsoft-Windows-Sysmon/Operational:6" => "driver_load",
    "Microsoft-Windows-Sysmon/Operational:7" => "image_load",
    "Microsoft-Windows-Sysmon/Operational:8" => "create_remote_thread",
    "Microsoft-Windows-Sysmon/Operational:9" => "raw_access_thread",
    "Microsoft-Windows-Sysmon/Operational:10" => "process_access",
    "Microsoft-Windows-Sysmon/Operational:11" => "file_event",
    "Microsoft-Windows-Sysmon/Operational:12" => "registry_event",
    "Microsoft-Windows-Sysmon/Operational:13" => "registry_event",
    "Microsoft-Windows-Sysmon/Operational:14" => "registry_event",
    "Microsoft-Windows-Sysmon/Operational:15" => "create_stream_hash",
    "Microsoft-Windows-Sysmon/Operational:16" => "sysmon_status",
    "Microsoft-Windows-Sysmon/Operational:17" => "pipe_created",
    "Microsoft-Windows-Sysmon/Operational:18" => "pipe_created",
    "Microsoft-Windows-Sysmon/Operational:19" => "wmi_event",
    "Microsoft-Windows-Sysmon/Operational:20" => "wmi_event",
    "Microsoft-Windows-Sysmon/Operational:21" => "wmi_event",
    "Microsoft-Windows-Sysmon/Operational:22" => "dns_query",
    "Microsoft-Windows-Sysmon/Operational:23" => "file_delete",
    "Microsoft-Windows-Sysmon/Operational:24" => "clipboard_capture",
    "Microsoft-Windows-Sysmon/Operational:25" => "process_tampering",
    "Microsoft-Windows-Sysmon/Operational:26" => "file_delete_detected",
    "Microsoft-Windows-Sysmon/Operational:27" => "file_block_executable",
    "Microsoft-Windows-Sysmon/Operational:28" => "file_block_shredding",
    "Microsoft-Windows-Sysmon/Operational:29" => "file_executable_detected",
    "Microsoft-Windows-Sysmon/Operational:500" => "network_listen",
    "Microsoft-Windows-Sysmon/Operational:501" => "credential_change",
    "Microsoft-Windows-Sysmon/Operational:502" => "capability_change",
    "Microsoft-Windows-Sysmon/Operational:503" => "file_rename",
    "Microsoft-Windows-Sysmon/Operational:504" => "file_chmod",
    "Microsoft-Windows-Sysmon/Operational:505" => "file_chown",
    "Microsoft-Windows-Sysmon/Operational:506" => "file_truncate",
    "Microsoft-Windows-Sysmon/Operational:507" => "module_unload",
    "Microsoft-Windows-Sysmon/Operational:508" => "dns_response",
    "Microsoft-Windows-Sysmon/Operational:255" => "sysmon_error",
    "Security:4688" => "process_creation",
    "Windows PowerShell:400" => "ps_classic_start",
    "Windows PowerShell:600" => "ps_classic_provider_start",
    "Windows PowerShell:800" => "ps_classic_script",
    "Microsoft-Windows-PowerShell/Operational:4103" => "ps_module",
    "Microsoft-Windows-PowerShell/Operational:4104" => "ps_script",
    "PowerShellCore/Operational:4103" => "ps_module",
    "PowerShellCore/Operational:4104" => "ps_script",
    "Microsoft-Windows-WMI-Activity/Operational:5857" => "wmi_event",
    "Microsoft-Windows-WMI-Activity/Operational:5858" => "wmi_event",
    "Microsoft-Windows-WMI-Activity/Operational:5859" => "wmi_event",
    "Microsoft-Windows-WMI-Activity/Operational:5860" => "wmi_event",
    "Microsoft-Windows-WMI-Activity/Operational:5861" => "wmi_event",
};

/// Sub-category overrides (higher specificity than CHANNEL_EVENT_TO_CATEGORY).
static CHANNEL_EVENT_TO_SUBCATEGORY: phf::Map<&'static str, &'static str> = phf::phf_map! {
    "Microsoft-Windows-Sysmon/Operational:12" => "registry_add",
    "Microsoft-Windows-Sysmon/Operational:13" => "registry_set",
    "Microsoft-Windows-Sysmon/Operational:14" => "registry_rename",
};

/// Resolve category from channel + event_id (subcategory overrides take precedence).
pub(super) fn get_category(channel: &str, event_id: u32) -> Option<&'static str> {
    // Sysmon for Linux emits the same schema and EventIDs under its own
    // channel; reuse the Windows Sysmon mappings instead of duplicating them.
    let channel = match channel {
        // Sysmon for Linux and sigmacatch's Windows collector both emit the
        // same schema and EventIDs under their own channel; reuse the Windows
        // Sysmon mappings instead of duplicating them.
        "Linux-Sysmon/Operational" | "sigmacatch/Operational" => {
            "Microsoft-Windows-Sysmon/Operational"
        }
        _ => channel,
    };
    let key = format!("{}:{}", channel, event_id);
    CHANNEL_EVENT_TO_SUBCATEGORY
        .get(&key)
        .copied()
        .or_else(|| CHANNEL_EVENT_TO_CATEGORY.get(&key).copied())
}

/// Category-exclusive PowerShell channels: an event whose EventID is not
/// mapped (e.g. console error 4100) is never `ps_module` (4103) nor
/// `ps_script` (4104). Injecting a conflicting sentinel turns the fail-open
/// logsource pruning fail-closed, avoiding false positives (the reference
/// harness maps `ps_module` to 4103 only). `service: powershell` rules are
/// unaffected.
pub(super) fn category_exclusive_sentinel(channel: &str) -> Option<&'static str> {
    match channel {
        "Microsoft-Windows-PowerShell/Operational"
        | "PowerShellCore/Operational"
        | "Windows PowerShell" => Some("ps_other"),
        _ => None,
    }
}
