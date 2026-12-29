// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Routing of the main session's events (network, DNS, registry, WMI,
//! image/driver unload) to Sysmon-shaped events.

use crate::session::{
    DNS_CLIENT, KERNEL_NETWORK, KERNEL_PROCESS_UNLOAD, KERNEL_REGISTRY, ProviderSpec, WMI_ACTIVITY,
};
use windows::Win32::System::Diagnostics::Etw::EVENT_RECORD;

/// Provider name `decode` reports for the kernel network provider.
const KERNEL_NETWORK_NAME: &str = "Microsoft-Windows-Kernel-Network";

/// Provider name `decode` reports for the DNS client provider.
const DNS_CLIENT_NAME: &str = "Microsoft-Windows-DNS-Client";

/// Provider name `decode` reports for the kernel registry provider.
const KERNEL_REGISTRY_NAME: &str = "Microsoft-Windows-Kernel-Registry";

/// Provider name `decode` reports for the WMI activity provider.
const WMI_ACTIVITY_NAME: &str = "Microsoft-Windows-WMI-Activity";

/// `WmiProviderOperation`: carries the `Operation` string of a WMI call.
const WMI_PROVIDER_OPERATION: u16 = 5858;

/// Provider name `decode` reports for the kernel process provider.
const KERNEL_PROCESS_NAME: &str = "Microsoft-Windows-Kernel-Process";

/// `ImageUnload`: an image was unmapped from a process (EID 507).
const IMAGE_UNLOAD: u16 = 6;

/// `ProcessStop`: the process is exiting — its images unload next.
const PROCESS_STOP: u16 = 2;

/// Upper bound on the set of processes known to have exited.
const EXITED_LIMIT: usize = 4096;

// `Kernel-Registry` ids the router accepts (see `sigmacatch_input_etw_common::etw_registry`).
const CREATE_KEY_ID: u16 = 1;

const OPEN_KEY_ID: u16 = 2;

const DELETE_KEY_ID: u16 = 3;

const SET_VALUE_ID: u16 = 5;

const DELETE_VALUE_ID: u16 = 6;

const CLOSE_KEY_ID: u16 = 13;

// `Microsoft-Windows-Kernel-Network` event ids. The provider publishes one id
// per operation and its opcode repeats the id; these four were measured with
// `etw_dump` on the test VM (a TCP connect to :80, a UDP DNS query, and the
// matching reply).
/// `TcpIp` connection attempt — Sysmon EID 3.
const NET_TCP_CONNECT: u16 = 12;

/// `TcpIp` accept — a listening socket became a connection (EID 500).
const NET_TCP_ACCEPT: u16 = 15;

/// `UdpIp` datagram sent — Sysmon EID 3 with `Protocol=udp`.
const NET_UDP_SEND: u16 = 42;

/// `Microsoft-Windows-DNS-Client` completion event: carries `QueryResults`
/// and `QueryStatus` for the process that asked.
const DNS_QUERY_COMPLETED: u16 = 3008;

/// Upper bound on the pid/IP → hostname cache; the map is cleared when it is
/// reached rather than growing without bound in a long capture.
const DNS_CACHE_LIMIT: usize = 4096;

/// Turns main-session ETW records into Sysmon-schema events.
///
/// Only the events the driver cannot produce are routed here: network
/// connections (EID 3), listening sockets (EID 500), DNS queries and responses
/// (EID 22/508), registry events (EID 12/13), WMI events (EID 19/20/21) and
/// image/driver unload events (EID 507/511/25). `Kernel-File` stays subscribed
/// but unrouted.
pub struct MainRouter {
    computer: String,
    tracker:
        std::sync::Arc<std::sync::Mutex<sigmacatch_input_etw_common::etw_process::ProcessTracker>>,
    /// `(pid, ip)` → queried name, filled from the DNS answers.
    dns: std::sync::Mutex<std::collections::HashMap<(u32, String), String>>,
    /// Key-handle → path cache for the registry events.
    registry: std::sync::Mutex<sigmacatch_input_etw_common::etw_registry::RegistryMapper>,
    /// Image paths the kernel sensor published at process start.
    images: sigmacatch_input_etw_common::etw_process::ImageCache,
    /// Processes the same session saw exiting: their image unloads are
    /// teardown, not tampering.
    exited: std::sync::Mutex<std::collections::HashSet<u32>>,
}

impl MainRouter {
    /// Create a router reporting for `computer`, resolving `Image` through
    /// `tracker`.
    pub fn new(
        computer: String,
        tracker: std::sync::Arc<
            std::sync::Mutex<sigmacatch_input_etw_common::etw_process::ProcessTracker>,
        >,
        images: sigmacatch_input_etw_common::etw_process::ImageCache,
    ) -> Self {
        Self {
            computer,
            tracker,
            dns: std::sync::Mutex::new(std::collections::HashMap::new()),
            registry: std::sync::Mutex::new(
                sigmacatch_input_etw_common::etw_registry::RegistryMapper::new(),
            ),
            images,
            exited: std::sync::Mutex::new(std::collections::HashSet::new()),
        }
    }

    /// True when this record is one the router maps.
    ///
    /// Checked before decoding: the main session is subscribed to dense
    /// providers (Kernel-File, ImageLoad) whose records are dropped, and a TDH
    /// decode per dropped record is a measurable cost.
    fn wants(record: &EVENT_RECORD) -> bool {
        let id = record.EventHeader.EventDescriptor.Id;
        let provider = record.EventHeader.ProviderId;
        let has = |spec: &ProviderSpec, ids: &[u16]| provider == spec.guid && ids.contains(&id);
        has(
            &KERNEL_NETWORK,
            &[NET_TCP_CONNECT, NET_TCP_ACCEPT, NET_UDP_SEND],
        ) || has(&DNS_CLIENT, &[DNS_QUERY_COMPLETED])
            || has(
                &KERNEL_REGISTRY,
                &[
                    CREATE_KEY_ID,
                    OPEN_KEY_ID,
                    DELETE_KEY_ID,
                    SET_VALUE_ID,
                    DELETE_VALUE_ID,
                    CLOSE_KEY_ID,
                ],
            )
            || has(&WMI_ACTIVITY, &[WMI_PROVIDER_OPERATION])
            || has(&KERNEL_PROCESS_UNLOAD, &[IMAGE_UNLOAD, PROCESS_STOP])
    }

    /// Map one record into zero, one or two events.
    ///
    /// Unknown providers and ids are dropped silently: the main session is
    /// deliberately subscribed to more than it maps. The vector is a `Vec`
    /// because one record can produce a pair — an image unloaded from a live
    /// process is both a module unload (EID 507) and process tampering
    /// (EID 25).
    pub fn map(&self, record: &EVENT_RECORD) -> Vec<sigmacatch_core::types::Event> {
        if !Self::wants(record) {
            return Vec::new();
        }
        let Some(decoded) = sigmacatch_input_etw_common::etw_event::decode(record) else {
            return Vec::new();
        };
        let at = decoded.utc().unwrap_or_else(time::OffsetDateTime::now_utc);
        self.decoded(&decoded, at)
    }

    /// Wrap the single-event mappers for the `Vec`-returning dispatcher.
    fn one(event: Option<sigmacatch_core::types::Event>) -> Vec<sigmacatch_core::types::Event> {
        event.into_iter().collect()
    }

    /// Dispatch one decoded record.
    fn decoded(
        &self,
        decoded: &sigmacatch_input_etw_common::etw_event::DecodedEvent,
        at: time::OffsetDateTime,
    ) -> Vec<sigmacatch_core::types::Event> {
        match (decoded.provider.as_str(), decoded.event_id) {
            (KERNEL_NETWORK_NAME, NET_TCP_CONNECT) => {
                Self::one(self.connection(decoded, at, "tcp", true))
            }
            (KERNEL_NETWORK_NAME, NET_UDP_SEND) => {
                Self::one(self.connection(decoded, at, "udp", true))
            }
            (KERNEL_NETWORK_NAME, NET_TCP_ACCEPT) => Self::one(self.listen(decoded, at)),
            (DNS_CLIENT_NAME, DNS_QUERY_COMPLETED) => Self::one(self.dns(decoded, at)),
            (KERNEL_REGISTRY_NAME, _) => Self::one(self.registry_event(decoded, at)),
            (WMI_ACTIVITY_NAME, WMI_PROVIDER_OPERATION) => Self::one(self.wmi(decoded, at)),
            (KERNEL_PROCESS_NAME, PROCESS_STOP) => {
                let mut exited = self
                    .exited
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if exited.len() >= EXITED_LIMIT {
                    exited.clear();
                }
                exited.insert(decoded.process_id);
                Vec::new()
            }
            (KERNEL_PROCESS_NAME, IMAGE_UNLOAD) => self.module_unload(decoded, at),
            _ => Vec::new(),
        }
    }

    /// Map a record and send every resulting event on the producer channel.
    pub(crate) fn route(
        &self,
        record: &EVENT_RECORD,
        tx: &tokio::sync::mpsc::Sender<sigmacatch_core::types::Event>,
    ) {
        for event in self.map(record) {
            let _ = tx.blocking_send(event);
        }
    }

    /// Token user of a pid: the tracker's facts, then the live process.
    fn user_of(&self, pid: u32) -> Option<String> {
        let cached = self
            .tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(pid)
            .and_then(|facts| facts.user.clone());
        cached.or_else(|| {
            sigmacatch_input_etw_common::etw_process::enrich(pid).and_then(|facts| facts.user)
        })
    }

    /// Image path for a pid.
    ///
    /// The kernel sensor's map wins: it learned the path at process start, so
    /// it still answers for a process that has already exited. Otherwise the
    /// live process is enriched once and the answer published to the cache.
    fn image_of(&self, pid: u32) -> Option<String> {
        if let Some(image) = self.images.get(pid) {
            return Some(image);
        }
        let image = self
            .tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .image_of(pid)?;
        self.images.insert(pid, &image);
        Some(image)
    }

    /// `Microsoft-Windows-Kernel-Network` connect/send → EID 3.
    fn connection(
        &self,
        decoded: &sigmacatch_input_etw_common::etw_event::DecodedEvent,
        at: time::OffsetDateTime,
        protocol: &str,
        initiated: bool,
    ) -> Option<sigmacatch_core::types::Event> {
        let pid = decoded.uint("PID")? as u32;
        // Every field has to come from the provider: an invented address would
        // poison the committed regression data.
        let (source_ip, destination_ip) = (decoded.ip("saddr")?, decoded.ip("daddr")?);
        let (source_port, destination_port) = (decoded.uint("sport")?, decoded.uint("dport")?);
        let image = self.image_of(pid);
        let user = self.user_of(pid);
        let hostname = self.lookup_hostname(pid, destination_ip);
        let community_id = sigmacatch_sysmon_format::community_id(
            source_ip,
            source_port as u16,
            destination_ip,
            destination_port as u16,
            protocol,
        );
        let fields = sigmacatch_input_etw_common::etw_sysmon::NetworkFields {
            protocol,
            initiated,
            source_ip,
            source_port: source_port as u16,
            destination_ip,
            destination_port: destination_port as u16,
            destination_hostname: hostname.as_deref(),
            user: user.as_deref(),
            community_id: community_id.as_deref(),
        };
        let xml = sigmacatch_input_etw_common::etw_sysmon::network_xml(
            &self.computer,
            3,
            at,
            pid,
            image.as_deref(),
            &fields,
        );
        sigmacatch_core::types::Event::from_xml_injected(&xml, "windows", Some("sysmon")).ok()
    }

    /// `Microsoft-Windows-Kernel-Network` accept → EID 500 (`network_listen`).
    fn listen(
        &self,
        decoded: &sigmacatch_input_etw_common::etw_event::DecodedEvent,
        at: time::OffsetDateTime,
    ) -> Option<sigmacatch_core::types::Event> {
        let pid = decoded.uint("PID")? as u32;
        let (source_ip, source_port) = (decoded.ip("saddr")?, decoded.uint("sport")?);
        let image = self.image_of(pid);
        let user = self.user_of(pid);
        let zero = if source_ip.contains(':') {
            "::"
        } else {
            "0.0.0.0"
        };
        let fields = sigmacatch_input_etw_common::etw_sysmon::NetworkFields {
            protocol: "tcp",
            initiated: false,
            source_ip,
            source_port: source_port as u16,
            destination_ip: zero,
            destination_port: 0,
            destination_hostname: None,
            user: user.as_deref(),
            community_id: None,
        };
        let xml = sigmacatch_input_etw_common::etw_sysmon::network_xml(
            &self.computer,
            500,
            at,
            pid,
            image.as_deref(),
            &fields,
        );
        sigmacatch_core::types::Event::from_xml_injected(&xml, "windows", Some("sysmon")).ok()
    }

    /// `Microsoft-Windows-DNS-Client` 3008 → EID 22, and feed the hostname
    /// cache the network events consult.
    fn dns(
        &self,
        decoded: &sigmacatch_input_etw_common::etw_event::DecodedEvent,
        at: time::OffsetDateTime,
    ) -> Option<sigmacatch_core::types::Event> {
        let pid = decoded.process_id;
        let query_name = decoded.str("QueryName")?;
        if query_name.is_empty() {
            return None;
        }
        let status = decoded.uint("QueryStatus").unwrap_or(0).to_string();
        let results = decoded.str("QueryResults").unwrap_or("-");
        let query_type = decoded
            .uint("QueryType")
            .map(|qtype| sigmacatch_sysmon_format::dns_type_name(qtype as u16));
        self.remember_hostnames(pid, query_name, results);

        let image = self.image_of(pid);
        let mut fields = vec![
            ("QueryName", query_name),
            ("QueryStatus", &status),
            ("QueryResults", results),
        ];
        if let Some(query_type) = query_type.as_deref() {
            fields.push(("QueryType", query_type));
        }
        let xml = sigmacatch_input_etw_common::etw_sysmon::event_xml(
            &self.computer,
            22,
            at,
            pid,
            image.as_deref(),
            &fields,
        );
        sigmacatch_core::types::Event::from_xml_injected(&xml, "windows", Some("sysmon")).ok()
    }

    /// `Microsoft-Windows-Kernel-Registry` → EID 12/13.
    fn registry_event(
        &self,
        decoded: &sigmacatch_input_etw_common::etw_event::DecodedEvent,
        at: time::OffsetDateTime,
    ) -> Option<sigmacatch_core::types::Event> {
        let event = self
            .registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .observe(decoded)?;
        let pid = decoded.process_id;
        let image = self.image_of(pid);
        let mut fields: Vec<(&str, &str)> = vec![
            ("EventType", event.event_type),
            ("TargetObject", &event.target_object),
        ];
        if let Some(details) = event.details.as_deref() {
            fields.push(("Details", details));
        }
        let xml = sigmacatch_input_etw_common::etw_sysmon::event_xml(
            &self.computer,
            event.event_id,
            at,
            pid,
            image.as_deref(),
            &fields,
        );
        sigmacatch_core::types::Event::from_xml_injected(&xml, "windows", Some("sysmon")).ok()
    }

    /// `Microsoft-Windows-WMI-Activity` 5858 → EID 19/20/21.
    fn wmi(
        &self,
        decoded: &sigmacatch_input_etw_common::etw_event::DecodedEvent,
        at: time::OffsetDateTime,
    ) -> Option<sigmacatch_core::types::Event> {
        let parsed =
            sigmacatch_input_etw_common::wmi_format::parse_operation(decoded.str("Operation")?)?;
        let (event_id, event_type) = parsed.classification()?;
        let pid = decoded.uint("ClientProcessId").unwrap_or(0) as u32;
        let image = self.image_of(pid);
        let mut fields: Vec<(&str, &str)> = vec![
            ("EventType", event_type),
            ("Operation", &parsed.method),
            ("EventNamespace", &parsed.namespace),
        ];
        // Sysmon keys a binding on the two objects it links, spelled the way
        // the WMI object path spells them.
        let (consumer, filter) =
            sigmacatch_input_etw_common::wmi_format::binding_parts(&parsed.target);
        if event_id == 21 {
            if let Some(consumer) = consumer.as_deref() {
                fields.push(("Consumer", consumer));
            }
            if let Some(filter) = filter.as_deref() {
                fields.push(("Filter", filter));
            }
        } else if let Some(name) = parsed.name.as_deref() {
            fields.push(("Name", name));
        }
        if let Some(user) = decoded.str("User") {
            fields.push(("User", user));
        }
        let xml = sigmacatch_input_etw_common::etw_sysmon::event_xml(
            &self.computer,
            event_id,
            at,
            pid,
            image.as_deref(),
            &fields,
        );
        sigmacatch_core::types::Event::from_xml_injected(&xml, "windows", Some("sysmon")).ok()
    }

    /// `Kernel-Process` `ImageUnload` → EID 507 (`module_unload` extension),
    /// and EID 25 when the image is the process's own while it is still alive.
    fn module_unload(
        &self,
        decoded: &sigmacatch_input_etw_common::etw_event::DecodedEvent,
        at: time::OffsetDateTime,
    ) -> Vec<sigmacatch_core::types::Event> {
        let Some(module) = decoded.str("ImageName") else {
            return Vec::new();
        };
        if module.is_empty() {
            return Vec::new();
        }
        let pid = decoded
            .uint("ProcessID")
            .map_or(decoded.process_id, |pid| pid as u32);
        // A kernel image unloads with no process behind it: this is the
        // driver-unload extension, not a module unload (Sysmon has no id for
        // it either).
        if pid == 0 {
            let xml = sigmacatch_input_etw_common::etw_sysmon::event_xml(
                &self.computer,
                511,
                at,
                0,
                None,
                &[("ModuleName", module)],
            );
            return sigmacatch_core::types::Event::from_xml_injected(
                &xml,
                "windows",
                Some("sysmon"),
            )
            .ok()
            .into_iter()
            .collect();
        }
        let image = self.image_of(pid);
        // Process tampering: the image a process was started from is unmapped
        // while the process keeps running (hollowing). A process that is
        // exiting unmaps its images too, which is why the exits are tracked.
        // Two independent filters, because ETW ordering is not a guarantee:
        // the exit record may arrive after the unloads it explains, so the
        // process is also asked whether it is still running.
        let not_exited = !self
            .exited
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&pid);
        let tampering = not_exited
            && sigmacatch_input_etw_common::etw_process::is_running(pid)
            && image
                .as_deref()
                .map(|image| image.strip_prefix(r"\??\").unwrap_or(image))
                .is_some_and(|image| {
                    sigmacatch_input_etw_common::nt_file::same_file(module, image)
                });
        let mut events = Vec::new();
        if tampering {
            let xml = sigmacatch_input_etw_common::etw_sysmon::event_xml(
                &self.computer,
                25,
                at,
                pid,
                image.as_deref(),
                &[("Type", "ImageUnloaded")],
            );
            if let Ok(event) =
                sigmacatch_core::types::Event::from_xml_injected(&xml, "windows", Some("sysmon"))
            {
                events.push(event);
            }
        }
        let xml = sigmacatch_input_etw_common::etw_sysmon::event_xml(
            &self.computer,
            507,
            at,
            pid,
            image.as_deref(),
            &[("ModuleName", module)],
        );
        if let Ok(event) =
            sigmacatch_core::types::Event::from_xml_injected(&xml, "windows", Some("sysmon"))
        {
            events.push(event);
        }
        events
    }

    /// Record `name` for every address in a `QueryResults` answer list.
    fn remember_hostnames(&self, pid: u32, name: &str, results: &str) {
        let mut cache = self
            .dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.len() >= DNS_CACHE_LIMIT {
            cache.clear();
        }
        for entry in results.split(';') {
            let address = entry.trim();
            if address.is_empty() {
                continue;
            }
            // Answers are IPv4-mapped; Sysmon reports the plain address.
            let address = address.strip_prefix("::ffff:").unwrap_or(address);
            cache.insert((pid, address.to_string()), name.to_string());
        }
    }

    /// Name last resolved by `pid` for `address`, if any.
    fn lookup_hostname(&self, pid: u32, address: &str) -> Option<String> {
        self.dns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(pid, address.to_string()))
            .cloned()
    }
}
