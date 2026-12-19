// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Small helpers shared by core modules and the detection engine.

use base64::Engine as _;
use sha1::{Digest, Sha1};
use std::net::IpAddr;

/// Lowercase hex encoding, two ASCII digits per byte.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Community ID v1 (`1:<base64>`) for a TCP or UDP flow.
///
/// Implements the corelight/community-id-spec v1 hash: 2-byte seed 0, both
/// addresses in network byte order, the protocol number, one zero pad byte
/// and both ports in network byte order, SHA-1, base64, `1:` prefix. The
/// endpoints are ordered lexicographically by address bytes then port so both
/// directions of a flow produce the same ID. Returns `None` for an unsupported
/// protocol, a malformed or unspecified address, or mixed address families.
pub fn community_id(
    source_ip: &str,
    source_port: u16,
    destination_ip: &str,
    destination_port: u16,
    protocol: &str,
) -> Option<String> {
    let proto: u8 = match protocol.to_ascii_lowercase().as_str() {
        "tcp" => 6,
        "udp" => 17,
        _ => return None,
    };
    let source: IpAddr = source_ip.parse().ok()?;
    let destination: IpAddr = destination_ip.parse().ok()?;
    if source.is_unspecified() || destination.is_unspecified() {
        return None;
    }
    if source.is_ipv4() != destination.is_ipv4() {
        return None;
    }
    let first = (source, source_port);
    let second = (destination, destination_port);
    let (first, second) = if endpoint_lt(first, second) {
        (first, second)
    } else {
        (second, first)
    };

    let mut hasher = Sha1::new();
    hasher.update(0u16.to_be_bytes());
    update_addr(&mut hasher, first.0);
    update_addr(&mut hasher, second.0);
    hasher.update([proto, 0]);
    hasher.update(first.1.to_be_bytes());
    hasher.update(second.1.to_be_bytes());
    let encoded = base64::engine::general_purpose::STANDARD.encode(hasher.finalize());
    Some(format!("1:{encoded}"))
}

fn endpoint_lt(a: (IpAddr, u16), b: (IpAddr, u16)) -> bool {
    match (a.0, b.0) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x.octets() < y.octets() || (x == y && a.1 < b.1),
        (IpAddr::V6(x), IpAddr::V6(y)) => x.octets() < y.octets() || (x == y && a.1 < b.1),
        _ => false,
    }
}

fn update_addr(hasher: &mut Sha1, addr: IpAddr) {
    match addr {
        IpAddr::V4(v4) => hasher.update(v4.octets()),
        IpAddr::V6(v6) => hasher.update(v6.octets()),
    }
}

/// DNS question type name for the common QTYPE values, or the decimal number
/// for an unknown type.
pub fn dns_type_name(qtype: u16) -> String {
    let name = match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        35 => "NAPTR",
        43 => "DS",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        50 => "NSEC3",
        52 => "TLSA",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => return qtype.to_string(),
    };
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn community_id_matches_reference_vectors() {
        // corelight/community-id-spec baseline_deflt.json
        assert_eq!(
            community_id("128.232.110.120", 34855, "66.35.250.204", 80, "tcp").as_deref(),
            Some("1:LQU9qZlK+B5F3KDmev6m5PMibrg=")
        );
        assert_eq!(
            community_id("192.168.1.52", 54585, "8.8.8.8", 53, "udp").as_deref(),
            Some("1:d/FP5EW3wiY1vCndhwleRRKHowQ=")
        );
        assert_eq!(
            community_id(
                "2001:470:e5bf:dead:4957:2174:e82c:4887",
                63943,
                "2607:f8b0:400c:c03::1a",
                25,
                "tcp",
            )
            .as_deref(),
            Some("1:/qFaeAR+gFe1KYjMzVDsMv+wgU4=")
        );
    }

    #[test]
    fn community_id_is_direction_independent() {
        let forward = community_id("192.168.1.52", 54585, "8.8.8.8", 53, "udp");
        let reverse = community_id("8.8.8.8", 53, "192.168.1.52", 54585, "udp");
        assert_eq!(forward, reverse);
    }

    #[test]
    fn community_id_rejects_unsupported_or_missing_endpoints() {
        assert!(community_id("10.0.0.1", 1, "10.0.0.2", 2, "icmp").is_none());
        assert!(community_id("0.0.0.0", 1, "10.0.0.2", 2, "tcp").is_none());
        assert!(community_id("not-an-ip", 1, "10.0.0.2", 2, "tcp").is_none());
        assert!(community_id("10.0.0.1", 1, "2001:db8::1", 2, "tcp").is_none());
    }

    #[test]
    fn dns_type_names_cover_common_records() {
        assert_eq!(dns_type_name(1), "A");
        assert_eq!(dns_type_name(28), "AAAA");
        assert_eq!(dns_type_name(16), "TXT");
        assert_eq!(dns_type_name(999), "999");
    }
}
