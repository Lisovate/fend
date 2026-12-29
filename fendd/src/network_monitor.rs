//! Poll /proc/net/tcp{,6} and log new outbound TCP connections.
//!
//! This is a coarse but zero-dep signal: enough to catch a postinstall
//! reaching for an exfil endpoint. Events are published over a small vsock
//! stream so the host can persist them in the structured audit log.

use crate::protocol::*;
use crate::server::{self, ConnectionGuard, ConnectionLimit};
use crate::subscribers::{self, Subscribers, MAX_EVENT_SUBSCRIBERS};
use crate::vsock::VsockStream;
use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

static EVENT_CONNECTIONS: ConnectionLimit = ConnectionLimit::new(MAX_EVENT_SUBSCRIBERS);

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct Conn {
    remote: String,
    port: u16,
    state: &'static str,
}

type SharedSubscribers = Arc<Mutex<Subscribers>>;

pub fn start() {
    let subscribers = SharedSubscribers::default();

    let poll_subscribers = subscribers.clone();
    std::thread::spawn(move || poll_loop(poll_subscribers));

    server::start_background(
        VSOCK_PORT_NETWORK_EVENTS,
        "network monitor",
        &EVENT_CONNECTIONS,
        move |conn, guard| subscribe(&subscribers, conn, guard),
    );
}

fn poll_loop(subscribers: SharedSubscribers) {
    let mut seen: HashSet<Conn> = HashSet::new();

    loop {
        std::thread::sleep(Duration::from_secs(2));
        let current = scan_connections();

        let mut events = Vec::new();
        for conn in current.difference(&seen) {
            eprintln!(
                "fendd: net connect {}:{} ({})",
                conn.remote, conn.port, conn.state
            );
            events.push(NetworkEventMsg {
                remote: conn.remote.clone(),
                port: conn.port,
                state: conn.state.to_string(),
            });
        }

        let mut subscribers = subscribers.lock().unwrap();
        subscribers.prune_closed();
        subscribers.broadcast(MessageType::NetworkEvent, &events);
        seen = current;
    }
}

fn subscribe(subscribers: &SharedSubscribers, mut conn: VsockStream, guard: ConnectionGuard) {
    if let Err(e) = subscribers::authenticate(&mut conn) {
        eprintln!("fendd: network event handshake failed: {}", e);
        return;
    }
    eprintln!("fendd: network event subscriber connected");
    subscribers.lock().unwrap().add(conn, guard);
}

fn scan_connections() -> HashSet<Conn> {
    let mut current = HashSet::new();

    if let Ok(data) = fs::read_to_string("/proc/net/tcp") {
        collect(&data, false, &mut current);
    }
    if let Ok(data) = fs::read_to_string("/proc/net/tcp6") {
        collect(&data, true, &mut current);
    }

    current
}

/// Parse /proc/net/tcp output, collecting ESTABLISHED and SYN_SENT outbound
/// connections. Columns (hex): sl local_address rem_address st tx_queue …
fn collect(data: &str, v6: bool, out: &mut HashSet<Conn>) {
    for line in data.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }

        let state = match parts[3] {
            "01" => "established",
            "02" => "syn_sent",
            _ => continue,
        };

        let rem = parts[2]; // e.g. "0100007F:1F90"
        let (ip_hex, port_hex) = match rem.split_once(':') {
            Some(p) => p,
            None => continue,
        };

        let port = match u16::from_str_radix(port_hex, 16) {
            Ok(p) => p,
            Err(_) => continue,
        };

        let ip = if v6 {
            parse_v6(ip_hex)
        } else {
            parse_v4(ip_hex)
        };
        if let Some(ip) = ip {
            // Skip loopback — noisy and not a real exfil signal.
            if is_local_address(&ip) {
                continue;
            }
            out.insert(Conn {
                remote: ip,
                port,
                state,
            });
        }
    }
}

/// Whether an address is loopback or unspecified, in any textual form and
/// including IPv4-mapped IPv6.
fn is_local_address(ip: &str) -> bool {
    let is_local_v4 = |v4: Ipv4Addr| v4.is_loopback() || v4.is_unspecified();
    match ip.parse() {
        Ok(IpAddr::V4(v4)) => is_local_v4(v4),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(is_local_v4)
        }
        Err(_) => false,
    }
}

/// Decode a little-endian v4 address in /proc/net format (e.g. "0100007F" → "127.0.0.1").
fn parse_v4(hex: &str) -> Option<String> {
    if hex.len() != 8 {
        return None;
    }
    let bytes: Vec<u8> = (0..4)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect();
    Some(format!(
        "{}.{}.{}.{}",
        bytes[3], bytes[2], bytes[1], bytes[0]
    ))
}

/// Decode a v6 address — /proc format is 8×4 nibbles grouped little-endian
/// per 32-bit word. We keep it simple: print as colon-separated hex groups.
fn parse_v6(hex: &str) -> Option<String> {
    if hex.len() != 32 {
        return None;
    }
    let mut parts = Vec::with_capacity(8);
    for word in 0..4 {
        let chunk = &hex[word * 8..word * 8 + 8];
        // Reverse byte order within each 32-bit word.
        let bytes: Vec<&str> = (0..4).map(|i| &chunk[i * 2..i * 2 + 2]).collect();
        parts.push(format!("{}{}", bytes[3], bytes[2]));
        parts.push(format!("{}{}", bytes[1], bytes[0]));
    }
    Some(parts.join(":"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collect_established_ipv4_connection() {
        let content =
            "  sl  local_address rem_address   st\n   0: 0F02000A:A1B2 22D8B85D:01BB 01\n";
        let mut out = HashSet::new();
        collect(content, false, &mut out);

        assert!(out.contains(&Conn {
            remote: "93.184.216.34".to_string(),
            port: 443,
            state: "established",
        }));
    }

    #[test]
    fn test_collect_syn_sent_ipv4_connection() {
        let content =
            "  sl  local_address rem_address   st\n   0: 0F02000A:A1B2 08080808:0035 02\n";
        let mut out = HashSet::new();
        collect(content, false, &mut out);

        assert!(out.contains(&Conn {
            remote: "8.8.8.8".to_string(),
            port: 53,
            state: "syn_sent",
        }));
    }

    #[test]
    fn test_collect_skips_loopback_and_non_outbound_states() {
        let content = "  sl  local_address rem_address   st\n   0: 0100007F:A1B2 0100007F:0BB8 01\n   1: 0F02000A:A1B2 08080808:0035 0A\n";
        let mut out = HashSet::new();
        collect(content, false, &mut out);

        assert!(out.is_empty());
    }

    #[test]
    fn test_collect_skips_ipv6_loopback() {
        // ::1, ::ffff:127.0.0.1 and :: as the kernel prints them.
        for remote in [
            "00000000000000000000000001000000",
            "0000000000000000FFFF00000100007F",
            "00000000000000000000000000000000",
        ] {
            let content = format!("header\n   0: {remote}:A1B2 {remote}:0BB8 01\n");
            let mut out = HashSet::new();
            collect(&content, true, &mut out);
            assert!(out.is_empty(), "{remote} was reported as {out:?}");
        }
    }

    #[test]
    fn test_collect_reports_public_ipv6() {
        let content = "header\n   0: 0:A1B2 60480120000060480000000088880000:01BB 01\n";
        let mut out = HashSet::new();
        collect(content, true, &mut out);

        assert!(out.contains(&Conn {
            remote: "2001:4860:4860:0000:0000:0000:0000:8888".to_string(),
            port: 443,
            state: "established",
        }));
    }

    #[test]
    fn test_is_local_address_handles_all_loopback_forms() {
        for ip in [
            "::1",
            "0000:0000:0000:0000:0000:0000:0000:0001",
            "0000:0000:0000:0000:0000:FFFF:7F00:0001",
            "127.0.0.1",
            "127.8.8.8",
            "0.0.0.0",
        ] {
            assert!(is_local_address(ip), "{ip}");
        }
        for ip in ["8.8.8.8", "2001:4860:4860::8888", "::2", "not an ip"] {
            assert!(!is_local_address(ip), "{ip}");
        }
    }
}
