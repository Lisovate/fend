use crate::egress_proxy;
use crate::protocol::*;
use crate::server::{self, ConnectionGuard, ConnectionLimit};
use crate::subscribers::{self, Subscribers, MAX_EVENT_SUBSCRIBERS};
use crate::vsock::VsockStream;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

static EVENT_CONNECTIONS: ConnectionLimit = ConnectionLimit::new(MAX_EVENT_SUBSCRIBERS);

/// Guarded by one lock so new subscribers can't miss or double-count a change.
#[derive(Default)]
struct PortMonitorState {
    known_ports: HashSet<u16>,
    subscribers: Subscribers,
}

type SharedState = Arc<Mutex<PortMonitorState>>;

/// Start the port monitor system:
/// 1. A polling thread that scans /proc/net/tcp every 2 seconds
/// 2. A vsock listener on port 1025 for event subscribers
pub fn start() {
    let state = SharedState::default();

    let poll_state = state.clone();
    std::thread::spawn(move || poll_loop(poll_state));

    server::start_background(
        VSOCK_PORT_EVENTS,
        "port monitor",
        &EVENT_CONNECTIONS,
        move |conn, guard| subscribe(&state, conn, guard),
    );
}

/// Poll /proc/net/tcp every 2 seconds and notify subscribers of changes.
fn poll_loop(state: SharedState) {
    loop {
        std::thread::sleep(Duration::from_secs(2));
        let current = scan_listening_ports();

        let mut state = state.lock().unwrap();
        state.subscribers.prune_closed();

        let events = port_changes(&state.known_ports, &current);
        state.subscribers.broadcast(MessageType::PortEvent, &events);
        state.known_ports = current;
    }
}

/// Authenticate a subscriber, send it the open ports, and register it.
fn subscribe(state: &SharedState, mut conn: VsockStream, guard: ConnectionGuard) {
    if let Err(e) = subscribers::authenticate(&mut conn) {
        eprintln!("fendd: port event handshake failed: {}", e);
        return;
    }
    eprintln!("fendd: port event subscriber connected");

    let mut state = state.lock().unwrap();
    let snapshot = port_changes(&HashSet::new(), &state.known_ports);
    if subscribers::send_events(&mut conn, MessageType::PortEvent, &snapshot).is_ok() {
        state.subscribers.add(conn, guard);
    }
}

fn port_changes(previous: &HashSet<u16>, current: &HashSet<u16>) -> Vec<PortEventMsg> {
    let event = |port: &u16, event: &str| PortEventMsg {
        port: *port,
        event: event.to_string(),
    };
    let opened = current.difference(previous).map(|p| event(p, "opened"));
    let closed = previous.difference(current).map(|p| event(p, "closed"));
    opened.chain(closed).collect()
}

/// Parse /proc/net/tcp format content for listening ports (state 0A = LISTEN).
fn parse_listening_ports(content: &str) -> HashSet<u16> {
    let mut ports = HashSet::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        if fields[3] != "0A" {
            continue;
        }
        if let Some(port_hex) = fields[1].split(':').nth(1) {
            if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                if port > 0 {
                    ports.insert(port);
                }
            }
        }
    }
    ports
}

/// Scan /proc/net/tcp and /proc/net/tcp6 for listening ports. fendd's own
/// tunnels are left out: the host forwards every reported port, which would
/// expose the egress proxy to everything running on the host.
fn scan_listening_ports() -> HashSet<u16> {
    let mut ports = HashSet::new();
    for path in &["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(content) = std::fs::read_to_string(path) {
            ports.extend(parse_listening_ports(&content));
        }
    }
    ports.retain(|&port| !egress_proxy::is_tunnel_port(port));
    ports
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_port_changes_reports_opened_and_closed() {
        let events = port_changes(&HashSet::from([80, 443]), &HashSet::from([443, 3000]));
        let events: Vec<_> = events.iter().map(|e| (e.port, e.event.as_str())).collect();
        assert_eq!(events, [(3000, "opened"), (80, "closed")]);
    }

    #[test]
    fn test_parse_listening_ports_basic() {
        let content = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n";
        let ports = parse_listening_ports(content);
        assert_eq!(ports, HashSet::from([3000]));
    }

    #[test]
    fn test_parse_listening_ports_non_listen() {
        let content =
            "  sl  local_address rem_address   st\n   0: 00000000:0050 00000000:0000 01\n";
        let ports = parse_listening_ports(content);
        assert!(ports.is_empty());
    }

    #[test]
    fn test_parse_listening_ports_multiple() {
        let content = "  sl  local_address rem_address   st\n   0: 00000000:0050 00000000:0000 0A\n   1: 00000000:01BB 00000000:0000 0A\n   2: 00000000:0050 00000001:1234 01\n";
        let ports = parse_listening_ports(content);
        assert!(ports.contains(&80));
        assert!(ports.contains(&443));
        assert_eq!(ports.len(), 2);
    }

    #[test]
    fn test_parse_listening_ports_empty() {
        let content = "  sl  local_address rem_address   st\n";
        let ports = parse_listening_ports(content);
        assert!(ports.is_empty());
    }

    #[test]
    fn test_parse_listening_ports_ipv6() {
        let content = "  sl  local_address                         remote_address                        st\n   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A\n";
        let ports = parse_listening_ports(content);
        assert_eq!(ports, HashSet::from([8080]));
    }
}
