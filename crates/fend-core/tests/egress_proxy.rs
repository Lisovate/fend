//! End-to-end tests of the egress proxy against local servers.

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fend_core::egress::{
    handle_proxy_connection, AuditDecision, AuthToken, EgressAuditEvent, EgressPolicyHandle,
    EgressService, EgressUnixServer, ExternalProxyRelay, ProxyOptions, MAX_CONNECTIONS,
    MAX_HEAD_LEN,
};
use fend_core::policy::{EgressPolicy, HostRule};

const TIMEOUT: Duration = Duration::from_secs(10);
const TOKEN: [u8; 64] = *b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn allowing(rules: &[&str]) -> EgressPolicy {
    EgressPolicy {
        allow_hosts: rules
            .iter()
            .map(|rule| HostRule::parse(rule).unwrap())
            .collect(),
        ..EgressPolicy::default()
    }
}

/// Options for reaching the servers of these tests.
fn local() -> ProxyOptions {
    ProxyOptions {
        allow_loopback: true,
        ..ProxyOptions::default()
    }
}

/// A connection to a proxy that serves just this one.
fn open(handle: &EgressPolicyHandle, options: ProxyOptions) -> UnixStream {
    let (client, served) = UnixStream::pair().unwrap();
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    let handle = handle.clone();
    thread::spawn(move || handle_proxy_connection(served, &handle, &options));
    client
}

/// Send `request` and return everything that comes back.
fn exchange(mut client: UnixStream, request: &[u8]) -> String {
    client.write_all(request).unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    String::from_utf8(response).unwrap()
}

fn request(handle: &EgressPolicyHandle, request: &str) -> String {
    exchange(open(handle, local()), request.as_bytes())
}

fn read_until(stream: &mut impl Read, end: &str) -> String {
    let mut data = Vec::new();
    let mut byte = [0];
    while !data.ends_with(end.as_bytes()) {
        stream.read_exact(&mut byte).unwrap();
        data.push(byte[0]);
    }
    String::from_utf8(data).unwrap()
}

fn assert_established(client: &mut UnixStream) {
    let response = read_until(client, "\r\n\r\n");
    assert_eq!(response, "HTTP/1.1 200 Connection Established\r\n\r\n");
}

fn assert_status(response: &str, status: u16) {
    let expected = format!("HTTP/1.1 {status} ");
    assert!(response.starts_with(&expected), "{response:?}");
}

/// Events are recorded when a connection ends, shortly after the client sees
/// the end of it.
fn wait_for_events(handle: &EgressPolicyHandle, count: usize) -> Vec<EgressAuditEvent> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let events = handle.recent_events();
        if events.len() >= count && handle.stats().active_connections == 0 {
            assert_eq!(events.len(), count, "{events:?}");
            return events;
        }
        assert!(Instant::now() < deadline, "only {events:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// A TCP server that answers one connection with `serve`.
fn upstream<T: Send + 'static>(
    serve: impl FnOnce(TcpStream) -> T + Send + 'static,
) -> (u16, JoinHandle<T>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        serve(stream)
    });
    (port, server)
}

/// Echoes until the client stops sending, then says goodbye.
fn echo_upstream() -> (u16, JoinHandle<()>) {
    upstream(|mut stream| {
        let mut reader = stream.try_clone().unwrap();
        std::io::copy(&mut reader, &mut stream).unwrap();
        stream.write_all(b" bye").unwrap();
    })
}

const HTTP_RESPONSE: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";

/// Answers one HTTP request ending in `end`, and returns what it received.
fn http_upstream(end: &'static str) -> (u16, JoinHandle<String>) {
    upstream(move |mut stream| {
        let mut received = read_until(&mut stream, end);
        stream.write_all(HTTP_RESPONSE.as_bytes()).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        // Anything the proxy should not have forwarded.
        let _ = stream.read_to_string(&mut received);
        received
    })
}

/// A port nothing may connect to: the listener fails the test if it happens.
fn untouched_upstream() -> (u16, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    (listener.local_addr().unwrap().port(), listener)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("fend-egress-{}-{id}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn connect(path: &Path) -> UnixStream {
    let stream = UnixStream::connect(path).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream
}

#[test]
fn connect_tunnels_both_ways_and_passes_on_half_close() {
    let (port, server) = echo_upstream();
    let handle = EgressPolicyHandle::new(allowing(&[&format!("localhost:{port}")]));
    let mut client = open(&handle, local());
    // The last bytes belong to the tunnel already.
    write!(
        client,
        "CONNECT localhost:{port} HTTP/1.1\r\nHost: x\r\n\r\nearly"
    )
    .unwrap();
    assert_established(&mut client);
    assert_eq!(read_until(&mut client, "early"), "early");
    assert_eq!(handle.stats().active_connections, 1);
    assert_eq!(handle.stats().allowed, 1);

    client.write_all(b" late").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut rest = String::new();
    client.read_to_string(&mut rest).unwrap();
    assert_eq!(rest, " late bye");
    server.join().unwrap();

    let event = wait_for_events(&handle, 1).remove(0);
    assert_eq!(event.method, "CONNECT");
    assert_eq!((event.host.as_str(), event.port), ("localhost", port));
    assert_eq!(event.decision, AuditDecision::Allow);
    assert_eq!((event.bytes_out, event.bytes_in), (10, 14));
}

#[test]
fn large_transfers_arrive_intact() {
    const LEN: usize = 5_000_000;
    let (port, server) = echo_upstream();
    let handle = EgressPolicyHandle::new(allowing(&[&format!("localhost:{port}")]));
    let mut client = open(&handle, local());
    write!(client, "CONNECT localhost:{port} HTTP/1.1\r\n\r\n").unwrap();
    assert_established(&mut client);

    let data: Vec<u8> = (0..LEN).map(|index| (index % 251) as u8).collect();
    let mut writer = client.try_clone().unwrap();
    let sent = data.clone();
    let writer = thread::spawn(move || {
        writer.write_all(&sent).unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
    });
    let mut received = Vec::new();
    client.read_to_end(&mut received).unwrap();
    writer.join().unwrap();
    server.join().unwrap();
    assert!(received.strip_suffix(b" bye").unwrap() == data);
    assert_eq!(wait_for_events(&handle, 1)[0].bytes_out, LEN as u64);
}

#[test]
fn connect_is_denied_without_a_rule() {
    let (port, listener) = untouched_upstream();
    let handle = EgressPolicyHandle::new(allowing(&["example.com"]));
    for target in [format!("localhost:{port}"), "example.com:22".to_string()] {
        let response = request(&handle, &format!("CONNECT {target} HTTP/1.1\r\n\r\n"));
        assert_status(&response, 403);
    }
    assert!(listener.accept().is_err());
    let stats = handle.stats();
    assert_eq!((stats.denied, stats.allowed, stats.bytes_out), (2, 0, 0));
}

#[test]
fn plain_http_is_forwarded_in_origin_form() {
    let (port, server) = http_upstream("\r\n\r\n");
    let handle = EgressPolicyHandle::new(allowing(&[&format!("localhost:{port}")]));
    let response = request(
        &handle,
        &format!(
            "GET http://localhost:{port}/a?b HTTP/1.1\r\nHost: localhost:{port}\r\n\
             Proxy-Authorization: secret\r\nAccept: */*\r\n\r\n\
             GET http://evil.example/ HTTP/1.1\r\nHost: evil.example\r\n\r\n"
        ),
    );
    assert_eq!(response, HTTP_RESPONSE);
    let received = server.join().unwrap();
    assert_eq!(
        received,
        format!(
            "GET /a?b HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\
             Accept: */*\r\n\r\n"
        )
    );
    let event = wait_for_events(&handle, 1).remove(0);
    assert_eq!(event.method, "GET");
    assert_eq!(event.decision, AuditDecision::Allow);
    assert_eq!(event.bytes_out, received.len() as u64);
    assert_eq!(event.bytes_in, HTTP_RESPONSE.len() as u64);
}

#[test]
fn request_bodies_are_forwarded_and_nothing_after_them() {
    for (framing, body, end) in [
        ("Content-Length: 5", "hello", "hello"),
        (
            "Transfer-Encoding: chunked",
            "5;x\r\nhello\r\n0\r\n\r\n",
            "5\r\nhello\r\n0\r\n\r\n",
        ),
    ] {
        let (port, server) = http_upstream(end);
        let handle = EgressPolicyHandle::new(allowing(&[&format!("localhost:{port}")]));
        let mut client = open(&handle, local());
        let head = format!(
            "POST http://localhost:{port}/ HTTP/1.1\r\nHost: localhost:{port}\r\n{framing}\r\n\r\n"
        );
        client.write_all(head.as_bytes()).unwrap();
        thread::sleep(Duration::from_millis(20));
        let response = exchange(client, format!("{body}GET / HTTP/1.1\r\n").as_bytes());
        assert_eq!(response, HTTP_RESPONSE);
        let received = server.join().unwrap();
        assert!(
            received.ends_with(&format!("{framing}\r\n\r\n{end}")),
            "{received:?}"
        );
    }
}

#[test]
fn early_responses_reach_clients_that_are_still_sending() {
    let (port, server) = http_upstream("\r\n\r\n");
    let handle = EgressPolicyHandle::new(allowing(&[&format!("localhost:{port}")]));
    let response = request(
        &handle,
        &format!(
            "POST http://localhost:{port}/ HTTP/1.1\r\nHost: localhost:{port}\r\n\
             Content-Length: 1000\r\n\r\npartial"
        ),
    );
    assert_eq!(response, HTTP_RESPONSE);
    server.join().unwrap();
    wait_for_events(&handle, 1);
}

#[test]
fn plain_http_is_denied_by_default() {
    let handle = EgressPolicyHandle::new(allowing(&["example.com"]));
    let get = "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let response = request(&handle, get);
    assert_status(&response, 403);
    assert!(response.contains("plain HTTP"), "{response:?}");

    let head = "HEAD http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let response = request(&handle, head);
    assert_status(&response, 403);
    assert!(response.ends_with("\r\n\r\n"), "{response:?}");
}

#[test]
fn forbidding_plain_http_closes_tunnels_to_port_80() {
    let (port, server) = echo_upstream();
    let mut policy = allowing(&[
        "allowed.example:80",
        "localhost",
        "localhost:80",
        &format!("localhost:{port}"),
    ]);
    policy.forbid_plain_http = true;
    let handle = EgressPolicyHandle::new(policy);
    for host in ["allowed.example", "localhost"] {
        let response = request(&handle, &format!("CONNECT {host}:80 HTTP/1.1\r\n\r\n"));
        assert_status(&response, 403);
        assert!(response.contains("plain HTTP is forbidden"), "{response:?}");
    }
    let stats = handle.stats();
    assert_eq!((stats.denied, stats.allowed), (2, 0));

    // Whether something listens on port 443 depends on the machine, but either
    // answer means that the policy let the request through.
    let mut client = open(&handle, local());
    write!(client, "CONNECT localhost:443 HTTP/1.1\r\n\r\n").unwrap();
    let status = read_until(&mut client, "\r\n");
    let was_dialed = ["HTTP/1.1 200 ", "HTTP/1.1 502 "]
        .iter()
        .any(|start| status.starts_with(start));
    assert!(was_dialed, "{status:?}");
    drop(client);

    let mut client = open(&handle, local());
    write!(client, "CONNECT localhost:{port} HTTP/1.1\r\n\r\n").unwrap();
    assert_established(&mut client);
    client.shutdown(Shutdown::Write).unwrap();
    server.join().unwrap();
}

#[test]
fn malformed_and_mismatched_requests_get_400() {
    let (port, listener) = untouched_upstream();
    let handle = EgressPolicyHandle::new(allowing(&[&format!("localhost:{port}")]));
    let url = format!("http://localhost:{port}/");
    let host = format!("Host: localhost:{port}");
    let requests = [
        format!("GET {url} HTTP/1.1\r\nHost: evil.example\r\n\r\n"),
        format!("GET {url} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        format!("GET {url} HTTP/1.1\r\n\r\n"),
        format!("GET {url} HTTP/1.1\r\n{host}\r\n{host}\r\n\r\n"),
        format!("GET https://localhost:{port}/ HTTP/1.1\r\n{host}\r\n\r\n"),
        format!(
            "POST {url} HTTP/1.1\r\n{host}\r\nContent-Length: 1\r\n\
             Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ),
        format!("CONNECT localhost HTTP/1.1\r\n{host}\r\n\r\n"),
        "nonsense\r\n\r\n".to_string(),
        "GET / HTTP/1.1\n\n".to_string(),
    ];
    for text in &requests {
        assert_status(&request(&handle, text), 400);
    }
    assert!(listener.accept().is_err());
    assert_eq!(handle.stats().errors, requests.len() as u64);
}

#[test]
fn raw_ips_are_denied_unless_enabled() {
    let (port, server) = echo_upstream();
    let connect = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n");
    let mut policy = allowing(&[&format!("127.0.0.1:{port}")]);
    let handle = EgressPolicyHandle::new(policy.clone());
    let response = request(&handle, &connect);
    assert_status(&response, 403);
    assert!(response.contains("raw IP"), "{response:?}");

    policy.allow_raw_ips = true;
    handle.update_policy(policy);
    let mut client = open(&handle, local());
    client.write_all(connect.as_bytes()).unwrap();
    assert_established(&mut client);
    drop(client);
    server.join().unwrap_or_default();
}

#[test]
fn allowed_names_cannot_lead_to_internal_addresses() {
    let (port, listener) = untouched_upstream();
    let mut policy = allowing(&[
        &format!("localhost:{port}"),
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "[::ffff:127.0.0.1]",
    ]);
    policy.allow_raw_ips = true;
    let handle = EgressPolicyHandle::new(policy.clone());
    let assert_blocked = |target: &str| {
        let text = format!("CONNECT {target} HTTP/1.1\r\n\r\n");
        let response = exchange(open(&handle, ProxyOptions::default()), text.as_bytes());
        assert_status(&response, 403);
        assert!(response.contains("non-public"), "{response:?}");
    };
    for target in [
        &format!("localhost:{port}"),
        "127.0.0.1:443",
        "10.0.0.1:443",
        "169.254.169.254:443",
        "[::ffff:127.0.0.1]:443",
    ] {
        assert_blocked(target);
    }
    let url = format!("http://localhost:{port}/");
    let text = format!("GET {url} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
    let response = exchange(open(&handle, ProxyOptions::default()), text.as_bytes());
    assert_status(&response, 403);

    // Allowing private networks does not include the host itself.
    policy.allow_private_ips = true;
    handle.update_policy(policy);
    assert_blocked(&format!("localhost:{port}"));
    assert_blocked("169.254.169.254:443");

    assert!(listener.accept().is_err());
    assert_eq!(handle.stats().denied, 8);
    assert_eq!(handle.stats().allowed, 0);
}

#[test]
fn policy_updates_apply_to_new_requests_only() {
    let (port, server) = echo_upstream();
    let handle = EgressPolicyHandle::new(EgressPolicy::default());
    let connect = format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n");
    assert_status(&request(&handle, &connect), 403);

    // Even for connections that were opened before the update.
    let mut client = open(&handle, local());
    handle.update_policy(allowing(&[&format!("localhost:{port}")]));
    client.write_all(connect.as_bytes()).unwrap();
    assert_established(&mut client);

    handle.update_policy(EgressPolicy::default());
    assert_status(&request(&handle, &connect), 403);
    client.write_all(b"still open").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert_eq!(response, "still open bye");
    server.join().unwrap();
}

#[test]
fn unreachable_destinations_get_502() {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let handle = EgressPolicyHandle::new(allowing(&[&format!("localhost:{port}")]));
    let connect = format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n");
    assert_status(&request(&handle, &connect), 502);
    assert_eq!(handle.recent_events()[0].decision, AuditDecision::Error);
}

#[test]
fn auth_token_is_required_before_anything_else() {
    let (port, server) = echo_upstream();
    let handle = EgressPolicyHandle::new(allowing(&[&format!("localhost:{port}")]));
    let options = ProxyOptions {
        auth_token: Some(AuthToken::new(TOKEN)),
        ..local()
    };
    let connect = format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n");

    let mut wrong = TOKEN;
    wrong[63] ^= 1;
    for preamble in [&wrong[..], b""] {
        let mut client = open(&handle, options.clone());
        client
            .write_all(&[preamble, connect.as_bytes(), &[b' '; 64]].concat())
            .unwrap();
        // The connection just ends, possibly with a reset for the unread data.
        let mut response = Vec::new();
        let _ = client.read_to_end(&mut response);
        assert!(response.is_empty());
    }
    for event in wait_for_events(&handle, 2) {
        assert_eq!(event.decision, AuditDecision::Deny);
        assert!(event.reason.contains("authentication"), "{event:?}");
    }

    let mut client = open(&handle, options);
    // The token may arrive in pieces.
    client.write_all(&TOKEN[..10]).unwrap();
    thread::sleep(Duration::from_millis(20));
    client
        .write_all(&[&TOKEN[10..], connect.as_bytes()].concat())
        .unwrap();
    assert_established(&mut client);
    client.shutdown(Shutdown::Write).unwrap();
    server.join().unwrap();
    assert_eq!(
        wait_for_events(&handle, 3)[2].decision,
        AuditDecision::Allow
    );
}

#[test]
fn oversized_heads_get_431() {
    let handle = EgressPolicyHandle::new(allowing(&["example.com"]));
    let head = |padding: usize| {
        let start = "CONNECT other.example:443 HTTP/1.1\r\nX: ";
        format!("{start}{}\r\n\r\n", "a".repeat(padding - start.len() - 4))
    };
    // Exactly at the limit the request is still looked at.
    assert_status(&request(&handle, &head(MAX_HEAD_LEN)), 403);
    assert_status(&request(&handle, &head(MAX_HEAD_LEN + 1)), 431);
    assert_status(&request(&handle, &"a".repeat(MAX_HEAD_LEN * 3)), 431);
}

#[test]
fn unused_connections_are_not_reported() {
    let handle = EgressPolicyHandle::new(EgressPolicy::default());
    assert_eq!(exchange_nothing(&handle), "");
    wait_for_events(&handle, 0);
    assert_eq!(handle.stats().total_connections, 1);
    assert_eq!(handle.stats().errors, 0);
}

fn exchange_nothing(handle: &EgressPolicyHandle) -> String {
    let client = open(handle, local());
    client.shutdown(Shutdown::Write).unwrap();
    exchange(client.try_clone().unwrap(), b"")
}

#[test]
fn audit_log_and_stats_describe_every_connection() {
    let dir = TempDir::new();
    let path = dir.join("audit.jsonl");
    let (port, server) = echo_upstream();
    let policy = allowing(&[&format!("localhost:{port}")]);
    let handle = EgressPolicyHandle::with_audit_log(policy, &path).unwrap();
    assert_eq!(mode(&path), 0o600);

    assert_status(
        &request(&handle, "CONNECT evil.example:443 HTTP/1.1\r\n\r\n"),
        403,
    );
    assert_status(&request(&handle, "bad\r\n\r\n"), 400);
    let mut client = open(&handle, local());
    write!(client, "CONNECT localhost:{port} HTTP/1.1\r\n\r\nping").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    assert_established(&mut client);
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    server.join().unwrap();

    let events = wait_for_events(&handle, 3);
    let content = fs::read_to_string(&path).unwrap();
    let lines: Vec<serde_json::Value> = content
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    for (line, event) in lines.iter().zip(&events) {
        assert_eq!(*line, serde_json::to_value(event).unwrap());
        assert!(line["timestamp_ms"].as_u64().unwrap() > 1_600_000_000_000);
    }
    assert_eq!(lines[0]["decision"], "deny");
    assert_eq!(lines[0]["host"], "evil.example");
    assert_eq!(lines[1]["decision"], "error");
    assert_eq!(lines[2]["decision"], "allow");
    assert_eq!(lines[2]["bytes_out"], 4);
    assert_eq!(lines[2]["bytes_in"], 8);

    let stats = handle.stats();
    assert_eq!((stats.total_connections, stats.active_connections), (3, 0));
    assert_eq!((stats.allowed, stats.denied, stats.errors), (1, 1, 1));
    assert_eq!((stats.bytes_out, stats.bytes_in), (4, 8));
    assert_eq!(stats.audit_log_failures, 0);
}

/// Stands in for a proxy the user runs: answers with what it received.
fn external_proxy(path: &Path) -> JoinHandle<()> {
    let listener = UnixListener::bind(path).unwrap();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).unwrap();
        stream.write_all(b"external: ").unwrap();
        stream.write_all(&received).unwrap();
    })
}

#[test]
fn external_relay_passes_everything_but_the_token() {
    let dir = TempDir::new();
    let target = dir.join("external.sock");
    let external = external_proxy(&target);
    let handle = EgressPolicyHandle::new(EgressPolicy::default());
    let relay = ExternalProxyRelay::new(&target, handle.clone());
    let service = EgressService::External(relay).with_auth_token(AuthToken::new(TOKEN));
    let mut server = EgressUnixServer::bind(dir.join("egress.sock"), service).unwrap();

    let mut rejected = connect(server.path());
    rejected.write_all(&[b'x'; 64]).unwrap();
    assert_eq!(rejected.read(&mut [0]).unwrap(), 0);

    let mut client = connect(server.path());
    client.write_all(&TOKEN).unwrap();
    client.write_all(b"anything").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert_eq!(response, "external: anything");
    external.join().unwrap();

    let events = wait_for_events(&handle, 2);
    assert_eq!(events[0].decision, AuditDecision::Deny);
    assert_eq!(events[1].decision, AuditDecision::Allow);
    assert_eq!(events[1].method, "RELAY");
    assert_eq!((events[1].bytes_out, events[1].bytes_in), (8, 18));
    server.stop();
}

#[test]
fn external_relay_reports_a_missing_proxy() {
    let dir = TempDir::new();
    let handle = EgressPolicyHandle::new(EgressPolicy::default());
    let relay = ExternalProxyRelay::new(dir.join("missing.sock"), handle.clone());
    let (mut client, served) = UnixStream::pair().unwrap();
    relay.handle_connection(served);
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
    assert_eq!(handle.recent_events()[0].decision, AuditDecision::Error);
}

#[test]
fn unix_server_is_private_and_stops_cleanly() {
    let dir = TempDir::new();
    let path = dir.join("egress.sock");
    let (port, upstream) = upstream(|mut stream| {
        let mut data = Vec::new();
        let _ = stream.read_to_end(&mut data);
    });
    let handle = EgressPolicyHandle::new(allowing(&[&format!("localhost:{port}")]));
    let service = EgressService::Proxy {
        handle: handle.clone(),
        options: local(),
    };

    // Left behind by a process that is gone.
    drop(UnixListener::bind(&path).unwrap());
    let mut server = EgressUnixServer::bind(&path, service.clone()).unwrap();
    assert_eq!(mode(&path), 0o600);
    // A live server is not replaced, nor is a file that is no socket.
    assert!(EgressUnixServer::bind(&path, service.clone()).is_err());
    let file = dir.join("file");
    fs::write(&file, "precious").unwrap();
    assert!(EgressUnixServer::bind(&file, service.clone()).is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "precious");

    let mut tunnel = connect(&path);
    write!(tunnel, "CONNECT localhost:{port} HTTP/1.1\r\n\r\n").unwrap();
    assert_established(&mut tunnel);
    let mut idle = connect(&path);
    idle.write_all(b"CONN").unwrap();

    let started = Instant::now();
    server.stop();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(tunnel.read(&mut [0]).unwrap(), 0);
    let _ = idle.read(&mut [0]);
    upstream.join().unwrap();
    assert!(!path.exists());
    assert_eq!(handle.stats().active_connections, 0);
    server.stop();

    EgressUnixServer::bind(&path, service).unwrap();
    assert!(!path.exists(), "dropping a server stops it");
}

#[test]
fn connections_beyond_the_limit_are_refused() {
    let dir = TempDir::new();
    let handle = EgressPolicyHandle::new(EgressPolicy::default());
    let service = EgressService::proxy(handle.clone());
    let server = EgressUnixServer::bind(dir.join("egress.sock"), service).unwrap();
    let mut clients: Vec<_> = (0..MAX_CONNECTIONS)
        .map(|_| connect(server.path()))
        .collect();
    let mut refused = connect(server.path());
    assert_eq!(refused.read(&mut [0]).unwrap(), 0);
    assert!(handle.recent_events()[0].reason.contains("too many"));

    clients.pop();
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let mut client = connect(server.path());
        let _ = client.write_all(b"CONNECT a.com:443 HTTP/1.1\r\n\r\n");
        let mut response = String::new();
        let _ = client.read_to_string(&mut response);
        if response.starts_with("HTTP/1.1 403") {
            break;
        }
        assert!(Instant::now() < deadline, "the slot was not returned");
        thread::sleep(Duration::from_millis(5));
    }
}
