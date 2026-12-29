//! The built-in HTTP proxy.

use std::io::{self, BufReader, Cursor, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use super::audit::{AuditDecision, ConnectionRecord, EgressPolicyHandle};
use super::dial::{dial, AddressRules, DialError};
use super::http::{forward_body, read_head, BodyError, HeadError, PlainRequest, Request, Status};
use super::relay::{clear_deadlines, copy, disconnect, is_timeout, relay, HalfClosed, Socket};
use super::service::{read_before, AuthToken, HANDSHAKE_TIMEOUT};
use super::tracker::Slot;
use crate::policy::{Host, PolicyDecision};

/// Limits for reading what a refused client is still sending.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);
const DRAIN_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone, Default)]
pub struct ProxyOptions {
    /// Require this token at the start of every connection.
    pub auth_token: Option<AuthToken>,
    /// Permit destinations on loopback addresses. For tests only: it exposes
    /// the host's own services to the guest.
    pub allow_loopback: bool,
}

/// Serve one connected socket with the built-in proxy until it closes.
pub fn handle_proxy_connection(
    client: impl Into<OwnedFd>,
    handle: &EgressPolicyHandle,
    options: &ProxyOptions,
) {
    serve_proxy(client.into().into(), handle, options, &Slot::standalone());
}

/// A request that will not be served.
struct Refusal {
    decision: AuditDecision,
    /// For the audit log.
    reason: String,
    /// For the client, unless it should not get an answer.
    answer: Option<(Status, String)>,
}

impl Refusal {
    fn error(status: Status, reason: String) -> Self {
        Self {
            decision: AuditDecision::Error,
            answer: Some((status, reason.clone())),
            reason,
        }
    }

    fn denied(reason: String, message: String) -> Self {
        Self {
            decision: AuditDecision::Deny,
            reason,
            answer: Some((Status::Forbidden, message)),
        }
    }

    fn silent(decision: AuditDecision, reason: String) -> Self {
        Self {
            decision,
            reason,
            answer: None,
        }
    }
}

pub(super) fn serve_proxy(
    client: Socket,
    handle: &EgressPolicyHandle,
    options: &ProxyOptions,
    slot: &Slot,
) {
    let Ok(client) = slot.watch(client) else {
        return;
    };
    let mut proxy = Proxy {
        client,
        handle,
        options,
        slot,
        record: ConnectionRecord::start(handle),
    };
    match proxy.run() {
        Ok(Some(reason)) => proxy.record.log(AuditDecision::Allow, reason),
        Ok(None) => {}
        Err(refusal) => {
            // Record first, so that the event exists once the client knows.
            proxy.record.reject(refusal.decision, refusal.reason);
            if let Some((status, message)) = refusal.answer {
                let is_head_request = proxy.record.method == "HEAD";
                let response = status.response(&message, is_head_request);
                let _ = answer_and_drain(&proxy.client, &response);
            }
        }
    }
}

/// Send a final response. Closing a socket with unread data can destroy the
/// response in flight, so read what the client is still sending first.
fn answer_and_drain(mut client: &Socket, response: &[u8]) -> io::Result<()> {
    client.write_all(response)?;
    client.shutdown(Shutdown::Write)?;
    let deadline = Instant::now() + DRAIN_TIMEOUT;
    let mut buffer = [0u8; 4096];
    let mut drained = 0;
    while drained < DRAIN_LIMIT {
        match read_before(client, &mut buffer, deadline)? {
            0 => break,
            count => drained += count,
        }
    }
    Ok(())
}

struct Proxy<'a> {
    client: Arc<Socket>,
    handle: &'a EgressPolicyHandle,
    options: &'a ProxyOptions,
    slot: &'a Slot,
    record: ConnectionRecord,
}

impl Proxy<'_> {
    /// Returns what allowed the connection, once it has ended, or `None` if the
    /// client did not ask for anything.
    fn run(&mut self) -> Result<Option<String>, Refusal> {
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let internal = |error: io::Error| Refusal::silent(AuditDecision::Error, error.to_string());
        self.client
            .set_write_timeout(Some(HANDSHAKE_TIMEOUT))
            .map_err(internal)?;
        if let Some(token) = &self.options.auth_token {
            token.verify(&self.client, deadline).map_err(|error| {
                let reason = format!("authentication failed: {error}");
                Refusal::silent(AuditDecision::Deny, reason)
            })?;
        }

        let (head, rest) = match read_head(&self.client, deadline) {
            Ok(result) => result,
            // Clients may open connections ahead of time and not use them.
            Err(HeadError::Closed { was_empty: true }) => return Ok(None),
            Err(HeadError::Closed { was_empty: false }) => {
                let reason = "client disconnected during the request".to_string();
                return Err(Refusal::silent(AuditDecision::Error, reason));
            }
            Err(HeadError::Bad(bad)) => return Err(Refusal::error(bad.status, bad.reason)),
        };
        let request =
            Request::parse(&head).map_err(|bad| Refusal::error(bad.status, bad.reason))?;
        self.record.method = request.method.to_string();
        if request.method == "CONNECT" {
            self.tunnel(&request, &rest).map(Some)
        } else {
            self.forward(request, rest).map(Some)
        }
    }

    fn tunnel(&mut self, request: &Request, rest: &[u8]) -> Result<String, Refusal> {
        let (host, port) = request
            .connect_target()
            .map_err(|bad| Refusal::error(bad.status, bad.reason))?;
        let (upstream, reason) = self.open(&host, port, false)?;
        self.record.count(AuditDecision::Allow);

        let established = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        let result = (&*self.client)
            .write_all(established)
            // The client may have started talking without waiting for that.
            .and_then(|()| self.send(&upstream, rest))
            .and_then(|()| relay(&self.client, &upstream, &self.record));
        Ok(describe(reason, result))
    }

    fn forward(&mut self, request: Request, rest: Vec<u8>) -> Result<String, Refusal> {
        let request = request
            .into_plain()
            .map_err(|bad| Refusal::error(bad.status, bad.reason))?;
        let (upstream, reason) = self.open(&request.host, request.port, true)?;
        self.record.count(AuditDecision::Allow);
        let result = self.exchange(&upstream, &request, rest);
        disconnect(&self.client, &upstream);
        Ok(describe(reason, result))
    }

    /// Apply the policy to `host:port` and connect to it.
    fn open(
        &mut self,
        host: &Host,
        port: u16,
        is_plain_http: bool,
    ) -> Result<(Arc<Socket>, String), Refusal> {
        self.record.host = host.to_string();
        self.record.port = port;
        let (decision, allow_private) = self.handle.evaluate(host, port, is_plain_http);
        let rule = match decision {
            PolicyDecision::Allow { rule } => rule,
            PolicyDecision::Deny { reason } => {
                return Err(Refusal::denied(reason.clone(), reason));
            }
        };
        let rules = AddressRules {
            allow_private,
            allow_loopback: self.options.allow_loopback,
        };
        // The guest learns neither internal addresses nor host error details.
        let upstream = dial(host, port, rules).map_err(|error| match error {
            DialError::Forbidden(ip) => Refusal::denied(
                format!("{host} resolves to the non-public address {ip}"),
                format!("{host} resolves to a non-public address"),
            ),
            DialError::Resolve(error) => Refusal {
                decision: AuditDecision::Error,
                reason: format!("cannot resolve {host}: {error}"),
                answer: Some((Status::BadGateway, format!("cannot resolve {host}"))),
            },
            DialError::Connect(error) => Refusal {
                decision: AuditDecision::Error,
                reason: format!("cannot connect to {host}:{port}: {error}"),
                answer: Some((
                    if is_timeout(&error) {
                        Status::GatewayTimeout
                    } else {
                        Status::BadGateway
                    },
                    format!("cannot connect to {host}:{port}"),
                )),
            },
        })?;
        let upstream = self
            .slot
            .watch(OwnedFd::from(upstream).into())
            .map_err(|error| Refusal::silent(AuditDecision::Error, error.to_string()))?;
        Ok((upstream, format!("allowed by rule {rule}")))
    }

    fn send(&self, mut upstream: &Socket, bytes: &[u8]) -> io::Result<()> {
        upstream.write_all(bytes)?;
        self.record.add_bytes_out(bytes.len() as u64);
        Ok(())
    }

    /// Send the request while relaying the response, which may well start (or
    /// even end) before the request body does.
    fn exchange(&self, upstream: &Socket, request: &PlainRequest, rest: Vec<u8>) -> io::Result<()> {
        let client = &*self.client;
        clear_deadlines(upstream)?;
        client.set_read_timeout(None)?;
        client.set_write_timeout(None)?;
        self.send(upstream, &request.head)?;

        let request_sent = HalfClosed::new();
        thread::scope(|scope| {
            thread::Builder::new()
                .name("egress-body".to_string())
                .spawn_scoped(scope, || {
                    let mut from = BufReader::new(Cursor::new(rest).chain(client));
                    let mut to = CountingWriter {
                        socket: upstream,
                        record: &self.record,
                    };
                    match forward_body(request.body, &mut from, &mut to) {
                        // The upstream may have answered without reading it all.
                        // Its sending side is not shut down after a complete
                        // body, as some servers take that for a cancellation.
                        Ok(()) | Err(BodyError::Upstream) => {
                            let _ = request_sent.set(Instant::now());
                        }
                        Err(BodyError::Client) => disconnect(client, upstream),
                    }
                })?;
            let result = copy(upstream, client, &request_sent, |count| {
                self.record.add_bytes_in(count);
            });
            // Unblocks the other thread if the body never completes.
            disconnect(client, upstream);
            result
        })
    }
}

struct CountingWriter<'a> {
    socket: &'a Socket,
    record: &'a ConnectionRecord,
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = self.socket.write(bytes)?;
        self.record.add_bytes_out(count as u64);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn describe(reason: String, result: io::Result<()>) -> String {
    match result {
        Ok(()) => reason,
        Err(error) => format!("{reason}; the connection broke: {error}"),
    }
}
