//! Strict HTTP/1.1 request parsing for the proxy.
//!
//! The proxy and the destination have to agree on where a request ends and
//! which host it is for. Otherwise a guest could smuggle a second request, for
//! a host that is not allowed, past the policy. So anything ambiguous is
//! refused rather than repaired.

use std::io::{self, BufRead, Read, Write};
use std::time::Instant;

use super::relay::{is_timeout, Socket};
use super::service::read_before;
use crate::policy::{Host, DEFAULT_HTTP_PORT};

/// Largest accepted request line plus headers.
pub const MAX_HEAD_LEN: usize = 16 * 1024;
const MAX_CHUNK_LINE_LEN: u64 = 4 * 1024;

const PLAIN_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Status {
    BadRequest,
    Forbidden,
    MethodNotAllowed,
    RequestTimeout,
    HeadTooLarge,
    BadGateway,
    GatewayTimeout,
    VersionNotSupported,
}

impl Status {
    fn line(self) -> &'static str {
        match self {
            Self::BadRequest => "400 Bad Request",
            Self::Forbidden => "403 Forbidden",
            Self::MethodNotAllowed => "405 Method Not Allowed",
            Self::RequestTimeout => "408 Request Timeout",
            Self::HeadTooLarge => "431 Request Header Fields Too Large",
            Self::BadGateway => "502 Bad Gateway",
            Self::GatewayTimeout => "504 Gateway Timeout",
            Self::VersionNotSupported => "505 HTTP Version Not Supported",
        }
    }

    /// A complete response explaining the error to whoever runs the client.
    pub(super) fn response(self, message: &str, is_head_request: bool) -> Vec<u8> {
        let body = format!("fend: {message}\n");
        let mut response = format!(
            "HTTP/1.1 {}\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            self.line(),
            body.len()
        );
        if !is_head_request {
            response.push_str(&body);
        }
        response.into_bytes()
    }
}

/// Why a request was refused, and how to answer it.
#[derive(Debug)]
pub(super) struct BadRequest {
    pub(super) status: Status,
    pub(super) reason: String,
}

fn bad(reason: impl Into<String>) -> BadRequest {
    BadRequest {
        status: Status::BadRequest,
        reason: reason.into(),
    }
}

#[derive(Debug)]
pub(super) enum HeadError {
    /// The client left without sending a complete head.
    Closed {
        was_empty: bool,
    },
    Bad(BadRequest),
}

/// Read up to the blank line that ends the headers. Returns the head without
/// that blank line, and what was already read past it.
pub(super) fn read_head(
    client: &Socket,
    deadline: Instant,
) -> Result<(Vec<u8>, Vec<u8>), HeadError> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let count = match read_before(client, &mut chunk, deadline) {
            Ok(0) => {
                return Err(HeadError::Closed {
                    was_empty: data.is_empty(),
                })
            }
            Ok(count) => count,
            Err(error) if is_timeout(&error) => {
                return Err(HeadError::Bad(BadRequest {
                    status: Status::RequestTimeout,
                    reason: "timed out waiting for the request".to_string(),
                }))
            }
            Err(_) => return Err(HeadError::Closed { was_empty: false }),
        };
        // The terminator may straddle two reads.
        let search_from = data.len().saturating_sub(3);
        data.extend_from_slice(&chunk[..count]);
        let end = data[search_from..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|position| search_from + position);
        if end.map_or(data.len(), |end| end + 4) > MAX_HEAD_LEN {
            return Err(HeadError::Bad(BadRequest {
                status: Status::HeadTooLarge,
                reason: format!("request head exceeds {MAX_HEAD_LEN} bytes"),
            }));
        }
        if let Some(end) = end {
            let rest = data.split_off(end + 4);
            data.truncate(end);
            return Ok((data, rest));
        }
        // A client using bare line feeds would never send the terminator.
        if data
            .windows(2)
            .any(|pair| pair[1] == b'\n' && pair[0] != b'\r')
        {
            return Err(HeadError::Bad(bad("line without a carriage return")));
        }
    }
}

struct Header<'a> {
    name: &'a str,
    value: &'a [u8],
}

pub(super) struct Request<'a> {
    pub(super) method: &'a str,
    target: &'a str,
    is_http_1_1: bool,
    headers: Vec<Header<'a>>,
}

/// How the end of a request body is determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Body {
    Length(u64),
    Chunked,
}

/// A validated request to forward over plain HTTP.
#[derive(Debug)]
pub(super) struct PlainRequest {
    pub(super) host: Host,
    pub(super) port: u16,
    pub(super) body: Body,
    /// The rewritten request line and headers, including the blank line.
    pub(super) head: Vec<u8>,
}

fn is_token(text: &[u8]) -> bool {
    !text.is_empty()
        && text
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte))
}

fn trim(value: &[u8]) -> &[u8] {
    let is_space = |byte: &u8| matches!(byte, b' ' | b'\t');
    let start = value.iter().position(|byte| !is_space(byte));
    let end = value.iter().rposition(|byte| !is_space(byte));
    match (start, end) {
        (Some(start), Some(end)) => &value[start..=end],
        _ => &[],
    }
}

/// Split at `\r\n`, leaving stray carriage returns and line feeds in place for
/// the caller to refuse.
fn split_lines(head: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut rest = head;
    while let Some(end) = rest.windows(2).position(|pair| pair == b"\r\n") {
        lines.push(&rest[..end]);
        rest = &rest[end + 2..];
    }
    lines.push(rest);
    lines
}

impl<'a> Request<'a> {
    /// Parse a head as returned by [`read_head`].
    pub(super) fn parse(head: &'a [u8]) -> Result<Self, BadRequest> {
        let mut lines = split_lines(head).into_iter();
        let request_line = lines
            .next()
            .and_then(|line| std::str::from_utf8(line).ok())
            .filter(|line| line.bytes().all(|byte| matches!(byte, b' '..=b'~')))
            .ok_or_else(|| bad("malformed request line"))?;
        let parts: Vec<_> = request_line.split(' ').collect();
        let [method, target, version] = parts[..] else {
            return Err(bad("malformed request line"));
        };
        if !is_token(method.as_bytes()) || target.is_empty() {
            return Err(bad("malformed request line"));
        }
        let is_http_1_1 = match version {
            "HTTP/1.1" => true,
            "HTTP/1.0" => false,
            _ => {
                return Err(BadRequest {
                    status: Status::VersionNotSupported,
                    reason: "unsupported HTTP version".to_string(),
                })
            }
        };
        let headers = lines.map(Self::parse_header).collect::<Result<_, _>>()?;
        Ok(Self {
            method,
            target,
            is_http_1_1,
            headers,
        })
    }

    fn parse_header(line: &'a [u8]) -> Result<Header<'a>, BadRequest> {
        // This also refuses folded lines and spaces before the colon.
        let malformed = || bad("malformed header");
        let colon = line
            .iter()
            .position(|byte| *byte == b':')
            .ok_or_else(malformed)?;
        let (name, value) = (&line[..colon], trim(&line[colon + 1..]));
        let is_clean = value
            .iter()
            .all(|byte| *byte == b'\t' || !byte.is_ascii_control());
        if !is_token(name) || !is_clean {
            return Err(malformed());
        }
        let name = std::str::from_utf8(name).map_err(|_| malformed())?;
        Ok(Header { name, value })
    }

    fn values(&self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.headers
            .iter()
            .filter(move |header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value)
    }

    /// The value of a header that may appear only once.
    fn single(&self, name: &'a str) -> Result<Option<&'a str>, BadRequest> {
        let mut values = self.values(name);
        let Some(value) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() {
            return Err(bad(format!("more than one {name} header")));
        }
        std::str::from_utf8(value)
            .map(Some)
            .map_err(|_| bad(format!("malformed {name} header")))
    }

    /// The destination of a `CONNECT` request.
    ///
    /// HTTP/1.0 is fine here, and what older Python versions send. A `Host`
    /// header is ignored because the tunnel goes to the target regardless.
    pub(super) fn connect_target(&self) -> Result<(Host, u16), BadRequest> {
        match Host::parse_authority(self.target) {
            Ok((host, Some(port))) => Ok((host, port)),
            Ok((_, None)) => Err(bad("CONNECT needs a port")),
            Err(reason) => Err(bad(format!("invalid CONNECT target: {reason}"))),
        }
    }

    /// Validate a request for an `http://` URL and rewrite it for the origin.
    pub(super) fn into_plain(self) -> Result<PlainRequest, BadRequest> {
        if !PLAIN_METHODS.contains(&self.method) {
            return Err(BadRequest {
                status: Status::MethodNotAllowed,
                reason: format!("method {} is not supported", self.method),
            });
        }
        if !self.is_http_1_1 {
            return Err(BadRequest {
                status: Status::VersionNotSupported,
                reason: "plain requests need HTTP/1.1".to_string(),
            });
        }
        let (scheme, rest) = self
            .target
            .split_once("://")
            .ok_or_else(|| bad("the request target is not an absolute URL"))?;
        if !scheme.eq_ignore_ascii_case("http") {
            return Err(bad("only http:// URLs can be requested; use CONNECT"));
        }
        if rest.contains('#') {
            return Err(bad("the URL has a fragment"));
        }
        let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        let parse_authority = |text: &str| {
            Host::parse_authority(text)
                .map(|(host, port)| (host, port.unwrap_or(DEFAULT_HTTP_PORT)))
        };
        let (host, port) = parse_authority(authority)
            .map_err(|reason| bad(format!("invalid host in URL: {reason}")))?;

        let host_header = self
            .single("Host")?
            .ok_or_else(|| bad("missing Host header"))?;
        let named = parse_authority(host_header)
            .map_err(|reason| bad(format!("invalid Host header: {reason}")))?;
        if named != (host.clone(), port) {
            return Err(bad("the Host header does not match the URL"));
        }

        let body = self.body()?;
        let head = self.rewrite(&host, port, path)?;
        Ok(PlainRequest {
            host,
            port,
            body,
            head,
        })
    }

    fn body(&self) -> Result<Body, BadRequest> {
        let length = self.single("Content-Length")?;
        let encoding = self.single("Transfer-Encoding")?;
        match (length, encoding) {
            (Some(_), Some(_)) => Err(bad("both Content-Length and Transfer-Encoding")),
            (None, None) => Ok(Body::Length(0)),
            (None, Some(encoding)) if encoding.eq_ignore_ascii_case("chunked") => Ok(Body::Chunked),
            (None, Some(_)) => Err(bad("unsupported Transfer-Encoding")),
            // `u64::from_str` alone would accept a leading `+`.
            (Some(length), None) => Some(length)
                .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|text| text.parse().ok())
                .map(Body::Length)
                .ok_or_else(|| bad("invalid Content-Length")),
        }
    }

    /// The head as the origin server should see it: with its own path, one
    /// canonical `Host`, and nothing that was meant for the proxy.
    fn rewrite(&self, host: &Host, port: u16, path: &str) -> Result<Vec<u8>, BadRequest> {
        let mut dropped = vec![
            "host".to_string(),
            "connection".to_string(),
            "keep-alive".to_string(),
            "te".to_string(),
            "upgrade".to_string(),
        ];
        for value in self.values("Connection") {
            for option in value.split(|byte| *byte == b',') {
                let option = String::from_utf8_lossy(trim(option)).to_ascii_lowercase();
                // Dropping these would change what the request means.
                if ["host", "content-length", "transfer-encoding"].contains(&option.as_str()) {
                    return Err(bad(format!("Connection header names {option}")));
                }
                dropped.push(option);
            }
        }

        let slash = if path.starts_with('/') { "" } else { "/" };
        let mut head = format!("{} {slash}{path} HTTP/1.1\r\nHost: {host}", self.method);
        if port != DEFAULT_HTTP_PORT {
            head.push_str(&format!(":{port}"));
        }
        head.push_str("\r\nConnection: close\r\n");
        let mut head = head.into_bytes();
        for header in &self.headers {
            let name = header.name.to_ascii_lowercase();
            if name.starts_with("proxy-") || dropped.contains(&name) {
                continue;
            }
            head.extend_from_slice(header.name.as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(header.value);
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"\r\n");
        Ok(head)
    }
}

/// Which side made forwarding a body fail.
#[derive(Debug)]
pub(super) enum BodyError {
    Client,
    Upstream,
}

/// Forward exactly one body. Whatever the client sends after it is left alone:
/// it would reach the server as another request, unseen by the policy.
pub(super) fn forward_body(
    body: Body,
    from: &mut impl BufRead,
    to: &mut impl Write,
) -> Result<(), BodyError> {
    let mut send = |bytes: &[u8]| to.write_all(bytes).map_err(|_| BodyError::Upstream);
    match body {
        Body::Length(length) => forward_exactly(length, from, &mut send),
        Body::Chunked => loop {
            let line = read_line(from)?;
            // Extensions are dropped.
            let digits = line.split(|byte| *byte == b';').next().unwrap_or_default();
            let size = parse_chunk_size(trim(digits)).ok_or(BodyError::Client)?;
            if size == 0 {
                // Trailers are optional to forward, and dropped as well.
                let mut budget = MAX_HEAD_LEN;
                loop {
                    let trailer = read_line(from)?;
                    if trailer.is_empty() {
                        return send(b"0\r\n\r\n");
                    }
                    budget = budget.checked_sub(trailer.len()).ok_or(BodyError::Client)?;
                }
            }
            send(format!("{size:x}\r\n").as_bytes())?;
            forward_exactly(size, from, &mut send)?;
            if !read_line(from)?.is_empty() {
                return Err(BodyError::Client);
            }
            send(b"\r\n")?;
        },
    }
}

fn parse_chunk_size(digits: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(digits).ok()?;
    // `from_str_radix` alone would accept a leading `+`.
    text.bytes()
        .all(|byte| byte.is_ascii_hexdigit())
        .then(|| u64::from_str_radix(text, 16).ok())?
}

fn read_line(from: &mut impl BufRead) -> Result<Vec<u8>, BodyError> {
    let mut line = Vec::new();
    from.take(MAX_CHUNK_LINE_LEN)
        .read_until(b'\n', &mut line)
        .map_err(|_| BodyError::Client)?;
    if !line.ends_with(b"\r\n") {
        return Err(BodyError::Client);
    }
    line.truncate(line.len() - 2);
    if line.contains(&b'\r') {
        return Err(BodyError::Client);
    }
    Ok(line)
}

fn forward_exactly(
    mut remaining: u64,
    from: &mut impl BufRead,
    send: &mut impl FnMut(&[u8]) -> Result<(), BodyError>,
) -> Result<(), BodyError> {
    while remaining > 0 {
        let available = match from.fill_buf() {
            Ok([]) => return Err(BodyError::Client),
            Ok(available) => available,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(BodyError::Client),
        };
        let count = usize::try_from(remaining).map_or(available.len(), |n| n.min(available.len()));
        send(&available[..count])?;
        from.consume(count);
        remaining -= count as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(head: &str) -> Result<PlainRequest, BadRequest> {
        Request::parse(head.as_bytes())?.into_plain()
    }

    #[test]
    fn plain_requests_are_rewritten_for_the_origin() {
        let request = plain(
            "GET http://Example.com.:8080/a?b=c HTTP/1.1\r\n\
             User-Agent: test\r\n\
             hOST: example.com:8080\r\n\
             Proxy-Authorization: Basic c2VjcmV0\r\n\
             Proxy-Connection: keep-alive\r\n\
             Connection: keep-alive, X-Hop\r\n\
             Keep-Alive: timeout=5\r\n\
             X-Hop: 1\r\n\
             X-Kept:   two words  ",
        )
        .unwrap();
        assert_eq!(request.host.to_string(), "example.com");
        assert_eq!((request.port, request.body), (8080, Body::Length(0)));
        assert_eq!(
            String::from_utf8(request.head).unwrap(),
            "GET /a?b=c HTTP/1.1\r\nHost: example.com:8080\r\nConnection: close\r\n\
             User-Agent: test\r\nX-Kept: two words\r\n\r\n"
        );
    }

    #[test]
    fn paths_become_origin_form() {
        for (url, path) in [
            ("http://a.com", "/"),
            ("HTTP://a.com/", "/"),
            ("http://a.com?q=http://b.com/", "/?q=http://b.com/"),
            ("http://a.com:80//x", "//x"),
        ] {
            let request = plain(&format!("GET {url} HTTP/1.1\r\nHost: a.com")).unwrap();
            let head = String::from_utf8(request.head).unwrap();
            assert!(head.starts_with(&format!("GET {path} HTTP/1.1\r\nHost: a.com\r\n")));
        }
    }

    #[test]
    fn ambiguous_requests_are_refused() {
        for head in [
            "",
            "GET http://a.com/",
            "GET  http://a.com/ HTTP/1.1\r\nHost: a.com",
            "GET http://a.com/ HTTP/1.1 \r\nHost: a.com",
            "GET http://a.com/\tx HTTP/1.1\r\nHost: a.com",
            "GET / HTTP/1.1\r\nHost: a.com",
            "OPTIONS * HTTP/1.1\r\nHost: a.com",
            "GET https://a.com/ HTTP/1.1\r\nHost: a.com",
            "GET ftp://a.com/ HTTP/1.1\r\nHost: a.com",
            "GET http://u@a.com/ HTTP/1.1\r\nHost: a.com",
            "GET http://u:p@a.com/ HTTP/1.1\r\nHost: a.com",
            "GET http://a.com\\@b.com/ HTTP/1.1\r\nHost: a.com",
            "GET http:///x HTTP/1.1\r\nHost: a.com",
            "GET http://a.com/#x HTTP/1.1\r\nHost: a.com",
            "GET http://a.com/ HTTP/1.1",
            "GET http://a.com/ HTTP/1.1\r\nHost: b.com",
            "GET http://a.com/ HTTP/1.1\r\nHost: a.com:81",
            "GET http://a.com/ HTTP/1.1\r\nHost: a.com\r\nHost: a.com",
            "GET http://a.com/ HTTP/1.1\r\nHost : a.com",
            "GET http://a.com/ HTTP/1.1\r\nHost: a.com\r\n folded",
            "GET http://a.com/ HTTP/1.1\r\nHost: a.com\r\nX: a\nHost: b.com",
            "GET http://a.com/ HTTP/1.1\r\nHost: a.com\r\nX: a\rb",
            "GET http://a.com/ HTTP/1.1\r\nHost: a.com\r\nX: a\0b",
            "GET http://a.com/ HTTP/1.1\r\nHost: a.com\r\nno-colon",
            "GET http://a.com/ HTTP/1.1\r\nHost: a.com\r\nConnection: Content-Length",
            "POST http://a.com/ HTTP/1.1\r\nHost: a.com\r\nContent-Length: +1",
            "POST http://a.com/ HTTP/1.1\r\nHost: a.com\r\nContent-Length: ",
            "POST http://a.com/ HTTP/1.1\r\nHost: a.com\r\nContent-Length: 1, 1",
            "POST http://a.com/ HTTP/1.1\r\nHost: a.com\r\nContent-Length: 1\r\nContent-Length: 1",
            "POST http://a.com/ HTTP/1.1\r\nHost: a.com\r\nContent-Length: 1\r\nTransfer-Encoding: chunked",
            "POST http://a.com/ HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip, chunked",
            "POST http://a.com/ HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
        ] {
            let error = plain(head).unwrap_err();
            assert_eq!(error.status, Status::BadRequest, "{head:?}");
        }
        let status = |head| plain(head).unwrap_err().status;
        assert_eq!(
            status("TRACE http://a.com/ HTTP/1.1\r\nHost: a.com"),
            Status::MethodNotAllowed
        );
        for version in ["HTTP/1.0", "HTTP/2.0", "http/1.1"] {
            let head = format!("GET http://a.com/ {version}\r\nHost: a.com");
            assert_eq!(
                plain(&head).unwrap_err().status,
                Status::VersionNotSupported
            );
        }
    }

    #[test]
    fn connect_targets_need_a_host_and_port() {
        let target = |target: &str| {
            let head = format!("CONNECT {target} HTTP/1.0");
            let request = Request::parse(head.as_bytes()).unwrap();
            request
                .connect_target()
                .map(|(host, port)| format!("{host} {port}"))
                .ok()
        };
        assert_eq!(target("A.com:443").as_deref(), Some("a.com 443"));
        assert_eq!(target("[::1]:22").as_deref(), Some("[::1] 22"));
        for bad in [
            "a.com",
            "a.com:",
            "a.com:0",
            "::1:22",
            "http://a.com:80",
            "u@a.com:443",
        ] {
            assert_eq!(target(bad), None, "{bad}");
        }
    }

    fn forward(body: Body, input: &str) -> (Result<(), BodyError>, String, String) {
        let mut from = input.as_bytes();
        let mut to = Vec::new();
        let result = forward_body(body, &mut from, &mut to);
        let rest = String::from_utf8(from.to_vec()).unwrap();
        (result, String::from_utf8(to).unwrap(), rest)
    }

    #[test]
    fn nothing_after_the_body_is_forwarded() {
        let (result, sent, rest) = forward(Body::Length(3), "abcGET /");
        assert!(result.is_ok());
        assert_eq!((sent.as_str(), rest.as_str()), ("abc", "GET /"));

        let input = "3;x=y\r\nabc\r\n0A\r\n0123456789\r\n0\r\nTrailer: x\r\n\r\nGET /";
        let (result, sent, rest) = forward(Body::Chunked, input);
        assert!(result.is_ok());
        assert_eq!(sent, "3\r\nabc\r\na\r\n0123456789\r\n0\r\n\r\n");
        assert_eq!(rest, "GET /");
    }

    #[test]
    fn malformed_bodies_are_refused() {
        assert!(forward(Body::Length(4), "abc").0.is_err());
        for input in [
            "",
            "\r\n",
            "+3\r\nabc\r\n0\r\n\r\n",
            "0x3\r\nabc\r\n0\r\n\r\n",
            "-1\r\n",
            "11111111111111111\r\n",
            "3\nabc\r\n0\r\n\r\n",
            "3\r\nabcd\r\n0\r\n\r\n",
            "3;a\rb\r\nabc\r\n0\r\n\r\n",
            "3\r\nabc\r\n0\r\n",
        ] {
            assert!(forward(Body::Chunked, input).0.is_err(), "{input:?}");
        }
    }
}
