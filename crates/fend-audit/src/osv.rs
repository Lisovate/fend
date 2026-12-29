//! Client for <https://api.osv.dev>, which needs no authentication. OSV covers
//! the GitHub Advisory Database and the OSSF malicious-packages database, among
//! others.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::thread;

use serde::Serialize;
use serde_json::{json, Value};

use crate::lockfile::LockedPackage;

/// The most queries that OSV accepts in one request.
pub const MAX_BATCH_SIZE: usize = 1000;

const BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const VULNERABILITY_URL: &str = "https://api.osv.dev/v1/vulns/";
const TIMEOUT_SECONDS: &str = "30";
const MAX_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;
/// Guards against a response that always has another page.
const MAX_PAGES: usize = 100;
const DETAIL_CONCURRENCY: usize = 8;

/// Any failure to get a complete answer from OSV. Never treated as "no
/// advisories": an unchecked package must not be mistaken for a clean one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsvError {
    /// The request failed, or didn't succeed with HTTP 200.
    Transport(String),
    /// The response isn't what was asked for.
    BadResponse(String),
}

impl fmt::Display for OsvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Self::Transport(message) | Self::BadResponse(message)) = self;
        write!(f, "OSV.dev lookup failed: {message}")
    }
}

impl std::error::Error for OsvError {}

// MARK: Severity

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Moderate,
    Low,
    /// The advisory has no rating that we can interpret. It could be critical,
    /// so it reaches every threshold.
    Unknown,
}

impl Severity {
    /// From the most to the least concerning. `Unknown` is only outranked by
    /// what is known to be critical, so a lower rating never hides it.
    pub const ALL: [Self; 5] = [
        Self::Critical,
        Self::Unknown,
        Self::High,
        Self::Moderate,
        Self::Low,
    ];

    /// Position in [`Self::ALL`].
    pub(crate) fn rank(self) -> usize {
        match self {
            Self::Critical => 0,
            Self::Unknown => 1,
            Self::High => 2,
            Self::Moderate => 3,
            Self::Low => 4,
        }
    }

    /// Whether this is at least as severe as `threshold`. If either is
    /// `Unknown`, it has to be assumed.
    pub fn reaches(self, threshold: Self) -> bool {
        self == Self::Unknown || threshold == Self::Unknown || self.rank() <= threshold.rank()
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Moderate => "moderate",
            Self::Low => "low",
            Self::Unknown => "unknown",
        }
    }

    fn from_cvss(score: f64) -> Self {
        match score {
            9.0..=10.0 => Self::Critical,
            7.0..9.0 => Self::High,
            4.0..7.0 => Self::Moderate,
            0.1..4.0 => Self::Low,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseSeverityError(String);

impl fmt::Display for ParseSeverityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown severity {:?}", self.0)
    }
}

impl std::error::Error for ParseSeverityError {}

impl FromStr for Severity {
    type Err = ParseSeverityError;

    /// Case-insensitive. Also accepts CVSS's "medium" for `Moderate`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.to_ascii_lowercase().as_str() {
            "critical" => Ok(Self::Critical),
            "high" => Ok(Self::High),
            "moderate" | "medium" => Ok(Self::Moderate),
            "low" => Ok(Self::Low),
            "unknown" => Ok(Self::Unknown),
            _ => Err(ParseSeverityError(text.to_owned())),
        }
    }
}

// MARK: Vulnerability

/// An advisory that affects a package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Vulnerability {
    pub id: String,
    pub summary: String,
    pub severity: Severity,
    /// The package itself is malware, rather than having a flaw. Always
    /// `Critical`.
    pub malicious: bool,
    pub url: String,
    /// Every version with a fix, of all release lines. Empty if there is none.
    pub fixed_versions: Vec<String>,
}

impl Vulnerability {
    fn from_osv(id: &str, details: &Value) -> Self {
        let (severity, malicious) = extract_severity(id, details);
        Self {
            id: id.to_owned(),
            summary: details["summary"].as_str().unwrap_or(id).to_owned(),
            severity,
            malicious,
            url: format!("https://osv.dev/vulnerability/{id}"),
            fixed_versions: extract_fixed_versions(details),
        }
    }
}

/// The severity, and whether the package is malware.
fn extract_severity(id: &str, details: &Value) -> (Severity, bool) {
    let rating = details["database_specific"]["severity"]
        .as_str()
        .unwrap_or_default();
    if id.starts_with("MAL-") || rating.eq_ignore_ascii_case("malware") {
        return (Severity::Critical, true);
    }
    // GitHub's own rating is the most reliable one.
    if let Ok(severity) = rating.parse() {
        if severity != Severity::Unknown {
            return (severity, false);
        }
    }
    // Usually these are CVSS vectors instead of scores. We don't calculate the
    // score of a vector, so without another rating the severity is unknown.
    let worst = array(&details["severity"])
        .filter_map(|entry| match &entry["score"] {
            Value::String(score) => score.parse().ok(),
            Value::Number(score) => score.as_f64(),
            _ => entry["baseScore"].as_f64(),
        })
        .filter(|score| (0.0..=10.0).contains(score))
        .fold(0.0, f64::max);
    (Severity::from_cvss(worst), false)
}

fn extract_fixed_versions(details: &Value) -> Vec<String> {
    let mut versions = Vec::new();
    for event in array(&details["affected"])
        .flat_map(|affected| array(&affected["ranges"]))
        .flat_map(|range| array(&range["events"]))
    {
        if let Some(version) = event["fixed"].as_str() {
            if !version.is_empty() && !versions.iter().any(|v| v == version) {
                versions.push(version.to_owned());
            }
        }
    }
    versions
}

fn array(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

// MARK: Client

#[derive(Debug, Clone)]
pub struct OsvClient<T = CurlOsvTransport> {
    transport: T,
    batch_size: usize,
}

impl OsvClient {
    pub fn new() -> Self {
        Self::with_transport(CurlOsvTransport)
    }
}

impl Default for OsvClient {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: OsvTransport> OsvClient<T> {
    pub fn with_transport(transport: T) -> Self {
        Self {
            transport,
            batch_size: MAX_BATCH_SIZE,
        }
    }

    /// Use smaller batches than OSV allows. Limited to `1..=MAX_BATCH_SIZE`.
    pub fn batch_size(mut self, size: usize) -> Self {
        self.batch_size = size.clamp(1, MAX_BATCH_SIZE);
        self
    }

    /// The vulnerabilities of each package, in the order of `packages`. Fails
    /// unless every package and every advisory could be looked up.
    ///
    /// Batch queries only return the IDs of advisories. Everything else takes a
    /// request per advisory.
    pub fn query(&self, packages: &[LockedPackage]) -> Result<Vec<Vec<Vulnerability>>, OsvError> {
        let ids = self.fetch_ids(packages)?;
        let details = self.fetch_details(ids.iter().flatten().collect())?;
        ids.iter()
            .map(|ids| {
                ids.iter()
                    .map(|id| {
                        details.get(id).cloned().ok_or_else(|| {
                            OsvError::BadResponse(format!("no details for advisory {id}"))
                        })
                    })
                    .collect()
            })
            .collect()
    }

    fn fetch_ids(&self, packages: &[LockedPackage]) -> Result<Vec<BTreeSet<String>>, OsvError> {
        struct Pending {
            index: usize,
            page: usize,
            token: Option<String>,
        }

        let mut ids = vec![BTreeSet::new(); packages.len()];
        let mut pending: VecDeque<Pending> = (0..packages.len())
            .map(|index| Pending {
                index,
                page: 1,
                token: None,
            })
            .collect();
        while !pending.is_empty() {
            let batch: Vec<_> = pending
                .drain(..self.batch_size.min(pending.len()))
                .collect();
            let queries = batch
                .iter()
                .map(|item| batch_query(&packages[item.index], item.token.as_deref()))
                .collect();
            for (item, result) in batch.iter().zip(self.query_batch(queries)?) {
                ids[item.index].extend(result.ids);
                if let Some(token) = result.next_page_token {
                    if item.page == MAX_PAGES {
                        return Err(OsvError::BadResponse(format!(
                            "too many result pages for {}",
                            packages[item.index]
                        )));
                    }
                    pending.push_back(Pending {
                        index: item.index,
                        page: item.page + 1,
                        token: Some(token),
                    });
                }
            }
        }
        Ok(ids)
    }

    /// Returns exactly one result per query.
    fn query_batch(&self, queries: Vec<Value>) -> Result<Vec<BatchResult>, OsvError> {
        let count = queries.len();
        let request = json!({ "queries": queries }).to_string();
        let response: Value =
            serde_json::from_slice(&self.transport.query_batch(request.as_bytes())?)
                .map_err(|_| unexpected_batch_response())?;
        let results = response["results"]
            .as_array()
            .ok_or_else(unexpected_batch_response)?;
        if results.len() != count {
            return Err(OsvError::BadResponse(format!(
                "got {} results for {count} packages",
                results.len()
            )));
        }
        results.iter().map(BatchResult::parse).collect()
    }

    fn fetch_details(
        &self,
        ids: BTreeSet<&String>,
    ) -> Result<BTreeMap<String, Vulnerability>, OsvError> {
        let ids: Vec<_> = ids.into_iter().collect();
        let mut details = BTreeMap::new();
        for chunk in ids.chunks(DETAIL_CONCURRENCY) {
            let results: Vec<_> = thread::scope(|scope| {
                let requests: Vec<_> = chunk
                    .iter()
                    .map(|id| scope.spawn(move || self.fetch_vulnerability(id)))
                    .collect();
                requests
                    .into_iter()
                    .map(|request| {
                        request.join().unwrap_or_else(|_| {
                            Err(OsvError::Transport("the request panicked".to_owned()))
                        })
                    })
                    .collect()
            });
            for result in results {
                let vulnerability = result?;
                details.insert(vulnerability.id.clone(), vulnerability);
            }
        }
        Ok(details)
    }

    fn fetch_vulnerability(&self, id: &str) -> Result<Vulnerability, OsvError> {
        let response = self.transport.vulnerability(id)?;
        let details: Value = serde_json::from_slice(&response).unwrap_or_default();
        if details["id"].as_str() != Some(id) {
            return Err(OsvError::BadResponse(format!(
                "unexpected format for advisory {id}"
            )));
        }
        Ok(Vulnerability::from_osv(id, &details))
    }
}

fn batch_query(package: &LockedPackage, page_token: Option<&str>) -> Value {
    let mut query = json!({
        "package": { "name": package.name, "ecosystem": "npm" },
        "version": package.version,
    });
    if let Some(token) = page_token {
        query["page_token"] = token.into();
    }
    query
}

fn unexpected_batch_response() -> OsvError {
    OsvError::BadResponse("unexpected batch response format".to_owned())
}

struct BatchResult {
    ids: Vec<String>,
    next_page_token: Option<String>,
}

impl BatchResult {
    fn parse(result: &Value) -> Result<Self, OsvError> {
        let result = result.as_object().ok_or_else(unexpected_batch_response)?;
        // Absent if the package has no known vulnerabilities.
        let ids = match result.get("vulns") {
            None => Vec::new(),
            Some(vulnerabilities) => vulnerabilities
                .as_array()
                .ok_or_else(unexpected_batch_response)?
                .iter()
                .map(|vulnerability| {
                    vulnerability["id"]
                        .as_str()
                        .filter(|id| is_advisory_id(id))
                        .map(str::to_owned)
                        .ok_or_else(unexpected_batch_response)
                })
                .collect::<Result<_, _>>()?,
        };
        let next_page_token = match result.get("next_page_token") {
            None => None,
            Some(Value::String(token)) => Some(token.clone()).filter(|token| !token.is_empty()),
            Some(_) => return Err(unexpected_batch_response()),
        };
        Ok(Self {
            ids,
            next_page_token,
        })
    }
}

/// IDs become part of a URL, so they must not be able to change it.
fn is_advisory_id(id: &str) -> bool {
    id.len() <= 128
        && id.starts_with(|c: char| c.is_ascii_alphanumeric())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

// MARK: Transport

/// Sends requests to OSV. Must return the body of a complete and successful
/// response, and an error for anything else.
///
/// Implementations choose the server, so callers can't redirect requests.
pub trait OsvTransport: Sync {
    /// `POST /v1/querybatch` with a JSON body.
    fn query_batch(&self, body: &[u8]) -> Result<Vec<u8>, OsvError>;

    /// `GET /v1/vulns/{id}`. `id` is safe to use in a URL path.
    fn vulnerability(&self, id: &str) -> Result<Vec<u8>, OsvError>;
}

/// Talks to api.osv.dev through the system's `curl`, over HTTPS only.
#[derive(Debug, Clone, Copy, Default)]
pub struct CurlOsvTransport;

impl OsvTransport for CurlOsvTransport {
    fn query_batch(&self, body: &[u8]) -> Result<Vec<u8>, OsvError> {
        send(BATCH_URL, Some(body))
    }

    fn vulnerability(&self, id: &str) -> Result<Vec<u8>, OsvError> {
        send(&format!("{VULNERABILITY_URL}{id}"), None)
    }
}

/// Follows the body in curl's output. Redirects aren't followed and curl doesn't
/// treat them as failures, so the status has to be checked.
const STATUS_FORMAT: &str = "\n%{http_code}";
const STATUS_OK: &[u8] = b"\n200";

fn send(url: &str, body: Option<&[u8]>) -> Result<Vec<u8>, OsvError> {
    let mut curl = Command::new("curl");
    curl.args(curl_arguments(url, body.is_some()));
    let limit = MAX_RESPONSE_BYTES + STATUS_OK.len() as u64;
    successful_body(run_bounded(&mut curl, body, limit)?)
}

fn curl_arguments(url: &str, has_body: bool) -> Vec<String> {
    let max_size = MAX_RESPONSE_BYTES.to_string();
    let mut arguments = vec![
        // Has to come first. Ignores the user's .curlrc, which could turn off
        // certificate checks.
        "--disable",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--silent",
        "--show-error",
        "--fail-with-body",
        "--max-time",
        TIMEOUT_SECONDS,
        "--max-filesize",
        &max_size,
        "--user-agent",
        "fend-cli",
        "--write-out",
        STATUS_FORMAT,
    ];
    if has_body {
        arguments.extend([
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
        ]);
    }
    arguments.extend(["--url", url]);
    arguments.into_iter().map(str::to_owned).collect()
}

fn successful_body(mut output: Vec<u8>) -> Result<Vec<u8>, OsvError> {
    if !output.ends_with(STATUS_OK) {
        let status = &output[output.len().saturating_sub(3)..];
        return Err(OsvError::Transport(format!(
            "HTTP {}",
            printable(&String::from_utf8_lossy(status))
        )));
    }
    output.truncate(output.len() - STATUS_OK.len());
    Ok(output)
}

/// Run a command and return its output. Fails if that exceeds `limit` bytes, or
/// if the command does.
fn run_bounded(
    command: &mut Command,
    input: Option<&[u8]>,
    limit: u64,
) -> Result<Vec<u8>, OsvError> {
    let program = command.get_program().to_string_lossy().into_owned();
    let failed = |problem: &dyn fmt::Display| OsvError::Transport(format!("{program}: {problem}"));

    let mut child = command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| failed(&error))?;
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    // All pipes are served at once, so neither side can block the other.
    let (written, read, output, errors) = thread::scope(|scope| {
        let writer = scope.spawn(move || match (stdin, input) {
            (Some(mut stdin), Some(input)) => stdin.write_all(input),
            _ => Ok(()),
        });
        let errors = scope.spawn(move || {
            let mut errors = Vec::new();
            if let Some(stderr) = stderr {
                // Only used for the error message.
                let _ = stderr.take(4096).read_to_end(&mut errors);
            }
            errors
        });
        let mut output = Vec::new();
        let read = match stdout {
            Some(stdout) => stdout.take(limit + 1).read_to_end(&mut output),
            None => Ok(0),
        };
        if read.is_err() || output.len() as u64 > limit {
            let _ = child.kill();
        }
        (
            writer.join(),
            read,
            output,
            errors.join().unwrap_or_default(),
        )
    });
    let status = child.wait().map_err(|error| failed(&error))?;

    if output.len() as u64 > limit {
        return Err(failed(&"the response is too large"));
    }
    read.map_err(|error| failed(&error))?;
    if !status.success() {
        let errors = printable(String::from_utf8_lossy(&errors).trim());
        return Err(failed(&format_args!("{status} {errors}")));
    }
    match written {
        Ok(Ok(())) => Ok(output),
        _ => Err(failed(&"the request wasn't sent completely")),
    }
}

/// Replace characters that could manipulate a terminal or reorder its text.
pub(crate) fn printable(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{advisory, MockTransport};

    fn package(name: &str) -> LockedPackage {
        LockedPackage::new(name, "1.0.0")
    }

    fn query(
        transport: MockTransport,
        names: &[&str],
    ) -> Result<Vec<Vec<Vulnerability>>, OsvError> {
        let packages: Vec<_> = names.iter().map(|name| package(name)).collect();
        OsvClient::with_transport(transport).query(&packages)
    }

    fn severity(details: Value) -> Severity {
        extract_severity("GHSA-test", &details).0
    }

    // MARK: Complete answers

    #[test]
    fn clean_packages_have_no_vulnerabilities() {
        let transport = MockTransport::new().batch(r#"{"results":[{},{"vulns":[]}]}"#);
        assert_eq!(query(transport, &["a", "b"]), Ok(vec![vec![], vec![]]));
    }

    #[test]
    fn vulnerabilities_are_attached_to_their_package() {
        let transport = MockTransport::new()
            .batch(r#"{"results":[{},{"vulns":[{"id":"GHSA-test","modified":"2024"}]}]}"#)
            .detail(
                "GHSA-test",
                r#"{
                  "id": "GHSA-test",
                  "summary": "bad",
                  "database_specific": {"severity": "HIGH"},
                  "affected": [
                    {"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.0.5"}]}]},
                    {"ranges": [{"events": [{"fixed": "2.0.1"}, {"fixed": "1.0.5"}]}]}
                  ]
                }"#,
            );
        let results = query(transport, &["a", "b"]).unwrap();
        assert!(results[0].is_empty());
        assert_eq!(
            results[1],
            [Vulnerability {
                id: "GHSA-test".to_owned(),
                summary: "bad".to_owned(),
                severity: Severity::High,
                malicious: false,
                url: "https://osv.dev/vulnerability/GHSA-test".to_owned(),
                fixed_versions: vec!["1.0.5".to_owned(), "2.0.1".to_owned()],
            }]
        );
    }

    #[test]
    fn every_result_page_is_read() {
        let transport = MockTransport::new()
            .batch(r#"{"results":[{"vulns":[{"id":"GHSA-1"}],"next_page_token":"page2"},{}]}"#)
            .batch(r#"{"results":[{"vulns":[{"id":"GHSA-2"}]}]}"#)
            .detail("GHSA-1", &advisory("GHSA-1", "LOW"))
            .detail("GHSA-2", &advisory("GHSA-2", "HIGH"));
        let client = OsvClient::with_transport(transport);
        let results = client.query(&[package("a"), package("b")]).unwrap();
        let ids: Vec<_> = results[0].iter().map(|v| v.id.as_str()).collect();
        assert_eq!(ids, ["GHSA-1", "GHSA-2"]);

        let requests = client.transport.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[1],
            json!({"queries": [{
                "package": {"name": "a", "ecosystem": "npm"}, "version": "1.0.0", "page_token": "page2",
            }]})
        );
    }

    #[test]
    fn details_are_fetched_once_per_advisory() {
        let ids: Vec<_> = (0..20).map(|i| format!("GHSA-{i}")).collect();
        let vulns: Vec<_> = ids.iter().map(|id| json!({ "id": id })).collect();
        let response = json!({"results": [{"vulns": vulns}, {"vulns": vulns}]}).to_string();
        let mut transport = MockTransport::new().batch(&response);
        for id in &ids {
            transport = transport.detail(id, &advisory(id, "LOW"));
        }
        let client = OsvClient::with_transport(transport);
        let results = client.query(&[package("a"), package("b")]).unwrap();
        assert_eq!(results[0].len(), 20);
        assert_eq!(results[0], results[1]);
        assert_eq!(client.transport.detail_requests(), 20);
    }

    // MARK: Batching

    #[test]
    fn batches_have_at_most_1000_queries() {
        let clean = |count: usize| json!({"results": vec![json!({}); count]}).to_string();
        let packages: Vec<_> = (0..2001).map(|i| package(&format!("p{i}"))).collect();

        for size in [None, Some(5000)] {
            let transport = MockTransport::new()
                .batch(&clean(1000))
                .batch(&clean(1000))
                .batch(&clean(1));
            let mut client = OsvClient::with_transport(transport);
            if let Some(size) = size {
                client = client.batch_size(size);
            }
            assert_eq!(client.query(&packages).unwrap().len(), 2001);
            let requests = client.transport.requests();
            let sizes: Vec<_> = requests
                .iter()
                .map(|request| request["queries"].as_array().unwrap().len())
                .collect();
            assert_eq!(sizes, [1000, 1000, 1]);
            assert_eq!(requests[2]["queries"][0]["package"]["name"], "p2000");
        }
    }

    #[test]
    fn results_of_later_batches_belong_to_the_right_package() {
        let transport = MockTransport::new()
            .batch(r#"{"results":[{},{}]}"#)
            .batch(r#"{"results":[{"vulns":[{"id":"GHSA-1"}]}]}"#)
            .detail("GHSA-1", &advisory("GHSA-1", "LOW"));
        let client = OsvClient::with_transport(transport).batch_size(2);
        let results = client
            .query(&[package("a"), package("b"), package("c")])
            .unwrap();
        assert_eq!(results.iter().map(Vec::len).collect::<Vec<_>>(), [0, 0, 1]);
    }

    #[test]
    fn failure_of_a_later_batch_fails_the_query() {
        let transport = MockTransport::new().batch(r#"{"results":[{}]}"#);
        let client = OsvClient::with_transport(transport).batch_size(1);
        assert!(client.query(&[package("a"), package("b")]).is_err());
    }

    // MARK: Failures

    #[test]
    fn network_failure_fails() {
        // Without a prepared response the request fails as if offline.
        assert!(matches!(
            query(MockTransport::new(), &["a"]),
            Err(OsvError::Transport(_))
        ));
    }

    #[test]
    fn unexpected_batch_responses_fail() {
        for response in [
            "",
            "<html>",
            "null",
            "[]",
            "{}",
            r#"{"results":null}"#,
            r#"{"results":[]}"#,
            r#"{"results":[{},{}]}"#,
            r#"{"results":[null]}"#,
            r#"{"results":[[]]}"#,
            r#"{"results":[{"vulns":null}]}"#,
            r#"{"results":[{"vulns":{}}]}"#,
            r#"{"results":[{"vulns":[{}]}]}"#,
            r#"{"results":[{"vulns":["GHSA-test"]}]}"#,
            r#"{"results":[{"next_page_token":1}]}"#,
            r#"{"results":[{}]"#,
        ] {
            let transport = MockTransport::new()
                .batch(response)
                .detail("GHSA-test", &advisory("GHSA-test", "LOW"));
            let result = query(transport, &["a"]);
            assert!(
                matches!(result, Err(OsvError::BadResponse(_))),
                "{result:?} for {response}"
            );
        }
    }

    #[test]
    fn failure_on_a_later_page_fails() {
        let transport = MockTransport::new().batch(r#"{"results":[{"next_page_token":"page2"}]}"#);
        assert!(query(transport, &["a"]).is_err());
    }

    #[test]
    fn endless_pages_fail() {
        let mut transport = MockTransport::new();
        for _ in 0..=MAX_PAGES {
            transport = transport.batch(r#"{"results":[{"next_page_token":"next"}]}"#);
        }
        assert!(matches!(
            query(transport, &["a"]),
            Err(OsvError::BadResponse(_))
        ));
    }

    #[test]
    fn detail_failures_fail() {
        let batch = r#"{"results":[{"vulns":[{"id":"GHSA-test"}]}]}"#;
        assert!(query(MockTransport::new().batch(batch), &["a"]).is_err());
        for response in ["", "<html>", "{}", "[]", r#"{"id":"GHSA-other"}"#] {
            let transport = MockTransport::new()
                .batch(batch)
                .detail("GHSA-test", response);
            assert!(query(transport, &["a"]).is_err(), "{response}");
        }
    }

    #[test]
    fn advisory_ids_cannot_change_the_url() {
        for id in [
            "", "..", "../query", "a/b", "a?b", "a#b", "a%2fb", "a b", "-o",
        ] {
            assert!(!is_advisory_id(id), "{id}");
            let response = json!({"results": [{"vulns": [{"id": id}]}]}).to_string();
            let transport = MockTransport::new()
                .batch(&response)
                .detail(id, &advisory(id, "LOW"));
            assert!(query(transport, &["a"]).is_err(), "{id}");
        }
        for id in [
            "GHSA-jf85-cpcp-j695",
            "CVE-2021-44228",
            "MAL-2024-1",
            "SNYK_1.0",
        ] {
            assert!(is_advisory_id(id), "{id}");
        }
    }

    // MARK: Severity

    #[test]
    fn severity_comes_from_the_database_first() {
        for (rating, expected) in [
            ("CRITICAL", Severity::Critical),
            ("High", Severity::High),
            ("MODERATE", Severity::Moderate),
            ("medium", Severity::Moderate),
            ("low", Severity::Low),
        ] {
            let details =
                json!({"database_specific": {"severity": rating}, "severity": [{"score": "9.9"}]});
            assert_eq!(severity(details), expected, "{rating}");
        }
    }

    #[test]
    fn severity_falls_back_to_the_worst_score() {
        for (scores, expected) in [
            (json!([{"score": "9.0"}]), Severity::Critical),
            (json!([{"score": 7.5}]), Severity::High),
            (json!([{"baseScore": 4.0}]), Severity::Moderate),
            (json!([{"score": "0.1"}]), Severity::Low),
            (json!([{"score": "2.0"}, {"score": "8.0"}]), Severity::High),
            (
                json!([{"score": "CVSS:3.1/AV:N"}, {"score": "8.0"}]),
                Severity::High,
            ),
        ] {
            assert_eq!(
                severity(json!({ "severity": scores })),
                expected,
                "{scores}"
            );
        }
        let unrated =
            json!({"database_specific": {"severity": "?"}, "severity": [{"score": "9.5"}]});
        assert_eq!(severity(unrated), Severity::Critical);
    }

    #[test]
    fn missing_or_unusable_severity_is_unknown() {
        for details in [
            json!({}),
            json!({"severity": []}),
            json!({"severity": null}),
            json!({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}),
            json!({"severity": [{"score": "0.0"}]}),
            json!({"severity": [{"score": "NaN"}]}),
            json!({"severity": [{"score": "-5"}, {"score": "inf"}, {"score": 11}]}),
            json!({"database_specific": {"severity": null}}),
            json!({"database_specific": {"severity": "UNKNOWN"}}),
            json!({"database_specific": {"severity": "negligible"}}),
        ] {
            assert_eq!(severity(details.clone()), Severity::Unknown, "{details}");
        }
    }

    #[test]
    fn malware_is_always_critical() {
        let rated_low = json!({"database_specific": {"severity": "LOW"}});
        assert_eq!(
            extract_severity("MAL-2024-1", &rated_low),
            (Severity::Critical, true)
        );
        let rated_malware = json!({"database_specific": {"severity": "MALWARE"}});
        assert_eq!(
            extract_severity("GHSA-test", &rated_malware),
            (Severity::Critical, true)
        );
    }

    #[test]
    fn unknown_reaches_every_threshold() {
        for threshold in Severity::ALL {
            assert!(Severity::Unknown.reaches(threshold), "{threshold}");
            assert!(threshold.reaches(Severity::Unknown), "{threshold}");
            assert!(threshold.reaches(threshold), "{threshold}");
            assert!(Severity::Critical.reaches(threshold), "{threshold}");
        }
        assert!(Severity::High.reaches(Severity::Moderate));
        assert!(!Severity::Moderate.reaches(Severity::High));
        assert!(!Severity::High.reaches(Severity::Critical));
    }

    #[test]
    fn severities_are_consistent() {
        for (index, severity) in Severity::ALL.into_iter().enumerate() {
            assert_eq!(severity.rank(), index);
            assert_eq!(severity.as_str().parse(), Ok(severity));
            assert_eq!(json!(severity), severity.as_str());
        }
        assert!("none".parse::<Severity>().is_err());
    }

    // MARK: curl

    #[test]
    fn curl_only_uses_https() {
        assert_eq!(
            curl_arguments(BATCH_URL, true),
            [
                "--disable",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--silent",
                "--show-error",
                "--fail-with-body",
                "--max-time",
                "30",
                "--max-filesize",
                "33554432",
                "--user-agent",
                "fend-cli",
                "--write-out",
                "\n%{http_code}",
                "--header",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
                "--url",
                "https://api.osv.dev/v1/querybatch",
            ]
        );
        let get = curl_arguments("https://api.osv.dev/v1/vulns/GHSA-test", false);
        assert!(!get.contains(&"--data-binary".to_owned()));
        for forbidden in ["--insecure", "-k", "--location", "-L"] {
            assert!(!get.contains(&forbidden.to_owned()));
        }
    }

    #[test]
    fn only_status_200_is_successful() {
        assert_eq!(successful_body(b"{}\n200".to_vec()), Ok(b"{}".to_vec()));
        for output in ["{}\n302", "{}\n204", "{}\n000", "{}", "200", ""] {
            assert!(
                successful_body(output.as_bytes().to_vec()).is_err(),
                "{output:?}"
            );
        }
    }

    #[cfg(unix)]
    mod commands {
        use super::*;

        fn sh(script: &str, input: Option<&[u8]>, limit: u64) -> Result<Vec<u8>, OsvError> {
            run_bounded(Command::new("sh").args(["-c", script]), input, limit)
        }

        #[test]
        fn input_and_output_are_passed_on() {
            // More than fits into the pipes.
            let input = vec![b'x'; 1024 * 1024];
            assert_eq!(sh("exec cat", Some(&input), 1024 * 1024), Ok(input));
            assert_eq!(sh("exec cat", None, 10), Ok(vec![]));
        }

        #[test]
        fn output_is_bounded() {
            assert_eq!(sh("printf 12345", None, 5), Ok(b"12345".to_vec()));
            let error = sh("exec yes", None, 5).unwrap_err();
            assert!(error.to_string().contains("too large"), "{error}");
        }

        #[test]
        fn failures_are_reported() {
            let error = sh("printf '{}'; printf 'no\\033route' >&2; exit 6", None, 10).unwrap_err();
            assert!(error.to_string().contains("no route"), "{error}");
            assert!(sh("exit 22", Some(b"{}"), 10).is_err());
            assert!(sh("kill -9 $$", None, 10).is_err());
            // Successful, but without having read everything.
            assert!(sh("exit 0", Some(&vec![b'x'; 1024 * 1024]), 10).is_err());
            assert!(run_bounded(&mut Command::new("/nonexistent/curl"), None, 10).is_err());
        }
    }
}
