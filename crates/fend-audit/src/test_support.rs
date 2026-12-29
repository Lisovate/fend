//! Helpers shared by the tests of this crate.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use serde_json::{json, Value};

use crate::osv::{OsvError, OsvTransport};

/// An OSV advisory with the given GitHub rating.
pub(crate) fn advisory(id: &str, rating: &str) -> String {
    json!({
        "id": id,
        "summary": format!("summary of {id}"),
        "database_specific": { "severity": rating },
    })
    .to_string()
}

/// Answers with prepared responses. Requests without one fail, as if offline.
#[derive(Default)]
pub(crate) struct MockTransport {
    batches: Mutex<VecDeque<String>>,
    details: HashMap<String, String>,
    requests: Mutex<Vec<Value>>,
    detail_requests: AtomicUsize,
}

impl MockTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the response to the next batch request.
    pub fn batch(self, response: &str) -> Self {
        self.batches.lock().unwrap().push_back(response.to_owned());
        self
    }

    pub fn detail(mut self, id: &str, response: &str) -> Self {
        self.details.insert(id.to_owned(), response.to_owned());
        self
    }

    /// The batch requests so far.
    pub fn requests(&self) -> Vec<Value> {
        self.requests.lock().unwrap().clone()
    }

    pub fn detail_requests(&self) -> usize {
        self.detail_requests.load(Ordering::SeqCst)
    }
}

impl OsvTransport for MockTransport {
    fn query_batch(&self, body: &[u8]) -> Result<Vec<u8>, OsvError> {
        let request = serde_json::from_slice(body).unwrap();
        self.requests.lock().unwrap().push(request);
        let response = self.batches.lock().unwrap().pop_front();
        response.map(String::into_bytes).ok_or_else(offline)
    }

    fn vulnerability(&self, id: &str) -> Result<Vec<u8>, OsvError> {
        self.detail_requests.fetch_add(1, Ordering::SeqCst);
        let response = self.details.get(id).cloned();
        response.map(String::into_bytes).ok_or_else(offline)
    }
}

fn offline() -> OsvError {
    OsvError::Transport("offline".to_owned())
}

/// A new directory that is deleted when this is dropped.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let count = COUNT.fetch_add(1, Ordering::SeqCst);
        let name = format!("fend-audit-test-{}-{count}", process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Writes a file, whose parent directories are created as needed.
    pub fn write(&self, name: &str, contents: &str) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
