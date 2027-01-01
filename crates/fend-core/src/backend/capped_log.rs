//! Log files of bounded size for the output of VM processes.
//!
//! The guest decides how much is written to its console. If that went straight
//! to a file, a runaway guest could fill up the host's disk, or its memory if
//! the run directory is on a tmpfs.

use std::fs::File;
use std::io::{self, PipeWriter, Read, Write};
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

/// Largest size of a log file, including the notice.
pub const MAX_LOG_SIZE: usize = 4 * 1024 * 1024;

const TRUNCATION_NOTICE: &[u8] = b"\n[fend: log size limit reached, further output is dropped]\n";

/// Resolves once a log file is complete.
#[derive(Debug)]
pub struct LogCompletion(Receiver<()>);

impl LogCompletion {
    /// Wait until every process has closed its end of the pipe and all output
    /// is in the file, but no longer than `timeout`.
    pub fn wait(self, timeout: Duration) {
        // Nothing is ever sent: the sender is dropped when the copying ends.
        let _ = self.0.recv_timeout(timeout);
    }
}

/// Create a log file that takes what is written to the returned pipe. Once it
/// is full, output is still read, so that the writer never blocks, but dropped.
pub fn create(path: &Path) -> io::Result<(PipeWriter, LogCompletion)> {
    let log = CappedWriter::new(File::create(path)?, MAX_LOG_SIZE);
    let (reader, writer) = io::pipe()?;
    let (sender, completion) = mpsc::channel();
    thread::Builder::new()
        .name("vm-log".to_string())
        .spawn(move || {
            copy_output(reader, log);
            drop(sender);
        })?;
    Ok((writer, LogCompletion(completion)))
}

fn copy_output<W: Write>(mut source: impl Read, mut log: CappedWriter<W>) {
    let mut buffer = [0; 8192];
    loop {
        match source.read(&mut buffer) {
            Ok(0) => return,
            Ok(count) => log.append(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

struct CappedWriter<W: Write> {
    output: W,
    /// What may still be written, not counting the notice.
    remaining: usize,
    is_full: bool,
}

impl<W: Write> CappedWriter<W> {
    fn new(output: W, limit: usize) -> Self {
        Self {
            output,
            remaining: limit.saturating_sub(TRUNCATION_NOTICE.len()),
            is_full: false,
        }
    }

    fn append(&mut self, data: &[u8]) {
        if self.is_full {
            return;
        }
        let kept = &data[..data.len().min(self.remaining)];
        let mut result = self.output.write_all(kept);
        self.remaining -= kept.len();
        if kept.len() < data.len() {
            self.is_full = true;
            result = result.and_then(|()| self.output.write_all(TRUNCATION_NOTICE));
        }
        // For example because the disk is full. Don't make that any worse.
        if result.is_err() {
            self.is_full = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capped(chunks: &[&[u8]], limit: usize) -> Vec<u8> {
        let mut output = Vec::new();
        let mut log = CappedWriter::new(&mut output, limit);
        for chunk in chunks {
            log.append(chunk);
        }
        output
    }

    #[test]
    fn output_below_the_limit_is_kept() {
        let limit = TRUNCATION_NOTICE.len() + 6;
        assert_eq!(capped(&[b"abc", b"", b"def"], limit), b"abcdef");
    }

    #[test]
    fn output_above_the_limit_is_replaced_by_one_notice() {
        let limit = TRUNCATION_NOTICE.len() + 5;
        let output = capped(&[b"abc", b"def", b"ghi", b"jkl"], limit);
        assert_eq!(output, [b"abcde", TRUNCATION_NOTICE].concat());
        assert_eq!(output.len(), limit);

        // Also if the limit falls between two chunks.
        assert_eq!(capped(&[b"abcde", b"f", b"g"], limit), output);
    }

    #[test]
    fn nothing_is_written_after_an_error() {
        struct Failing(usize);
        impl Write for Failing {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                Err(io::ErrorKind::StorageFull.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut log = CappedWriter::new(Failing(0), MAX_LOG_SIZE);
        log.append(b"abc");
        log.append(b"def");
        assert_eq!(log.output.0, 1);
    }
}
