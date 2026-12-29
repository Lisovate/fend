//! Runs one guest command over vsock and captures its output.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use crate::wire::{self, CommandEvent, OutputStream, VsockStream, WireError};

pub const DEFAULT_SMOKE_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// A guest command and how to reach the VM that runs it. The auth token is
/// passed separately to keep it out of anything that prints this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmokeConfig {
    pub cid: u32,
    pub port: u32,
    pub timeout: Duration,
    pub max_output_bytes: usize,
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    pub command: Vec<String>,
}

impl SmokeConfig {
    /// Payload of the `ExecuteCommand` frame.
    pub(crate) fn execute_payload(&self, tty: bool) -> Vec<u8> {
        let (cmd, args) = self.command.split_first().expect("validated command");
        serde_json::json!({
            "id": wire::COMMAND_ID,
            "cmd": cmd,
            "args": args,
            "env": &self.env,
            "cwd": &self.cwd,
            "tty": tty,
        })
        .to_string()
        .into_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmokeResult {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Debug)]
pub enum SmokeError {
    InvalidConfig(&'static str),
    Wire(WireError),
    SessionTimeout { timeout: Duration },
    OutputLimitExceeded { stream: &'static str, limit: usize },
}

impl fmt::Display for SmokeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => write!(f, "{message}"),
            Self::Wire(error) => write!(f, "{error}"),
            Self::SessionTimeout { timeout } => {
                write!(
                    f,
                    "timed out waiting for smoke command after {}s",
                    timeout.as_secs()
                )
            }
            Self::OutputLimitExceeded { stream, limit } => write!(
                f,
                "guest {stream} exceeded smoke output limit of {limit} bytes"
            ),
        }
    }
}

impl std::error::Error for SmokeError {}

impl From<WireError> for SmokeError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

impl From<io::Error> for SmokeError {
    fn from(error: io::Error) -> Self {
        Self::Wire(error.into())
    }
}

trait SmokeStream: Read + Write {
    fn set_io_timeout(&mut self, timeout: Duration) -> io::Result<()>;
}

impl SmokeStream for VsockStream {
    fn set_io_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_timeout(Some(timeout))
    }
}

pub fn run_smoke(config: &SmokeConfig, auth_token: &str) -> Result<SmokeResult, SmokeError> {
    validate_config(config)?;
    let mut stream = wire::connect_with_retry(config.cid, config.port, config.timeout)?;
    run_smoke_session(&mut stream, config, auth_token)
}

fn run_smoke_session(
    stream: &mut impl SmokeStream,
    config: &SmokeConfig,
    auth_token: &str,
) -> Result<SmokeResult, SmokeError> {
    let deadline = Deadline::new(config.timeout);

    deadline.run(stream, |stream| {
        wire::write_frame(stream, wire::MESSAGE_AUTH, &wire::auth_payload(auth_token))?;
        Ok(())
    })?;
    deadline.run(stream, wire::read_ready)?;
    deadline.run(stream, |stream| {
        let payload = config.execute_payload(false);
        wire::write_frame(stream, wire::MESSAGE_EXECUTE_COMMAND, &payload)?;
        Ok(())
    })?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    loop {
        let frame = deadline.run(stream, |stream| Ok(wire::read_frame(stream)?))?;
        match wire::parse_command_event(&frame)? {
            CommandEvent::Output { stream, data } => {
                let (buffer, stream) = match stream {
                    OutputStream::Stdout => (&mut stdout, "stdout"),
                    OutputStream::Stderr => (&mut stderr, "stderr"),
                };
                append_output(buffer, data, stream, config.max_output_bytes)?;
            }
            CommandEvent::Exit { code } => {
                return Ok(SmokeResult {
                    exit_code: code,
                    stdout,
                    stderr,
                });
            }
        }
    }
}

/// Time limit shared by every read and write of a session.
struct Deadline {
    started_at: Instant,
    timeout: Duration,
}

impl Deadline {
    fn new(timeout: Duration) -> Self {
        Self {
            started_at: Instant::now(),
            timeout,
        }
    }

    fn run<S: SmokeStream, T>(
        &self,
        stream: &mut S,
        operation: impl FnOnce(&mut S) -> Result<T, WireError>,
    ) -> Result<T, SmokeError> {
        let expired = SmokeError::SessionTimeout {
            timeout: self.timeout,
        };
        let remaining = self.timeout.saturating_sub(self.started_at.elapsed());
        if remaining.is_zero() {
            return Err(expired);
        }
        stream.set_io_timeout(remaining)?;
        operation(stream).map_err(|error| match error {
            WireError::Io(error) if wire::is_timeout(&error) => expired,
            error => error.into(),
        })
    }
}

fn append_output(
    buffer: &mut Vec<u8>,
    bytes: Vec<u8>,
    stream: &'static str,
    limit: usize,
) -> Result<(), SmokeError> {
    if buffer.len().saturating_add(bytes.len()) > limit {
        return Err(SmokeError::OutputLimitExceeded { stream, limit });
    }
    buffer.extend(bytes);
    Ok(())
}

fn validate_config(config: &SmokeConfig) -> Result<(), SmokeError> {
    if config.command.is_empty() {
        return Err(SmokeError::InvalidConfig("smoke command cannot be empty"));
    }
    if config.timeout.is_zero() {
        return Err(SmokeError::InvalidConfig(
            "smoke timeout must be greater than 0",
        ));
    }
    if config.max_output_bytes == 0 {
        return Err(SmokeError::InvalidConfig(
            "smoke output limit must be greater than 0",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn smoke_session_authenticates_then_runs_the_command() {
        let mut stream = TestStream::replying(&[
            (wire::MESSAGE_READY, ""),
            (
                wire::MESSAGE_OUTPUT_DATA,
                r#"{"id":1,"stream":"stdout","data":"ZmVuZAo="}"#,
            ),
            (
                wire::MESSAGE_OUTPUT_DATA,
                r#"{"id":1,"stream":"stderr","data":"d2Fybgo="}"#,
            ),
            (wire::MESSAGE_EXIT_STATUS, r#"{"id":1,"code":0}"#),
        ]);
        let config = SmokeConfig {
            env: BTreeMap::from([("FEND_NETWORK_MODE".to_string(), "off".to_string())]),
            command: vec!["/bin/echo".to_string(), "fend".to_string()],
            ..sample_config()
        };

        let result = run_smoke_session(&mut stream, &config, "secret").unwrap();

        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout, b"fend\n");
        assert_eq!(result.stderr, b"warn\n");
        let mut written = Cursor::new(stream.output);
        let auth = wire::read_frame(&mut written).unwrap();
        assert_eq!(auth.kind, wire::MESSAGE_AUTH);
        assert_eq!(auth.payload, br#"{"token":"secret"}"#);
        let execute = wire::read_frame(&mut written).unwrap();
        assert_eq!(execute.kind, wire::MESSAGE_EXECUTE_COMMAND);
        let payload: serde_json::Value = serde_json::from_slice(&execute.payload).unwrap();
        assert_eq!(
            payload,
            serde_json::json!({
                "id": 1,
                "cmd": "/bin/echo",
                "args": ["fend"],
                "env": {"FEND_NETWORK_MODE": "off"},
                "cwd": "/workspace",
                "tty": false,
            })
        );
    }

    #[test]
    fn command_is_not_sent_before_the_guest_is_ready() {
        let mut stream = TestStream::replying(&[(wire::MESSAGE_OUTPUT_DATA, "{}")]);

        let error = run_smoke_session(&mut stream, &sample_config(), "secret").unwrap_err();

        assert!(error.to_string().contains("expected Ready frame"));
        let mut written = Cursor::new(stream.output);
        assert_eq!(
            wire::read_frame(&mut written).unwrap().kind,
            wire::MESSAGE_AUTH
        );
        assert!(wire::read_frame(&mut written).is_err());
    }

    #[test]
    fn smoke_session_limits_captured_output() {
        let mut stream = TestStream::replying(&[
            (wire::MESSAGE_READY, ""),
            (
                wire::MESSAGE_OUTPUT_DATA,
                r#"{"id":1,"stream":"stdout","data":"ZmVuZAo="}"#,
            ),
        ]);
        let config = SmokeConfig {
            max_output_bytes: 2,
            ..sample_config()
        };

        let error = run_smoke_session(&mut stream, &config, "secret").unwrap_err();

        assert!(matches!(
            error,
            SmokeError::OutputLimitExceeded {
                stream: "stdout",
                limit: 2
            }
        ));
    }

    #[test]
    fn io_timeout_is_reported_as_session_timeout() {
        let mut stream = TestStream::replying(&[]);
        stream.block_when_drained = true;

        let error = run_smoke_session(&mut stream, &sample_config(), "secret").unwrap_err();

        assert!(matches!(error, SmokeError::SessionTimeout { .. }));
        assert!(!stream.timeouts.is_empty());
        assert!(stream
            .timeouts
            .iter()
            .all(|timeout| !timeout.is_zero() && *timeout <= DEFAULT_SMOKE_TIMEOUT));
    }

    #[test]
    fn unusable_configs_are_rejected_before_connecting() {
        for (config, expected) in [
            (
                SmokeConfig {
                    timeout: Duration::ZERO,
                    ..sample_config()
                },
                "timeout must be greater than 0",
            ),
            (
                SmokeConfig {
                    max_output_bytes: 0,
                    ..sample_config()
                },
                "output limit must be greater than 0",
            ),
            (
                SmokeConfig {
                    command: Vec::new(),
                    ..sample_config()
                },
                "cannot be empty",
            ),
        ] {
            let error = run_smoke(&config, "secret").unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    fn sample_config() -> SmokeConfig {
        SmokeConfig {
            cid: 42,
            port: wire::PORT_COMMAND,
            timeout: DEFAULT_SMOKE_TIMEOUT,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            cwd: "/workspace".to_string(),
            env: BTreeMap::new(),
            command: vec!["/bin/true".to_string()],
        }
    }

    struct TestStream {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
        timeouts: Vec<Duration>,
        block_when_drained: bool,
    }

    impl TestStream {
        fn replying(frames: &[(u8, &str)]) -> Self {
            let mut input = Vec::new();
            for (kind, payload) in frames {
                wire::write_frame(&mut input, *kind, payload.as_bytes()).unwrap();
            }
            Self {
                input: Cursor::new(input),
                output: Vec::new(),
                timeouts: Vec::new(),
                block_when_drained: false,
            }
        }
    }

    impl Read for TestStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.input.read(buf)? {
                0 if self.block_when_drained => Err(io::ErrorKind::WouldBlock.into()),
                read => Ok(read),
            }
        }
    }

    impl Write for TestStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SmokeStream for TestStream {
        fn set_io_timeout(&mut self, timeout: Duration) -> io::Result<()> {
            self.timeouts.push(timeout);
            Ok(())
        }
    }
}
