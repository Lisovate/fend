//! Moving bytes between two sockets.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use super::audit::ConnectionRecord;

/// Any connected stream socket: Unix, TCP or vsock.
///
/// `UnixStream` can wrap all of them, because everything used here (reading,
/// writing, timeouts and shutdown) works the same for every socket family.
pub(super) type Socket = UnixStream;

const BUFFER_LEN: usize = 32 * 1024;

/// How often a blocked read wakes to check [`HALF_CLOSED_LIMIT`] and re-check
/// peer state (also bounds any missed wakeup during concurrent shutdown on
/// platforms like macOS).
const TICK: Duration = Duration::from_secs(1);

/// How long a connection may stay silent once one side has finished sending.
/// A peer that is gone looks the same as one that only stopped sending, so
/// without a limit such connections could pile up. Connections with both
/// directions open may stay silent forever.
const HALF_CLOSED_LIMIT: Duration = Duration::from_secs(10 * 60);

/// Set once one direction of a connection has finished.
pub(super) type HalfClosed = OnceLock<Instant>;

/// Prepare a socket for relaying: no deadlines other than those above.
pub(super) fn clear_deadlines(socket: &Socket) -> io::Result<()> {
    socket.set_read_timeout(Some(TICK))?;
    socket.set_write_timeout(None)
}

/// Copy until `from` ends. `on_bytes` is told about each chunk written.
pub(super) fn copy(
    mut from: &Socket,
    mut to: &Socket,
    half_closed: &HalfClosed,
    on_bytes: impl Fn(u64),
) -> io::Result<()> {
    let mut buffer = vec![0u8; BUFFER_LEN];
    let mut last_read = Instant::now();
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(count) => {
                to.write_all(&buffer[..count])?;
                on_bytes(count as u64);
                last_read = Instant::now();
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if is_timeout(&error) => {
                let is_abandoned = half_closed
                    .get()
                    .is_some_and(|since| (*since).max(last_read).elapsed() >= HALF_CLOSED_LIMIT);
                if is_abandoned {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
    }
}

pub(super) fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

pub(super) fn disconnect(a: &Socket, b: &Socket) {
    let _ = a.shutdown(Shutdown::Both);
    let _ = b.shutdown(Shutdown::Both);
}

/// Relay in both directions until both have ended. The end of one direction is
/// passed on while the other continues; an error ends both.
pub(super) fn relay(
    client: &Socket,
    upstream: &Socket,
    record: &ConnectionRecord,
) -> io::Result<()> {
    clear_deadlines(client)?;
    clear_deadlines(upstream)?;
    let half_closed = HalfClosed::new();
    let finish = |result: io::Result<()>, to: &Socket| {
        let _ = half_closed.set(Instant::now());
        match result {
            Ok(()) => {
                if to.shutdown(Shutdown::Write).is_err() {
                    disconnect(client, upstream);
                }
            }
            Err(_) => disconnect(client, upstream),
        }
    };
    thread::scope(|scope| {
        thread::Builder::new()
            .name("egress-relay".to_string())
            .spawn_scoped(scope, || {
                let sent = copy(client, upstream, &half_closed, |n| record.add_bytes_out(n));
                finish(sent, upstream);
            })?;
        let received = copy(upstream, client, &half_closed, |n| record.add_bytes_in(n));
        finish(received, client);
        Ok(())
    })
}
