//! Host loopback ports that lead to TCP ports in a guest.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::transport::{GuestAccess, GuestStream};
use crate::wire;

/// Connections one listener relays at a time. The guest agent accepts no more.
const MAX_CONNECTIONS: usize = 64;

/// Pause after a failed accept, e.g. when out of file descriptors.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Connect to a TCP port on the guest's loopback interface. If nothing listens
/// there, the guest just closes the connection.
fn connect_tcp(guest: &GuestAccess, guest_port: u16) -> io::Result<GuestStream> {
    let preamble = wire::forward_preamble(&guest.auth_token, guest_port)?;
    let mut stream = guest.transport.connect(wire::PORT_FORWARD)?;
    stream.write_all(&preamble)?;
    Ok(stream)
}

/// Listens on a loopback port of the host and relays every connection to a port
/// in the guest. Dropping it closes the port and all connections.
pub(crate) struct PortListener {
    host_port: u16,
    connections: Arc<Connections>,
    /// Closing this end wakes the accept loop up and ends it.
    alive: Option<UnixStream>,
    accept_loop: Option<JoinHandle<()>>,
}

impl PortListener {
    /// `host_port` 0 lets the system pick a free port.
    pub(crate) fn bind(guest: GuestAccess, guest_port: u16, host_port: u16) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, host_port))?;
        listener.set_nonblocking(true)?;
        let host_port = listener.local_addr()?.port();
        let connections = Arc::new(Connections::default());
        let (alive, stopped) = UnixStream::pair()?;
        let accept_loop = thread::Builder::new()
            .name("port-forward".to_string())
            .spawn({
                let connections = connections.clone();
                move || accept_loop(&listener, &stopped, &guest, guest_port, &connections)
            })?;
        Ok(Self {
            host_port,
            connections,
            alive: Some(alive),
            accept_loop: Some(accept_loop),
        })
    }

    pub(crate) fn host_port(&self) -> u16 {
        self.host_port
    }
}

impl Drop for PortListener {
    fn drop(&mut self) {
        self.alive = None;
        if let Some(accept_loop) = self.accept_loop.take() {
            let _ = accept_loop.join();
        }
        self.connections.close_all();
    }
}

fn accept_loop(
    listener: &TcpListener,
    stopped: &UnixStream,
    guest: &GuestAccess,
    guest_port: u16,
    connections: &Arc<Connections>,
) {
    loop {
        match wait_readable([listener.as_fd().as_raw_fd(), stopped.as_raw_fd()], None) {
            Ok([_, true]) => return,
            Ok(_) => {}
            Err(_) => thread::sleep(ACCEPT_RETRY_DELAY),
        }
        let tcp = match listener.accept() {
            Ok((tcp, _)) => tcp,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(_) => {
                thread::sleep(ACCEPT_RETRY_DELAY);
                continue;
            }
        };
        // Over the limit, the connection is closed right away.
        let Some(slot) = connections.admit() else {
            continue;
        };
        let guest = guest.clone();
        // A client whose connection fails just sees it close.
        let _ = thread::Builder::new()
            .name("port-forward-connection".to_string())
            .spawn(move || {
                // Some systems pass the listener's mode on to accepted sockets.
                tcp.set_nonblocking(false)?;
                let guest = connect_tcp(&guest, guest_port)?;
                slot.watch(guest.try_clone()?, tcp.try_clone()?)?;
                relay(guest, tcp)
            });
    }
}

/// Wait until any descriptor is readable or hung up, at most for `timeout`.
pub(crate) fn wait_readable<const N: usize>(
    fds: [libc::c_int; N],
    timeout: Option<Duration>,
) -> io::Result<[bool; N]> {
    wait_for(fds.map(|fd| (fd, libc::POLLIN)), timeout)
}

/// Wait until poll() reports one of the given events, a hangup or an error for
/// any descriptor, at most for `timeout`.
pub(crate) fn wait_for<const N: usize>(
    fds: [(libc::c_int, libc::c_short); N],
    timeout: Option<Duration>,
) -> io::Result<[bool; N]> {
    let mut poll_fds = fds.map(|(fd, events)| libc::pollfd {
        fd,
        events,
        revents: 0,
    });
    let timeout = timeout.map_or(-1, |timeout| {
        libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX)
    });
    // SAFETY: `poll_fds` is valid for its length.
    let rc = unsafe { libc::poll(poll_fds.as_mut_ptr(), N as libc::nfds_t, timeout) };
    if rc < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
        return Ok([false; N]);
    }
    Ok(poll_fds.map(|poll_fd| poll_fd.revents != 0))
}

/// Copy both ways until both sides are done. The end of one direction is passed
/// on while the other continues; an error ends both.
fn relay(guest: GuestStream, tcp: TcpStream) -> io::Result<()> {
    let mut guest_reader = guest.try_clone()?;
    let mut guest_writer = guest.try_clone()?;
    let (mut tcp_reader, mut tcp_writer) = (&tcp, &tcp);
    let disconnect = || {
        let _ = guest.shutdown(Shutdown::Both);
        let _ = tcp.shutdown(Shutdown::Both);
    };
    thread::scope(|scope| {
        let to_guest = thread::Builder::new().spawn_scoped(scope, || {
            match copy(&mut tcp_reader, &mut guest_writer) {
                Ok(()) => {
                    let _ = guest_writer.shutdown(Shutdown::Write);
                }
                Err(_) => disconnect(),
            }
        });
        if let Err(error) = to_guest {
            disconnect();
            return Err(error);
        }
        match copy(&mut guest_reader, &mut tcp_writer) {
            Ok(()) => {
                let _ = tcp.shutdown(Shutdown::Write);
            }
            Err(_) => disconnect(),
        }
        Ok(())
    })
}

fn copy(from: &mut impl Read, to: &mut impl Write) -> io::Result<()> {
    io::copy(from, to).map(|_| ())
}

#[derive(Default)]
struct State {
    closed: bool,
    next_id: u64,
    open: HashMap<u64, Option<(GuestStream, TcpStream)>>,
}

/// The connections of one listener, to be able to end them all.
#[derive(Default)]
struct Connections(Mutex<State>);

impl Connections {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn admit(self: &Arc<Self>) -> Option<Slot> {
        let mut state = self.lock();
        if state.closed || state.open.len() >= MAX_CONNECTIONS {
            return None;
        }
        let id = state.next_id;
        state.next_id += 1;
        state.open.insert(id, None);
        Some(Slot {
            connections: self.clone(),
            id,
        })
    }

    fn close_all(&self) {
        let mut state = self.lock();
        state.closed = true;
        for (guest, tcp) in state.open.values().flatten() {
            let _ = guest.shutdown(Shutdown::Both);
            let _ = tcp.shutdown(Shutdown::Both);
        }
    }
}

/// One of the connections of a listener. Dropping it makes room for another.
struct Slot {
    connections: Arc<Connections>,
    id: u64,
}

impl Slot {
    /// Have [`Connections::close_all`] end this connection.
    fn watch(&self, guest: GuestStream, tcp: TcpStream) -> io::Result<()> {
        let mut state = self.connections.lock();
        if state.closed {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        state.open.insert(self.id, Some((guest, tcp)));
        Ok(())
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.connections.lock().open.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::GuestTransport;

    /// Start a relay and return its far ends: the guest and the host client.
    fn start_relay() -> (UnixStream, TcpStream, JoinHandle<io::Result<()>>) {
        let (guest, vsock) = UnixStream::pair().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (tcp, _) = listener.accept().unwrap();
        // A missing half-close should fail the test instead of hanging it.
        let timeout = Some(Duration::from_secs(5));
        guest.set_read_timeout(timeout).unwrap();
        client.set_read_timeout(timeout).unwrap();
        let handle = thread::spawn(move || relay(vsock.into(), tcp));
        (guest, client, handle)
    }

    #[test]
    fn relay_passes_the_clients_half_close_on_to_the_guest() {
        let (mut guest, mut client, relay) = start_relay();
        let mut received = String::new();

        client.write_all(b"request").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        guest.read_to_string(&mut received).unwrap();
        assert_eq!(received, "request");

        // The other direction stays open for the response.
        guest.write_all(b"response").unwrap();
        drop(guest);
        received.clear();
        client.read_to_string(&mut received).unwrap();
        assert_eq!(received, "response");
        relay.join().unwrap().unwrap();
    }

    #[test]
    fn relay_passes_the_guests_half_close_on_to_the_client() {
        let (mut guest, mut client, relay) = start_relay();
        let mut received = String::new();

        guest.write_all(b"response").unwrap();
        guest.shutdown(Shutdown::Write).unwrap();
        client.read_to_string(&mut received).unwrap();
        assert_eq!(received, "response");

        client.write_all(b"late request").unwrap();
        drop(client);
        received.clear();
        guest.read_to_string(&mut received).unwrap();
        assert_eq!(received, "late request");
        relay.join().unwrap().unwrap();
    }

    #[test]
    fn dropping_the_listener_closes_the_port_and_its_connections() {
        let socket_path = std::path::PathBuf::from(format!(
            "/tmp/fend-core-forward-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&socket_path);
        let bridge = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let token = "ab".repeat(32);
        let guest = GuestAccess {
            transport: GuestTransport::UnixBridge {
                socket_path: socket_path.clone(),
            },
            auth_token: token.clone(),
        };

        let listener = PortListener::bind(guest, 3000, 0).unwrap();
        let address = (Ipv4Addr::LOCALHOST, listener.host_port());
        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let (mut guest, _) = bridge.accept().unwrap();
        std::fs::remove_file(&socket_path).unwrap();
        let mut port = [0u8; 4];
        guest.read_exact(&mut port).unwrap();
        assert_eq!(u32::from_be_bytes(port), wire::PORT_FORWARD);
        guest.write_all(&[0]).unwrap();
        let mut preamble = [0u8; 66];
        guest.read_exact(&mut preamble).unwrap();
        assert_eq!(preamble, wire::forward_preamble(&token, 3000).unwrap());
        guest.write_all(b"x").unwrap();
        client.read_exact(&mut [0u8; 1]).unwrap();

        drop(listener);
        assert!(matches!(client.read(&mut [0u8; 1]), Ok(0) | Err(_)));
        assert!(TcpStream::connect(address).is_err());
    }
}
