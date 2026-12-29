//! Guest-to-host TCP tunnels for VMs without a network interface.
//!
//! Each configured loopback port is relayed to a vsock port on the host. One of
//! them leads to the host's HTTP proxy and is advertised to commands through
//! the usual proxy variables; the others are generic bridges.

use crate::auth::{self, Token};
use crate::port_forward;
use crate::server::{self, ConnectionLimit, MAX_CONCURRENT_CONNECTIONS};
use crate::vsock::VsockStream;
use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::OnceLock;

/// Loopback port where commands reach the host's HTTP proxy.
pub const PROXY_GUEST_PORT: u16 = 18080;

/// Shared by all tunnels.
static TUNNEL_CONNECTIONS: ConnectionLimit = ConnectionLimit::new(MAX_CONCURRENT_CONNECTIONS);

static CONFIG: OnceLock<EgressConfig> = OnceLock::new();

/// A guest loopback TCP port relayed to a host vsock port.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bridge {
    pub guest_port: u16,
    pub host_port: u32,
}

#[derive(Debug, Default, PartialEq)]
pub struct EgressConfig {
    /// Host vsock port of the HTTP proxy, if there is one.
    pub proxy_host_port: Option<u32>,
    pub bridges: Vec<Bridge>,
}

impl EgressConfig {
    fn tunnels(&self) -> impl Iterator<Item = Bridge> + '_ {
        let proxy = self.proxy_host_port.map(|host_port| Bridge {
            guest_port: PROXY_GUEST_PORT,
            host_port,
        });
        proxy.into_iter().chain(self.bridges.iter().copied())
    }
}

/// Set the tunnels for this boot.
pub fn configure(config: EgressConfig) -> io::Result<()> {
    CONFIG
        .set(config)
        .map_err(|_| io::Error::other("egress proxy already configured"))
}

pub fn is_enabled() -> bool {
    CONFIG
        .get()
        .is_some_and(|config| config.proxy_host_port.is_some())
}

/// Proxy URL for commands, if the egress proxy is enabled.
pub fn proxy_url() -> Option<String> {
    is_enabled().then(|| format!("http://{}:{}", Ipv4Addr::LOCALHOST, PROXY_GUEST_PORT))
}

/// Whether fendd itself listens on this guest port.
pub fn is_tunnel_port(port: u16) -> bool {
    CONFIG
        .get()
        .is_some_and(|config| config.tunnels().any(|tunnel| tunnel.guest_port == port))
}

/// Start all configured tunnels. Ports are bound before returning, so commands
/// can neither run ahead of the proxy nor take its port.
pub fn start() -> io::Result<()> {
    let Some(config) = CONFIG.get() else {
        return Ok(());
    };
    for Bridge {
        guest_port,
        host_port,
    } in config.tunnels()
    {
        // std creates listening and accepted sockets close-on-exec.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, guest_port)).map_err(|error| {
            io::Error::new(error.kind(), format!("bind tunnel {guest_port}: {error}"))
        })?;
        eprintln!("fendd: tunneling 127.0.0.1:{guest_port} to host vsock port {host_port}");

        std::thread::Builder::new().spawn(move || {
            server::serve(
                || listener.accept().map(|(guest, _)| guest),
                "egress tunnel",
                &TUNNEL_CONNECTIONS,
                move |guest, _guard| {
                    if let Err(e) = handle_tunnel(guest, host_port) {
                        eprintln!("fendd: tunnel to host port {host_port} failed: {e}");
                    }
                },
            )
        })?;
    }
    Ok(())
}

fn handle_tunnel(guest: TcpStream, host_port: u32) -> io::Result<()> {
    let token = auth::expected_token()?;
    let host = VsockStream::connect_host(host_port)?;
    relay_authenticated(guest, host, token)
}

/// Send the token to the host, then relay. The guest is not read from until the
/// token has been written.
fn relay_authenticated(guest: TcpStream, mut host: VsockStream, token: &Token) -> io::Result<()> {
    guest.set_nodelay(true)?;
    host.write_all(token)?;
    port_forward::relay(host, guest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::thread::JoinHandle;
    use std::time::Duration;

    const TOKEN: &Token = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// Running tunnel; returns the guest client and the host's end.
    fn start_tunnel() -> (TcpStream, VsockStream, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let (host, guest) = VsockStream::pair();

        let timeout = Some(Duration::from_secs(10));
        client.set_read_timeout(timeout).unwrap();
        host.set_read_timeout(timeout).unwrap();

        let relay =
            std::thread::spawn(move || relay_authenticated(accepted, guest, TOKEN).unwrap());
        (client, host, relay)
    }

    fn read_exactly(reader: &mut impl Read, len: usize) -> Vec<u8> {
        let mut buf = vec![0; len];
        reader.read_exact(&mut buf).unwrap();
        buf
    }

    fn read_all(reader: &mut impl Read) -> Vec<u8> {
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).unwrap();
        buf
    }

    #[test]
    fn token_is_sent_before_any_guest_data() {
        let (mut client, mut host, relay) = start_tunnel();

        // Arrives without the client having sent anything.
        assert_eq!(read_exactly(&mut host, TOKEN.len()), TOKEN);

        client.write_all(b"CONNECT").unwrap();
        drop(client);
        assert_eq!(read_all(&mut host), b"CONNECT");

        drop(host);
        relay.join().unwrap();
    }

    #[test]
    fn guest_half_close_still_receives_the_response() {
        let (mut client, mut host, relay) = start_tunnel();

        client.write_all(b"request").unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(read_all(&mut host), [&TOKEN[..], b"request"].concat());

        host.write_all(b"response").unwrap();
        drop(host);
        assert_eq!(read_all(&mut client), b"response");
        relay.join().unwrap();
    }

    #[test]
    fn host_half_close_still_receives_guest_data() {
        let (mut client, mut host, relay) = start_tunnel();

        host.write_all(b"response").unwrap();
        host.shutdown_write().unwrap();
        assert_eq!(read_all(&mut client), b"response");

        client.write_all(b"late").unwrap();
        drop(client);
        assert_eq!(read_all(&mut host), [&TOKEN[..], b"late"].concat());
        relay.join().unwrap();
    }

    #[test]
    fn connection_stays_open_across_keep_alive_requests() {
        let (mut client, mut host, relay) = start_tunnel();
        assert_eq!(read_exactly(&mut host, TOKEN.len()), TOKEN);

        for _ in 0..3 {
            client.write_all(b"ping").unwrap();
            assert_eq!(read_exactly(&mut host, 4), b"ping");
            host.write_all(b"pong").unwrap();
            assert_eq!(read_exactly(&mut client, 4), b"pong");
        }

        drop(client);
        drop(host);
        relay.join().unwrap();
    }

    #[test]
    fn tunnel_without_boot_token_fails_closed() {
        // Tests never load a boot token.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();

        let error = handle_tunnel(accepted, 5000).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(read_all(&mut client).is_empty());
    }

    #[test]
    fn proxy_is_one_of_the_tunnels_only_when_configured() {
        let bridge = Bridge {
            guest_port: 5432,
            host_port: 6000,
        };
        let mut config = EgressConfig {
            proxy_host_port: None,
            bridges: vec![bridge],
        };
        assert_eq!(config.tunnels().collect::<Vec<_>>(), [bridge]);

        config.proxy_host_port = Some(5000);
        let proxy = Bridge {
            guest_port: PROXY_GUEST_PORT,
            host_port: 5000,
        };
        assert_eq!(config.tunnels().collect::<Vec<_>>(), [proxy, bridge]);
    }

    #[test]
    fn disabled_until_configured() {
        assert!(!is_enabled());
        assert_eq!(proxy_url(), None);
        assert!(!is_tunnel_port(PROXY_GUEST_PORT));
        assert!(start().is_ok());
    }
}
