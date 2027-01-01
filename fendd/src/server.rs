use crate::connection;
use crate::protocol::VSOCK_PORT;
use crate::vsock::{VsockListener, VsockStream};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Cap per server on connections being handled at once.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 64;

static COMMAND_CONNECTIONS: ConnectionLimit = ConnectionLimit::new(MAX_CONCURRENT_CONNECTIONS);

/// Bounds the number of live connections on one listener.
pub struct ConnectionLimit {
    active: AtomicUsize,
    max: usize,
}

impl ConnectionLimit {
    pub const fn new(max: usize) -> Self {
        ConnectionLimit {
            active: AtomicUsize::new(0),
            max,
        }
    }

    fn try_acquire(&'static self) -> Option<ConnectionGuard> {
        let mut active = self.active.load(Ordering::Acquire);
        loop {
            if active >= self.max {
                return None;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(ConnectionGuard(self)),
                Err(actual) => active = actual,
            }
        }
    }
}

/// Holds one connection slot until dropped.
pub struct ConnectionGuard(&'static ConnectionLimit);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn bind() -> io::Result<VsockListener> {
    VsockListener::bind(VSOCK_PORT)
}

/// Serve command connections forever.
pub fn run(listener: VsockListener) -> ! {
    serve(
        || listener.accept(),
        "command",
        &COMMAND_CONNECTIONS,
        |conn, _guard| connection::handle(conn),
    )
}

/// Bind `port` and serve it from a background thread.
pub fn start_background<H>(
    port: u32,
    name: &'static str,
    limit: &'static ConnectionLimit,
    handler: H,
) where
    H: Fn(VsockStream, ConnectionGuard) + Clone + Send + 'static,
{
    std::thread::spawn(move || match VsockListener::bind(port) {
        Ok(listener) => {
            eprintln!("fendd: {} listening on vsock port {}", name, port);
            serve(|| listener.accept(), name, limit, handler)
        }
        Err(e) => eprintln!("fendd: {} bind failed: {}", name, e),
    });
}

/// Accept connections forever, handling each on its own thread. Connections
/// over the limit are closed immediately.
pub fn serve<C, H>(
    accept: impl Fn() -> io::Result<C>,
    name: &'static str,
    limit: &'static ConnectionLimit,
    handler: H,
) -> !
where
    C: Send + 'static,
    H: Fn(C, ConnectionGuard) + Clone + Send + 'static,
{
    loop {
        let conn = match accept() {
            Ok(conn) => conn,
            Err(e) => {
                eprintln!("fendd: {} accept error: {}", name, e);
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };

        let Some(guard) = limit.try_acquire() else {
            eprintln!("fendd: {} connection limit reached", name);
            continue;
        };

        let handler = handler.clone();
        if let Err(e) = std::thread::Builder::new().spawn(move || handler(conn, guard)) {
            eprintln!("fendd: {} thread spawn failed: {}", name, e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_limit_is_enforced_and_released() {
        static LIMIT: ConnectionLimit = ConnectionLimit::new(2);

        let first = LIMIT.try_acquire().unwrap();
        let _second = LIMIT.try_acquire().unwrap();
        assert!(LIMIT.try_acquire().is_none());

        drop(first);
        assert!(LIMIT.try_acquire().is_some());
    }

    #[test]
    fn connection_slot_is_released_when_handler_panics() {
        static LIMIT: ConnectionLimit = ConnectionLimit::new(1);

        let guard = LIMIT.try_acquire().unwrap();
        let handler = std::thread::spawn(move || {
            let _guard = guard;
            panic!("handler failure");
        });
        assert!(handler.join().is_err());
        assert!(LIMIT.try_acquire().is_some());
    }
}
