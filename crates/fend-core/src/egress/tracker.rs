//! The set of open connections: how many there may be, and how to end them all.

use std::collections::HashMap;
use std::io;
use std::net::Shutdown;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use super::audit::lock;
use super::relay::Socket;

/// Connections one server handles at a time.
pub const MAX_CONNECTIONS: usize = 64;

#[derive(Default)]
struct State {
    stopped: bool,
    next_id: u64,
    connections: HashMap<u64, Vec<Arc<Socket>>>,
}

#[derive(Default)]
pub(super) struct Tracker {
    state: Mutex<State>,
    closed: Condvar,
}

impl Tracker {
    /// Reserve a slot, unless all are taken or the tracker was stopped.
    pub(super) fn admit(self: &Arc<Self>) -> Option<Slot> {
        let mut state = lock(&self.state);
        if state.stopped || state.connections.len() >= MAX_CONNECTIONS {
            return None;
        }
        let id = state.next_id;
        state.next_id += 1;
        state.connections.insert(id, Vec::new());
        Some(Slot {
            tracker: self.clone(),
            id,
        })
    }

    /// Disconnect everything and wait up to `grace` for the handlers to finish.
    /// One that is still resolving or connecting ends when that returns.
    pub(super) fn stop(&self, grace: Duration) {
        let mut state = lock(&self.state);
        state.stopped = true;
        for socket in state.connections.values().flatten() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        let _ = self
            .closed
            .wait_timeout_while(state, grace, |state| !state.connections.is_empty())
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// One admitted connection. Dropping it frees the slot.
pub(super) struct Slot {
    tracker: Arc<Tracker>,
    id: u64,
}

impl Slot {
    /// A slot of its own, for a connection that no server manages.
    pub(super) fn standalone() -> Self {
        Arc::new(Tracker::default())
            .admit()
            .expect("a new tracker has free slots")
    }

    /// Let [`Tracker::stop`] disconnect `socket`. Fails if that already ran.
    pub(super) fn watch(&self, socket: Socket) -> io::Result<Arc<Socket>> {
        let socket = Arc::new(socket);
        let mut state = lock(&self.tracker.state);
        if state.stopped {
            return Err(io::Error::other("the proxy is shutting down"));
        }
        if let Some(sockets) = state.connections.get_mut(&self.id) {
            sockets.push(socket.clone());
        }
        Ok(socket)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        lock(&self.tracker.state).connections.remove(&self.id);
        self.tracker.closed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn slots_are_limited_and_returned() {
        let tracker = Arc::new(Tracker::default());
        let mut slots: Vec<_> = (0..MAX_CONNECTIONS)
            .map(|_| tracker.admit().unwrap())
            .collect();
        assert!(tracker.admit().is_none());
        slots.pop();
        assert!(tracker.admit().is_some());
    }

    #[test]
    fn stop_disconnects_and_refuses_newcomers() {
        let tracker = Arc::new(Tracker::default());
        let slot = tracker.admit().unwrap();
        let (socket, mut peer) = Socket::pair().unwrap();
        let _socket = slot.watch(socket).unwrap();
        tracker.stop(Duration::ZERO);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);

        assert!(slot.watch(Socket::pair().unwrap().0).is_err());
        drop(slot);
        assert!(tracker.admit().is_none());
    }
}
