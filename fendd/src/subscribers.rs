//! Authenticated subscribers shared by the event-stream listeners.

use crate::auth;
use crate::protocol::{write_frame, MessageType};
use crate::server::ConnectionGuard;
use crate::vsock::VsockStream;
use serde::Serialize;
use std::io;

/// Cap per event stream, covering both pending and active subscribers.
pub const MAX_EVENT_SUBSCRIBERS: usize = 16;

struct Subscriber {
    stream: VsockStream,
    _guard: ConnectionGuard,
}

#[derive(Default)]
pub struct Subscribers(Vec<Subscriber>);

impl Subscribers {
    pub fn add(&mut self, stream: VsockStream, guard: ConnectionGuard) {
        self.0.push(Subscriber {
            stream,
            _guard: guard,
        });
    }

    /// Drop disconnected subscribers so they stop occupying slots.
    pub fn prune_closed(&mut self) {
        self.0
            .retain(|subscriber| !subscriber.stream.is_closed());
    }

    /// Send events to everyone, dropping subscribers that can't be written to.
    pub fn broadcast<T: Serialize>(&mut self, msg_type: MessageType, events: &[T]) {
        self.0
            .retain_mut(|subscriber| send_events(&mut subscriber.stream, msg_type, events).is_ok());
    }
}

/// Authenticate a new subscriber within the handshake timeout.
pub fn authenticate(stream: &mut VsockStream) -> io::Result<()> {
    stream.set_read_timeout(Some(auth::HANDSHAKE_TIMEOUT))?;
    auth::verify_framed_auth(stream)?;
    stream.set_read_timeout(None)
}

pub fn send_events<T: Serialize>(
    stream: &mut VsockStream,
    msg_type: MessageType,
    events: &[T],
) -> io::Result<()> {
    for event in events {
        let json = serde_json::to_vec(event).map_err(io::Error::other)?;
        write_frame(stream, msg_type, &json)?;
    }
    Ok(())
}
