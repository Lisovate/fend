//! Noticing signals with plain POSIX means, the same way on every host.
//!
//! The handler only sets a flag, which the interested code polls.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

/// Indexed by signal number. Covers all standard signals.
static PENDING: [AtomicBool; 32] = [const { AtomicBool::new(false) }; 32];

extern "C" fn record(signal: libc::c_int) {
    if let Some(pending) = usize::try_from(signal).ok().and_then(|n| PENDING.get(n)) {
        pending.store(true, Ordering::SeqCst);
    }
}

/// Whether `signal` arrived since the last call. Always false unless it is
/// covered by a [`SignalCapture`].
pub(crate) fn take(signal: libc::c_int) -> bool {
    usize::try_from(signal)
        .ok()
        .and_then(|n| PENDING.get(n))
        .is_some_and(|pending| pending.swap(false, Ordering::SeqCst))
}

/// Has signals recorded instead of taking their usual effect. Dropping it
/// restores how they were handled before.
pub(crate) struct SignalCapture {
    previous: Vec<(libc::c_int, libc::sigaction)>,
}

impl SignalCapture {
    pub(crate) fn start(signals: &[libc::c_int]) -> io::Result<Self> {
        let mut capture = Self {
            previous: Vec::with_capacity(signals.len()),
        };
        for &signal in signals {
            take(signal);
            // SAFETY: all-zero bytes are a valid `sigaction`.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = record as extern "C" fn(libc::c_int) as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART;
            // SAFETY: as above.
            let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: all pointers are valid for the calls, and `record` is
            // async-signal-safe as it only stores to an atomic.
            let rc = unsafe {
                libc::sigemptyset(&mut action.sa_mask);
                libc::sigaction(signal, &action, &mut previous)
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            capture.previous.push((signal, previous));
        }
        Ok(capture)
    }
}

impl Drop for SignalCapture {
    fn drop(&mut self) {
        for (signal, previous) in self.previous.iter().rev() {
            // SAFETY: `previous` was filled in by sigaction() in start().
            unsafe {
                libc::sigaction(*signal, previous, std::ptr::null_mut());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captured_signals_are_reported_once_and_handlers_are_restored() {
        // Both are ignored by default, so a failure does not end the tests.
        let signals = [libc::SIGURG, libc::SIGCHLD];
        let capture = SignalCapture::start(&signals).unwrap();
        assert!(!take(libc::SIGURG));

        // SAFETY: raise() has no memory-safety requirements.
        unsafe { libc::raise(libc::SIGURG) };
        assert!(take(libc::SIGURG));
        assert!(!take(libc::SIGURG));

        drop(capture);
        // SAFETY: as above.
        unsafe { libc::raise(libc::SIGURG) };
        assert!(!take(libc::SIGURG));
        assert!(!take(-1));
        assert!(!take(1000));
    }
}
