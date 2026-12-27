//! A one-shot reply between a caller that waits a bounded time and the
//! driver, which must never wait for the caller to do anything. Both sides
//! use one slot under one lock, held only for a moment by either, with no
//! blocking call inside (as `std::sync::mpsc` itself takes a lock shared
//! by sender and receiver): a side that finds it taken waits only for the
//! other to be scheduled again, never for it to act.
//!
//! - the driver stores the value, unless the caller has given up: then it
//!   gets the value back (for `pairing_start`, so that it ends the new
//!   ceremony nobody will see);
//! - the caller waits up to its limit; on timeout it marks the slot
//!   abandoned under the lock, and if a value is already there it takes
//!   it instead of `Busy`. So a value is either received or handed back to
//!   the driver, never both and never neither.
//!
//! The driver's end dropped without a value (the command was dropped at
//! stop, or the driver failed) closes the slot: the caller gets
//! `NotRunning` at once.

#![forbid(unsafe_code)]

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::NodeError;

struct State<T> {
    value: Option<T>,
    /// The caller gave up.
    abandoned: bool,
    /// The driver's end is gone (with or without a value).
    closed: bool,
}

struct Slot<T> {
    state: Mutex<State<T>>,
    changed: Condvar,
}

impl<T> Slot<T> {
    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// The driver's end.
pub(crate) struct Reply<T>(Arc<Slot<T>>);

/// The caller's end.
pub(crate) struct Answer<T>(Arc<Slot<T>>);

/// A new slot: the driver's end and the caller's.
pub(crate) fn slot<T>() -> (Reply<T>, Answer<T>) {
    let slot = Arc::new(Slot { state: Mutex::new(State { value: None, abandoned: false, closed: false }), changed: Condvar::new() });
    (Reply(slot.clone()), Answer(slot))
}

impl<T> Reply<T> {
    /// Stores the value for the caller, or gives it back if the caller has
    /// given up. Never waits for the caller.
    pub(crate) fn send(self, value: T) -> Result<(), T> {
        let mut state = self.0.lock();
        if state.abandoned {
            return Err(value);
        }
        state.value = Some(value);
        drop(state);
        self.0.changed.notify_all();
        Ok(())
    }
}

impl<T> Drop for Reply<T> {
    fn drop(&mut self) {
        self.0.lock().closed = true;
        self.0.changed.notify_all();
    }
}

impl<T> Answer<T> {
    /// Waits for the value, no longer than `limit`: `Busy` if none came
    /// (the slot is then abandoned), `NotRunning` if the driver's end is
    /// gone without one.
    pub(crate) fn wait(self, limit: Duration) -> Result<T, NodeError> {
        self.wait_with(limit, || {})
    }

    /// [`Self::wait`], calling `before_sleep` with the lock held just
    /// before each wait on the condition: this crate's tests use it to know
    /// that the caller waits.
    fn wait_with(self, limit: Duration, mut before_sleep: impl FnMut()) -> Result<T, NodeError> {
        let deadline = Instant::now() + limit;
        let mut state = self.0.lock();
        loop {
            if let Some(value) = state.value.take() {
                return Ok(value);
            }
            if state.closed {
                return Err(NodeError::NotRunning);
            }
            let now = Instant::now();
            if now >= deadline {
                state.abandoned = true;
                return Err(NodeError::Busy);
            }
            before_sleep();
            state = self.0.changed.wait_timeout(state, deadline - now).unwrap_or_else(|poisoned| poisoned.into_inner()).0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_stored_before_the_caller_gives_up_is_received() {
        let (reply, answer) = slot();
        assert!(reply.send(7).is_ok());
        // Even with no time left, the value already there is taken.
        assert_eq!(answer.wait(Duration::ZERO), Ok(7));
    }

    #[test]
    fn a_value_after_the_caller_gave_up_comes_back_to_the_driver() {
        let (reply, answer) = slot::<u32>();
        assert_eq!(answer.wait(Duration::from_millis(10)), Err(NodeError::Busy));
        assert_eq!(reply.send(7), Err(7));
    }

    /// The caller, waiting with 10 s left, is woken: its answer comes
    /// within 1 s of the driver's end going (a missing wake would leave it
    /// asleep until its limit). The driver acts only once the caller has
    /// said, with the lock held, that it is about to wait: the driver's end
    /// takes the same lock, so it acts while the caller waits.
    fn woken<T: Send + 'static>(answer: Answer<T>, driver: impl FnOnce()) -> Result<T, NodeError> {
        let (tx, rx) = std::sync::mpsc::channel();
        let (entered, ready) = std::sync::mpsc::channel();
        let waiting = std::thread::spawn(move || {
            let _ = tx.send(answer.wait_with(Duration::from_secs(10), || {
                let _ = entered.send(());
            }));
        });
        ready.recv_timeout(Duration::from_secs(1)).expect("the caller did not start waiting");
        driver();
        let answered = rx.recv_timeout(Duration::from_secs(1)).expect("the waiting caller was not woken");
        waiting.join().unwrap();
        answered
    }

    #[test]
    fn a_driver_end_dropped_without_a_value_is_not_running() {
        let (reply, answer) = slot::<u32>();
        assert_eq!(woken(answer, move || drop(reply)), Err(NodeError::NotRunning));
    }

    #[test]
    fn a_value_sent_while_the_caller_waits_is_received() {
        let (reply, answer) = slot();
        assert_eq!(woken(answer, move || assert!(reply.send(7).is_ok())), Ok(7));
    }
}
