//! A poor-man adaptive barrier.
//!
//! An adaptive barrier blocks all tasks `wait`ing at it,
//! until all of its not-yet-dropped clones have also had their `wait` method
//! called.
//!
//! It is "adaptive" because the number of synchronizing tasks does not have to
//! be known in advance, unlike with [`tokio::sync::Barrier`]: each task holds
//! a clone of the barrier, and a task that will never `wait` (e.g. because it
//! returned early or failed) just drops its clone, and stops holding the
//! others back. Conversely, a clone that is neither dropped nor `wait`ed on
//! blocks the other tasks forever.
//!
//! More info:
//! <https://users.rust-lang.org/t/a-poor-man-async-adaptive-barrier/68118>
use tokio::sync::broadcast::{channel, error::RecvError, Sender};

// TODO: better implementation.

/// An empty enum (non-inhabitated type aka ⊥)
#[derive(Debug, Clone, Copy)]
enum Empty {}

/// Main struct of the module.
#[derive(Debug, Clone)]
pub struct Barrier {
    inner: Sender<Empty>,
    /// When true, [`Barrier::wait`] returns immediately: the barrier is
    /// deactivated altogether.
    bypass: bool,
}

impl Barrier {
    /// Enters "waiting" mode.
    ///
    /// Waits for all existing clones to enter waiting mode as well, or to be
    /// dropped.
    pub async fn wait(self) {
        if self.bypass {
            return;
        }
        let mut receiver = self.inner.subscribe();
        drop(self.inner);
        match receiver.recv().await {
            Ok(_) => unreachable!(),
            Err(RecvError::Lagged(_)) => unreachable!(),
            Err(RecvError::Closed) => (),
        }
    }

    /// Create a new barrier.
    ///
    /// Clone this barrier to wait for more tasks.
    ///
    /// If `bypass` is true, the barrier does not block at all.
    pub fn new(bypass: bool) -> Self {
        Self {
            inner: channel(1).0,
            bypass,
        }
    }
}
