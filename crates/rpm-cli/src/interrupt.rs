//! Ctrl+C handling. A command that stages files must clean up before the process ends,
//! while a password prompt or a read-only command can simply exit.
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;

/// Conventional exit code for a command stopped with Ctrl+C.
pub const INTERRUPTED: i32 = 130;

// The prompts sit below code that has no access to the shared state, and a process
// reads secrets on one thread only.
static READING_SECRET: AtomicBool = AtomicBool::new(false);

/// Marks the time spent waiting for a secret. Nothing is on disk yet.
pub(crate) struct SecretInput(());

impl SecretInput {
    pub(crate) fn begin() -> Self {
        READING_SECRET.store(true, SeqCst);
        Self(())
    }
}

impl Drop for SecretInput {
    fn drop(&mut self) {
        READING_SECRET.store(false, SeqCst);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptAction {
    /// Nothing needs cleaning up, or the user asked twice.
    ExitNow,
    /// The running command was asked to stop. It cleans up and returns.
    Cleanup,
}

/// State shared by the signal handler and the running command.
#[derive(Default)]
pub struct Interrupt {
    pub(crate) cancel: Arc<AtomicBool>,
    cleans_up: AtomicBool,
    requested: AtomicBool,
}

impl Interrupt {
    pub fn signal(&self) -> InterruptAction {
        if !self.cleans_up.load(SeqCst)
            || READING_SECRET.load(SeqCst)
            || self.requested.swap(true, SeqCst)
        {
            return InterruptAction::ExitNow;
        }
        self.cancel.store(true, SeqCst);
        InterruptAction::Cleanup
    }

    pub(crate) fn start(&self, cleans_up: bool) {
        self.cleans_up.store(cleans_up, SeqCst);
    }

    /// `encrypt --strict` also uses the cancel flag, so failures alone do not mean Ctrl+C.
    /// A command that finished before it noticed the request keeps its success code.
    pub(crate) fn exit_code(&self, code: i32) -> i32 {
        if code != 0 && self.requested.load(SeqCst) {
            INTERRUPTED
        } else {
            code
        }
    }
}
