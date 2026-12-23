//! Windows ends a console program as soon as its close handler returns, so the handler has
//! to stay inside the call while the program removes its staging files.
use std::io;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;
use std::time::Duration;

use windows_sys::Win32::Foundation::{BOOL, FALSE, TRUE};
use windows_sys::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
};

type OnClose = Box<dyn Fn() -> bool + Send + Sync>;
static ON_CLOSE: OnceLock<OnClose> = OnceLock::new();

unsafe extern "system" fn handler(event: u32) -> BOOL {
    if !matches!(
        event,
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT
    ) {
        return FALSE;
    }
    crate::wiper::CLOSING.store(true, Ordering::Relaxed);
    if ON_CLOSE.get().is_some_and(|needs_time| needs_time()) {
        // The process normally ends first. Windows enforces its own, shorter limit.
        std::thread::sleep(Duration::from_secs(30));
    }
    TRUE
}

/// Call `on_close` when the console window closes or the session ends. Return `true` from it
/// to keep the process alive for cleanup, for as long as Windows allows.
/// Only the first registration in a process takes effect.
pub fn on_console_close(on_close: impl Fn() -> bool + Send + Sync + 'static) -> io::Result<()> {
    if ON_CLOSE.set(Box::new(on_close)).is_err() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    // SAFETY: `handler` is a plain function that lives for the whole process.
    if unsafe { SetConsoleCtrlHandler(Some(handler), TRUE) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
