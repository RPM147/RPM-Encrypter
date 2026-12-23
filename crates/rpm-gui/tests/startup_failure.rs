//! Starts the real program without a usable graphics driver. It must say why it cannot open.
#![cfg(windows)]
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, TRUE};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetClassNameW, GetWindowTextW, GetWindowThreadProcessId,
    PostMessageW, WM_CLOSE,
};

struct Program(Child);
impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

type Read = unsafe extern "system" fn(HWND, *mut u16, i32) -> i32;
fn text(window: HWND, read: Read) -> String {
    let mut buf = [0; 4096];
    // SAFETY: the buffer outlives the call and its length is passed along.
    let len = unsafe { read(window, buf.as_mut_ptr(), buf.len() as i32) };
    String::from_utf16_lossy(&buf[..len.max(0) as usize])
}

unsafe extern "system" fn collect(window: HWND, list: LPARAM) -> BOOL {
    // SAFETY: both callers pass a pointer to a live list.
    unsafe { (*(list as *mut Vec<HWND>)).push(window) };
    TRUE
}

/// The message box of this process.
fn message_box(pid: u32) -> Option<HWND> {
    let mut windows: Vec<HWND> = Vec::new();
    // SAFETY: `collect` only runs during the call, while the list is alive.
    unsafe { EnumWindows(Some(collect), &mut windows as *mut _ as LPARAM) };
    windows.into_iter().find(|window| {
        let mut owner = 0;
        // SAFETY: plain query with a valid out pointer.
        unsafe { GetWindowThreadProcessId(*window, &mut owner) };
        owner == pid && text(*window, GetClassNameW) == "#32770"
    })
}

fn box_text(window: HWND) -> String {
    let mut children: Vec<HWND> = Vec::new();
    // SAFETY: as in `message_box`.
    unsafe { EnumChildWindows(window, Some(collect), &mut children as *mut _ as LPARAM) };
    let parts: Vec<_> = children
        .into_iter()
        .map(|c| text(c, GetWindowTextW))
        .collect();
    parts.join("\n")
}

#[test]
fn missing_graphics_driver_is_explained_in_a_message_box() {
    // Metal does not exist on Windows, so no driver can be found.
    let mut program = Program(
        Command::new(env!("CARGO_BIN_EXE_rpm-encrypter"))
            .env("WGPU_BACKEND", "metal")
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut shown = String::new();
    let status = loop {
        assert!(Instant::now() < deadline, "no message box, or it stayed");
        if let Some(window) = message_box(program.0.id()) {
            let now = box_text(window);
            if now.contains("rpm-encrypter-cli") {
                shown = now;
                // SAFETY: posting to a window that may already be gone is harmless.
                unsafe { PostMessageW(window, WM_CLOSE, 0, 0) };
            }
        }
        if let Some(status) = program.0.try_wait().unwrap() {
            break status;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(1));
    assert!(shown.contains("penceresi açılamadı"), "{shown:?}");
    assert!(shown.contains("could not be opened"), "{shown:?}");
}
