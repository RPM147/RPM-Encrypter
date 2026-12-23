//! Tells the user why the window did not open or closed. The Windows build has no console,
//! so an error that is only printed there is never seen.
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Run the app and turn an error or a panic into its technical reason.
pub fn run(app: impl FnOnce() -> eframe::Result) -> Result<(), String> {
    match catch_unwind(AssertUnwindSafe(app)) {
        Ok(result) => result.map_err(|err| err.to_string()),
        Err(panic) => Err(crate::worker::panic_payload_message(&*panic)),
    }
}

/// Both languages, because the settings with the chosen one may not be loaded yet.
pub fn failure_text(reason: &str, started: bool) -> String {
    let (tr, en) = if started {
        (
            "RPM Encrypter beklenmedik bir hata yüzünden kapandı. Bir işlem çalışıyorduysa sonucunu kontrol edin.",
            "RPM Encrypter closed because of an unexpected error. If an operation was running, check its result.",
        )
    } else {
        (
            "RPM Encrypter penceresi açılamadı. Bunun en sık nedeni ekran kartı sürücüsüdür. Sürücüyü güncelleyip yeniden deneyin. Aynı klasördeki rpm-encrypter-cli pencere olmadan da çalışır.",
            "The RPM Encrypter window could not be opened. The most common cause is the graphics driver. Update it and try again. rpm-encrypter-cli in the same folder also works without a window.",
        )
    };
    format!("{tr}\n\n{en}\n\n{reason}")
}

/// Print the reason, and on Windows also show it in a message box.
pub fn report(reason: &str, started: bool) {
    let text = failure_text(reason, started);
    eprintln!("{text}");
    // After a crash the message queue of this thread is no longer usable, and the box would
    // stay empty.
    #[cfg(windows)]
    let _ = std::thread::spawn(|| {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("RPM Encrypter")
            .set_description(text)
            .show()
    })
    .join();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_and_panics_become_a_reason() {
        assert_eq!(run(|| Ok(())), Ok(()));
        let refused = || Err(eframe::Error::AppCreation("no driver".into()));
        assert!(run(refused).unwrap_err().contains("no driver"));
        assert_eq!(run(|| panic!("broken {}", 1)), Err("broken 1".into()));
    }

    #[test]
    fn failure_text_has_both_languages_and_the_reason() {
        for started in [false, true] {
            let text = failure_text("no driver", started);
            assert_eq!(text.split("\n\n").count(), 3);
            assert!(text.ends_with("no driver"));
            assert_eq!(text.contains("rpm-encrypter-cli"), !started);
        }
    }
}
