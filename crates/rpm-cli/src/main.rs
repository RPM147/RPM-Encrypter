use std::io::{self, IsTerminal, Write};
use std::sync::Arc;

use rpm_cli::{Interrupt, InterruptAction, INTERRUPTED};

/// Returns whether the running command now cleans up and needs time to finish.
fn stop(interrupt: &Interrupt) -> bool {
    if interrupt.signal() == InterruptAction::ExitNow {
        std::process::exit(INTERRUPTED);
    }
    let _ = writeln!(
        io::stderr(),
        "\nStopping and cleaning up. Press Ctrl+C again to exit immediately."
    );
    true
}

fn main() -> std::process::ExitCode {
    let interrupt = Arc::new(Interrupt::default());
    let on_signal = Arc::clone(&interrupt);
    // Keep signals that the parent process disabled, such as with nohup.
    let _ = ctrlc::try_set_handler(move || {
        stop(&on_signal);
    });
    #[cfg(windows)]
    {
        let on_close = Arc::clone(&interrupt);
        let _ = rpm_storage::on_console_close(move || stop(&on_close));
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut stderr = io::stderr();
    let stderr_is_tty = stderr.is_terminal();
    let mut stdin_lock = stdin.lock();
    let mut stdout_lock = stdout.lock();
    // Worker threads also write live progress. Never hold this lock while joining.
    let code = rpm_cli::run_cli_args_with_interrupt(
        std::env::args_os(),
        &mut stdin_lock,
        &mut stdout_lock,
        &mut stderr,
        None,
        stderr_is_tty,
        None::<fn()>,
        None::<fn()>,
        &interrupt,
    );
    std::process::ExitCode::from(code as u8)
}
