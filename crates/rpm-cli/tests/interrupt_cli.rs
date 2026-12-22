//! One test only: the prompt state is process wide, and other tests in the same
//! process would read secrets at the same time.
use rpm_cli::{run_cli_args_with_interrupt, Interrupt, InterruptAction, INTERRUPTED};
use rpm_core::KdfParams;
use std::fs;
use std::io::{self, BufRead, Cursor, Read};

/// Signals while the command waits for its secret.
struct SignalOnRead<'a>(Cursor<&'static [u8]>, &'a Interrupt, Vec<InterruptAction>);

impl Read for SignalOnRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}
impl BufRead for SignalOnRead<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.2.push(self.1.signal());
        self.0.fill_buf()
    }
    fn consume(&mut self, n: usize) {
        self.0.consume(n)
    }
}

#[test]
fn interrupt_exits_at_prompts_and_never_hides_a_finished_vault() {
    // Nothing is running yet.
    assert_eq!(Interrupt::default().signal(), InterruptAction::ExitNow);

    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("data");
    fs::write(&src, b"original").unwrap();
    let vault = dir.path().join("data.vault");
    let args = [
        "cli",
        "encrypt",
        src.to_str().unwrap(),
        "--wipe",
        "--password-stdin",
        "--allow-weak-password",
    ];
    let interrupt = Interrupt::default();
    let mut stdin = SignalOnRead(Cursor::new(b"pw\n"), &interrupt, Vec::new());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut actions = Vec::new();
    let code = run_cli_args_with_interrupt(
        args,
        &mut stdin,
        &mut out,
        &mut err,
        Some(KdfParams::fast_test()),
        false,
        None::<fn()>,
        // The vault is on disk, the sources are about to be wiped.
        Some(|| actions.extend([interrupt.signal(), interrupt.signal()])),
        &interrupt,
    );
    assert!(!stdin.2.is_empty());
    assert!(stdin.2.iter().all(|a| *a == InterruptAction::ExitNow));
    assert_eq!(
        actions,
        [InterruptAction::Cleanup, InterruptAction::ExitNow]
    );
    assert_eq!(code, INTERRUPTED);
    assert_eq!(fs::read(&src).unwrap(), b"original");
    let words = String::from_utf8(out).unwrap();
    let key = words
        .lines()
        .find_map(|line| rpm_core::mnemonic_to_entropy(line).ok())
        .expect("recovery words are shown");
    rpm_core::unlock_seekable(
        &mut rpm_storage::open_vault_reader(&vault).unwrap(),
        rpm_core::Auth::RecoveryKey(&key),
    )
    .unwrap();
    assert!(String::from_utf8(err).unwrap().contains("cancelled"));

    // --strict cancels the packer itself. That is an ordinary failure.
    let interrupt = Interrupt::default();
    let code = run_cli_args_with_interrupt(
        ["cli", "repair", "missing.vault"],
        &mut io::empty(),
        &mut io::sink(),
        &mut io::sink(),
        None,
        false,
        None::<fn()>,
        None::<fn()>,
        &interrupt,
    );
    assert_eq!(code, 1);

    // Read-only commands have nothing to clean up.
    run_cli_args_with_interrupt(
        [
            "cli",
            "inspect",
            vault.to_str().unwrap(),
            "--integrity-only",
        ],
        &mut io::empty(),
        &mut io::sink(),
        &mut io::sink(),
        None,
        false,
        None::<fn()>,
        None::<fn()>,
        &interrupt,
    );
    assert_eq!(interrupt.signal(), InterruptAction::ExitNow);
}
