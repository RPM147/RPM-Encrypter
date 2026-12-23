//! Runs the real `rpm-encrypter-cli` executable for failure tests.
//!
//! - `RPM_TEST_CLI`: another executable to test, such as an older release.
//! - `RPM_TEST_ROOT`: where the test folders are created, such as a FAT32 disk.
//! - `RPM_TEST_SKIPS`: a file that receives the name of every skipped scenario.
#![allow(dead_code)]

use std::{
    ffi::OsStr,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Mutex, MutexGuard, PoisonError},
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub const PW: &str = "pw-Test-9182x";
pub const NEW_PW: &str = "new-Test-7719y";
const TIMEOUT: Duration = Duration::from_secs(180);
const MIB: usize = 1024 * 1024;

pub fn cli() -> PathBuf {
    std::env::var_os("RPM_TEST_CLI").map_or_else(
        || env!("CARGO_BIN_EXE_rpm-encrypter-cli").into(),
        Into::into,
    )
}

/// Only one timing-sensitive scenario at a time, so that they do not slow each other down.
pub fn exclusive() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn skip(scenario: &str, reason: impl std::fmt::Display) {
    println!("SKIPPED {scenario}: {reason}");
    if let Some(path) = std::env::var_os("RPM_TEST_SKIPS") {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        writeln!(file, "{scenario}: {reason}").unwrap();
    }
}

/// Repeat a scenario with more data until the interruption happened in time.
/// `run` returns `false` when the command finished first, which proves nothing.
pub fn until_reached(sizes_mib: &[usize], mut run: impl FnMut(&Case, usize) -> bool) {
    for &mib in sizes_mib {
        if run(&Case::new(), mib) {
            return;
        }
        println!("finished before the interruption with {mib} MiB, trying more");
    }
    panic!("the command always finished before the interruption");
}

pub struct Output {
    pub code: Option<i32>,
    pub out: String,
    pub err: String,
}

impl Output {
    #[track_caller]
    pub fn ok(self) -> Self {
        assert_eq!(self.code, Some(0), "{self}");
        self
    }

    #[track_caller]
    pub fn fails(self) -> Self {
        assert!(self.code.is_some_and(|c| c != 0), "{self}");
        self
    }
}

/// Recovery words stay out of the test log.
impl std::fmt::Display for Output {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hide = |s: &str| {
            s.lines()
                .map(|l| if is_phrase(l) { "<24 words>" } else { l })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let (out, err) = (hide(&self.out), hide(&self.err));
        write!(f, "exit {:?}\nstdout: {out}\nstderr: {err}", self.code)
    }
}

fn is_phrase(line: &str) -> bool {
    rpm_core::mnemonic_to_entropy(line.trim()).is_ok()
}

pub fn words(text: &str) -> Option<&str> {
    text.lines().map(str::trim).find(|l| is_phrase(l))
}

/// A running command. It is killed when the test ends early.
pub struct Running {
    child: Child,
    out: Option<JoinHandle<Vec<u8>>>,
    err: Option<JoinHandle<Vec<u8>>>,
}

impl Running {
    pub fn is_running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// Wait until `ready`, or return `false` if the command ended first.
    pub fn wait_until(&mut self, mut ready: impl FnMut() -> bool) -> bool {
        let start = Instant::now();
        while self.is_running() {
            if ready() {
                return self.is_running();
            }
            assert!(start.elapsed() < TIMEOUT, "timeout");
            std::thread::sleep(Duration::from_millis(1));
        }
        false
    }

    /// The same as pressing Ctrl+C. Windows can only send Ctrl+Break to a single process group.
    pub fn interrupt(&mut self) {
        let pid = self.child.id();
        #[cfg(windows)]
        // SAFETY: a plain call. The child was started as the leader of its own group.
        let sent = unsafe {
            use windows_sys::Win32::System::Console::{GenerateConsoleCtrlEvent, CTRL_BREAK_EVENT};
            GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) != 0
        };
        #[cfg(unix)]
        // SAFETY: a plain call for a child that has not been waited for yet.
        let sent = unsafe { libc::kill(pid as libc::pid_t, libc::SIGINT) == 0 };
        assert!(sent, "{}", std::io::Error::last_os_error());
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
        self.child.wait().unwrap();
    }

    pub fn finish(mut self) -> Output {
        let start = Instant::now();
        while self.is_running() {
            assert!(start.elapsed() < TIMEOUT, "timeout");
            std::thread::sleep(Duration::from_millis(2));
        }
        let text = |h: Option<JoinHandle<Vec<u8>>>| {
            String::from_utf8_lossy(&h.unwrap().join().unwrap()).into_owned()
        };
        Output {
            code: self.child.wait().unwrap().code(),
            out: text(self.out.take()),
            err: text(self.err.take()),
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A test folder. Commands run inside it, so relative names are enough.
pub struct Case {
    path: PathBuf,
    _delete: Option<tempfile::TempDir>,
}

impl Case {
    pub fn new() -> Self {
        let mut builder = tempfile::Builder::new();
        builder.prefix("rpm-process-");
        let dir = match std::env::var_os("RPM_TEST_ROOT") {
            Some(root) => builder.tempdir_in(root),
            None => builder.tempdir(),
        }
        .unwrap();
        Self {
            path: dir.path().to_owned(),
            _delete: Some(dir),
        }
    }

    /// A folder that stays after the test.
    pub fn keep(path: PathBuf) -> Self {
        fs::create_dir_all(&path).unwrap();
        Self {
            path,
            _delete: None,
        }
    }

    pub fn path(&self, name: impl AsRef<Path>) -> PathBuf {
        self.path.join(name)
    }

    pub fn write(&self, name: &str, data: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, data).unwrap();
        path
    }

    /// Incompressible data that differs per `seed`. Check it with `is_big`.
    pub fn write_big(&self, name: &str, mib: usize, seed: u8) {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let block = big_block(seed);
        let mut file = fs::File::create(path).unwrap();
        for _ in 0..mib {
            file.write_all(&block).unwrap();
        }
    }

    pub fn is_big(&self, name: impl AsRef<Path>, mib: usize, seed: u8) -> bool {
        self.check_big(name, mib, seed).is_ok()
    }

    /// Like `is_big`, and says what is different.
    pub fn check_big(&self, name: impl AsRef<Path>, mib: usize, seed: u8) -> Result<(), String> {
        let block = big_block(seed);
        let mut file = fs::File::open(self.path(name)).map_err(|e| format!("open: {e}"))?;
        let mut buf = vec![0; MIB];
        for i in 0..mib {
            file.read_exact(&mut buf)
                .map_err(|e| format!("read of MiB {i}: {e}, size {:?}", file.metadata()))?;
            if let Some(at) = (0..MIB).find(|&at| buf[at] != block[at]) {
                let zeros = buf[at..].iter().take_while(|b| **b == 0).count();
                return Err(format!("MiB {i} differs from byte {at}, {zeros} zeros"));
            }
        }
        match file.read(&mut buf) {
            Ok(0) => Ok(()),
            end => Err(format!("longer than expected: {end:?}")),
        }
    }

    pub fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.path(name)).unwrap()
    }

    pub fn exists(&self, name: &str) -> bool {
        self.path(name).exists()
    }

    /// Names in a folder. An unreadable or missing folder counts as empty.
    pub fn list(&self, folder: &str) -> Vec<String> {
        fs::read_dir(self.path(folder))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect()
    }

    pub fn has(&self, part_of_name: &str) -> bool {
        self.list(".").iter().any(|n| n.contains(part_of_name))
    }

    /// Every file below a folder, relative to the test folder.
    pub fn files(&self, folder: &str) -> Vec<String> {
        let mut found = Vec::new();
        let mut open = vec![PathBuf::from(folder)];
        while let Some(dir) = open.pop() {
            for entry in fs::read_dir(self.path(&dir))
                .into_iter()
                .flatten()
                .flatten()
            {
                let name = dir.join(entry.file_name());
                match entry.file_type() {
                    Ok(t) if t.is_dir() => open.push(name),
                    _ => found.push(name.to_string_lossy().replace('\\', "/")),
                }
            }
        }
        found.sort();
        found
    }

    pub fn start<S: AsRef<OsStr>>(&self, args: &[S], input: &[&str]) -> Running {
        let mut command = Command::new(cli());
        command
            .args(args)
            .current_dir(&self.path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;
            command.creation_flags(CREATE_NEW_PROCESS_GROUP);
        }
        let mut child = command.spawn().unwrap();
        // A command may fail before it reads everything.
        let _ = child
            .stdin
            .take()
            .unwrap()
            .write_all((input.join("\n") + "\n").as_bytes());
        fn drain(mut pipe: impl Read + Send + 'static) -> Option<JoinHandle<Vec<u8>>> {
            Some(std::thread::spawn(move || {
                let mut data = Vec::new();
                let _ = pipe.read_to_end(&mut data);
                data
            }))
        }
        Running {
            out: drain(child.stdout.take().unwrap()),
            err: drain(child.stderr.take().unwrap()),
            child,
        }
    }

    pub fn run(&self, args: &[&str], input: &[&str]) -> Output {
        let result = self.start(args, input).finish();
        // A Linux SMB mount fails with EAGAIN while it reconnects to the server.
        let reconnects = result.err.contains("(os error 11)");
        if reconnects && std::env::var_os("RPM_TEST_SERVER").is_some() {
            println!("NETWORK connection lost during {}: {}", args[0], result.err);
            std::thread::sleep(Duration::from_secs(5));
            return self.start(args, input).finish();
        }
        result
    }

    #[track_caller]
    pub fn encrypt(&self, args: &[&str]) -> Output {
        let args = [&["encrypt", "-o", ".", "--password-stdin"], args].concat();
        self.run(&args, &[PW]).ok()
    }

    /// The JSON listing of a vault, or `None` when the password does not open it.
    pub fn listing(&self, vault: &str, password: &str) -> Option<String> {
        let out = self.run(
            &["inspect", vault, "--password-stdin", "--json"],
            &[password],
        );
        (out.code == Some(0)).then_some(out.out)
    }
}

fn big_block(seed: u8) -> Vec<u8> {
    use rand::{RngCore, SeedableRng};
    let mut block = vec![0; MIB];
    rand::rngs::StdRng::from_seed([seed; 32]).fill_bytes(&mut block);
    block
}

/// Whether data written by `write_big` appears anywhere in `data`.
pub fn contains_big(data: &[u8], seed: u8) -> bool {
    let needle = &big_block(seed)[4096..4096 + 32];
    data.windows(needle.len()).any(|w| w == needle)
}
