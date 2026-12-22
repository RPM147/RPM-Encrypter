//! Cross-platform helper to reveal output vaults or extracted folders in the OS file manager.

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

/// Build the OS file-manager command and arguments without spawning a process.
/// On Windows the arguments are the raw command line. Explorer splits it at commas, also inside
/// file names, unless the path itself is quoted.
pub fn reveal_command_spec(path: &Path) -> Option<(&'static str, Vec<OsString>)> {
    if path.as_os_str().is_empty() {
        return None;
    }

    #[cfg(target_os = "windows")]
    {
        let quoted = |prefix: &str, path: &Path| {
            // Windows names cannot contain quotes. Never let one end the argument early.
            if path.as_os_str().to_string_lossy().contains('"') {
                return None;
            }
            let mut arg = OsString::from(prefix);
            arg.push("\"");
            arg.push(path);
            arg.push("\"");
            Some(("explorer.exe", vec![arg]))
        };
        if path.is_dir() {
            return quoted("", path);
        }
        if path.exists() {
            return quoted("/select,", path);
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && p.is_dir())?;
        return quoted("", parent);
    }

    #[cfg(target_os = "macos")]
    {
        if path.is_dir() {
            return Some(("open", vec![path.as_os_str().to_os_string()]));
        }
        if path.exists() {
            return Some((
                "open",
                vec![OsString::from("-R"), path.as_os_str().to_os_string()],
            ));
        }
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty())?;
        return parent
            .is_dir()
            .then(|| ("open", vec![parent.as_os_str().to_os_string()]));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let target = if path.is_dir() {
            Some(path)
        } else {
            path.parent()
                .filter(|p| !p.as_os_str().is_empty() && p.is_dir())
        }?;
        return Some(("xdg-open", vec![target.as_os_str().to_os_string()]));
    }

    #[allow(unreachable_code)]
    None
}

pub fn reveal_in_file_manager(path: &Path) -> Result<(), String> {
    let Some((prog, args)) = reveal_command_spec(path) else {
        return Err(format!("Path does not exist: {}", path.display()));
    };
    let mut command = Command::new(prog);
    #[cfg(windows)]
    for arg in args {
        std::os::windows::process::CommandExt::raw_arg(&mut command, arg);
    }
    #[cfg(not(windows))]
    command.args(args);
    command
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("{prog}: {e}"))
}
