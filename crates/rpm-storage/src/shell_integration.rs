//! User-scoped Windows Explorer context menu and .vault file association helpers.
//!
//! All registry writes target HKCU\Software\Classes (no Administrator rights
//! needed) through a pluggable `RegistryBackend` trait so unit tests never touch
//! the real Windows registry.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::error::StorageError;

const PREVIOUS: &str = "RPMEncrypter.PreviousAssociation";
pub const VAULT_PROG_ID: &str = "RPMEncrypter.Vault";
pub const VAULT_EXT_KEY: &str = r"Software\Classes\.vault";
pub const PROG_ID_KEY: &str = r"Software\Classes\RPMEncrypter.Vault";
pub const FILE_MENU_KEY: &str = r"Software\Classes\*\shell\RPMEncrypter.Encrypt";
pub const DIR_MENU_KEY: &str = r"Software\Classes\Directory\shell\RPMEncrypter.Encrypt";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellIntegrationStatus {
    pub supported: bool,
    pub installed: bool,
    pub context_menu_installed: bool,
    pub vault_association_installed: bool,
    pub command_preview: String,
}

pub trait RegistryBackend {
    fn get_value(&self, subkey: &str, name: &str) -> Option<String>;
    fn set_value(&mut self, subkey: &str, name: &str, value: &str) -> Result<(), StorageError>;
    fn remove_values(&mut self, subkey: &str, names: &[&str]) -> Result<(), StorageError>;
    fn notify_shell(&self);
}

#[derive(Default)]
pub struct MemoryRegistryBackend {
    pub keys: HashMap<String, HashMap<String, String>>,
    pub notifications: usize,
}

impl RegistryBackend for MemoryRegistryBackend {
    fn get_value(&self, subkey: &str, name: &str) -> Option<String> {
        self.keys.get(subkey).and_then(|m| m.get(name)).cloned()
    }

    fn set_value(&mut self, subkey: &str, name: &str, value: &str) -> Result<(), StorageError> {
        self.keys
            .entry(subkey.to_string())
            .or_default()
            .insert(name.to_string(), value.to_string());
        Ok(())
    }

    fn remove_values(&mut self, subkey: &str, names: &[&str]) -> Result<(), StorageError> {
        if let Some(values) = self.keys.get_mut(subkey) {
            for name in names {
                values.remove(*name);
            }
            let prefix = format!("{subkey}\\");
            if values.is_empty() && !self.keys.keys().any(|k| k.starts_with(&prefix)) {
                self.keys.remove(subkey);
            }
        }
        Ok(())
    }

    fn notify_shell(&self) {
        // Test stub; count kept read-only on `&self` (interior mutability avoided).
    }
}

#[cfg(windows)]
pub struct WinRegBackend;

#[cfg(windows)]
impl RegistryBackend for WinRegBackend {
    fn get_value(&self, subkey: &str, name: &str) -> Option<String> {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu.open_subkey(subkey).ok()?;
        key.get_value::<String, _>(name).ok()
    }

    fn set_value(&mut self, subkey: &str, name: &str, value: &str) -> Result<(), StorageError> {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(subkey)
            .map_err(|e| StorageError::ShellIntegration(e.to_string()))?;
        key.set_value(name, &value)
            .map_err(|e| StorageError::ShellIntegration(e.to_string()))?;
        Ok(())
    }

    fn remove_values(&mut self, subkey: &str, names: &[&str]) -> Result<(), StorageError> {
        use std::io::ErrorKind::NotFound;
        use winreg::{
            enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE},
            RegKey,
        };
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = match hkcu.open_subkey_with_flags(subkey, KEY_READ | KEY_SET_VALUE) {
            Ok(k) => k,
            Err(e) if e.kind() == NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        for name in names {
            if let Err(e) = key.delete_value(name) {
                if e.kind() != NotFound {
                    return Err(e.into());
                }
            }
        }
        let info = key.query_info()?;
        if info.values == 0 && info.sub_keys == 0 {
            drop(key);
            if let Err(e) = hkcu.delete_subkey(subkey) {
                if e.kind() != NotFound {
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }

    fn notify_shell(&self) {
        unsafe {
            windows_sys::Win32::UI::Shell::SHChangeNotify(
                0x0800_0000, // SHCNE_ASSOCCHANGED
                0x0000,      // SHCNF_IDLIST
                std::ptr::null(),
                std::ptr::null(),
            );
        }
    }
}

pub fn is_supported() -> bool {
    cfg!(windows)
}

/// Locate `rpm-encrypter.exe` alongside `current_exe`, refusing to fall back to the CLI binary
/// (which does not accept `--gui-encrypt` / `--gui-decrypt`).
pub fn find_gui_exe_next_to(current_exe: &Path) -> Result<PathBuf, StorageError> {
    let gui_sibling = current_exe.with_file_name("rpm-encrypter.exe");
    if gui_sibling.is_file() {
        Ok(gui_sibling)
    } else {
        Err(StorageError::ShellIntegration(format!(
            "GUI executable 'rpm-encrypter.exe' not found next to '{}'; place rpm-encrypter.exe alongside this binary before installing Windows shell integration.",
            current_exe.display()
        )))
    }
}

pub fn resolve_gui_exe_path() -> Result<PathBuf, StorageError> {
    let exe = std::env::current_exe().map_err(|e| {
        StorageError::ShellIntegration(format!("failed to determine current executable path: {e}"))
    })?;
    find_gui_exe_next_to(&exe)
}

pub fn resolve_gui_exe_prefix() -> String {
    if let Ok(gui_exe) = resolve_gui_exe_path() {
        return format!("\"{}\"", gui_exe.display());
    }
    "\"rpm-encrypter.exe\"".to_string()
}

pub fn get_status_with_backend(backend: &dyn RegistryBackend) -> ShellIntegrationStatus {
    let ext_prog = backend.get_value(VAULT_EXT_KEY, "");
    let open_cmd = backend.get_value(&format!("{PROG_ID_KEY}\\shell\\open\\command"), "");
    let file_cmd = backend.get_value(&format!("{FILE_MENU_KEY}\\command"), "");
    let dir_cmd = backend.get_value(&format!("{DIR_MENU_KEY}\\command"), "");

    let vault_assoc = ext_prog.as_deref() == Some(VAULT_PROG_ID) && open_cmd.is_some();
    let ctx_menu = file_cmd.is_some() && dir_cmd.is_some();
    let preview = file_cmd.or(open_cmd).unwrap_or_else(resolve_gui_exe_prefix);

    ShellIntegrationStatus {
        supported: true,
        installed: vault_assoc && ctx_menu,
        context_menu_installed: ctx_menu,
        vault_association_installed: vault_assoc,
        command_preview: preview,
    }
}

pub fn install_with_backend(
    backend: &mut dyn RegistryBackend,
    cmd_prefix: &str,
    icon_path: Option<&Path>,
) -> Result<ShellIntegrationStatus, StorageError> {
    let icon_str = icon_path.map(|p| p.display().to_string());

    let current = backend.get_value(VAULT_EXT_KEY, "");
    if current.as_deref() != Some(VAULT_PROG_ID) {
        if let Some(previous) = current {
            backend.set_value(PROG_ID_KEY, PREVIOUS, &previous)?;
        } else if backend.get_value(PROG_ID_KEY, PREVIOUS).is_some() {
            backend.remove_values(PROG_ID_KEY, &[PREVIOUS])?;
        }
        backend.set_value(VAULT_EXT_KEY, "", VAULT_PROG_ID)?;
    }
    backend.set_value(PROG_ID_KEY, "", "RPM Encrypter Vault")?;
    if let Some(ico) = icon_str.as_deref() {
        backend.set_value(
            &format!("{PROG_ID_KEY}\\DefaultIcon"),
            "",
            &format!("\"{ico}\",0"),
        )?;
    }
    backend.set_value(
        &format!("{PROG_ID_KEY}\\shell\\open"),
        "",
        "Decrypt with RPM Encrypter",
    )?;
    backend.set_value(
        &format!("{PROG_ID_KEY}\\shell\\open\\command"),
        "",
        &format!("{cmd_prefix} --gui-decrypt \"%1\""),
    )?;

    for menu_key in [FILE_MENU_KEY, DIR_MENU_KEY] {
        backend.set_value(menu_key, "", "Encrypt with RPM Encrypter")?;
        // Prevent Explorer from spawning N parallel GUI windows on multi-selection (#20.2).
        backend.set_value(menu_key, "MultiSelectModel", "Single")?;
        if let Some(ico) = icon_str.as_deref() {
            backend.set_value(menu_key, "Icon", ico)?;
        }
        backend.set_value(
            &format!("{menu_key}\\command"),
            "",
            &format!("{cmd_prefix} --gui-encrypt \"%1\""),
        )?;
    }

    backend.notify_shell();
    Ok(get_status_with_backend(backend))
}

pub fn uninstall_with_backend(
    backend: &mut dyn RegistryBackend,
) -> Result<ShellIntegrationStatus, StorageError> {
    if backend.get_value(VAULT_EXT_KEY, "").as_deref() == Some(VAULT_PROG_ID) {
        if let Some(previous) = backend.get_value(PROG_ID_KEY, PREVIOUS) {
            backend.set_value(VAULT_EXT_KEY, "", &previous)?;
        } else {
            // Legacy installs did not save a previous association.
            backend.remove_values(VAULT_EXT_KEY, &[""])?;
        }
    }
    for menu in [FILE_MENU_KEY, DIR_MENU_KEY] {
        backend.remove_values(&format!(r"{menu}\command"), &[""])?;
        backend.remove_values(menu, &["", "MultiSelectModel", "Icon"])?;
    }
    for suffix in [r"shell\open\command", r"shell\open", "DefaultIcon"] {
        backend.remove_values(&format!(r"{PROG_ID_KEY}\{suffix}"), &[""])?;
    }
    backend.remove_values(&format!(r"{PROG_ID_KEY}\shell"), &[])?;
    backend.remove_values(PROG_ID_KEY, &["", PREVIOUS])?;
    backend.notify_shell();
    Ok(get_status_with_backend(backend))
}

pub fn get_status() -> ShellIntegrationStatus {
    #[cfg(windows)]
    {
        get_status_with_backend(&WinRegBackend)
    }
    #[cfg(not(windows))]
    {
        ShellIntegrationStatus {
            supported: false,
            installed: false,
            context_menu_installed: false,
            vault_association_installed: false,
            command_preview: String::new(),
        }
    }
}

pub fn install_shell_integration() -> Result<ShellIntegrationStatus, StorageError> {
    #[cfg(windows)]
    {
        let mut backend = WinRegBackend;
        let gui_exe = resolve_gui_exe_path()?;
        let prefix = format!("\"{}\"", gui_exe.display());
        install_with_backend(&mut backend, &prefix, Some(&gui_exe))
    }
    #[cfg(not(windows))]
    {
        Err(StorageError::ShellIntegration(
            "Windows shell integration is only supported on Windows.".into(),
        ))
    }
}

pub fn uninstall_shell_integration() -> Result<ShellIntegrationStatus, StorageError> {
    #[cfg(windows)]
    {
        let mut backend = WinRegBackend;
        uninstall_with_backend(&mut backend)
    }
    #[cfg(not(windows))]
    {
        Err(StorageError::ShellIntegration(
            "Windows shell integration is only supported on Windows.".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_gui_exe_next_to_refuses_cli_fallback_when_gui_missing() {
        let dir = tempfile::tempdir().unwrap();
        let cli = dir.path().join("rpm-encrypter-cli.exe");
        std::fs::write(&cli, b"cli").unwrap();

        let err = find_gui_exe_next_to(&cli).unwrap_err();
        assert!(
            err.to_string().contains("rpm-encrypter.exe"),
            "unexpected error: {err}"
        );

        let gui = dir.path().join("rpm-encrypter.exe");
        std::fs::write(&gui, b"gui").unwrap();
        assert_eq!(find_gui_exe_next_to(&cli).unwrap(), gui);
    }

    #[test]
    fn install_sets_multi_select_model_single_on_file_and_dir_menus() {
        let mut backend = MemoryRegistryBackend::default();
        let status =
            install_with_backend(&mut backend, "\"C:\\RPM\\rpm-encrypter.exe\"", None).unwrap();
        assert!(status.installed);
        assert_eq!(
            backend
                .get_value(FILE_MENU_KEY, "MultiSelectModel")
                .as_deref(),
            Some("Single")
        );
        assert_eq!(
            backend
                .get_value(DIR_MENU_KEY, "MultiSelectModel")
                .as_deref(),
            Some("Single")
        );
    }
}

#[test]
fn remove_only_owned_values_and_restore_default() {
    let mut reg = MemoryRegistryBackend::default();
    let foreign = format!(r"{VAULT_EXT_KEY}\OpenWithProgids");
    reg.set_value(&foreign, "Other.Vault", "").unwrap();
    reg.set_value(FILE_MENU_KEY, "foreign", "keep").unwrap();
    reg.set_value(VAULT_EXT_KEY, "", "Other.Vault").unwrap();
    let original = reg.keys.clone();
    for _ in 0..2 {
        install_with_backend(&mut reg, "rpm", Some(Path::new("icon"))).unwrap();
    }
    for _ in 0..2 {
        uninstall_with_backend(&mut reg).unwrap();
    }
    assert_eq!(reg.keys, original);
    install_with_backend(&mut reg, "rpm", None).unwrap();
    reg.set_value(VAULT_EXT_KEY, "", "UserChoice").unwrap();
    uninstall_with_backend(&mut reg).unwrap();
    assert_eq!(reg.keys[VAULT_EXT_KEY][""], "UserChoice");
    let mut legacy = MemoryRegistryBackend::default();
    legacy.set_value(VAULT_EXT_KEY, "", VAULT_PROG_ID).unwrap();
    legacy.set_value(&foreign, "Other.Vault", "").unwrap();
    uninstall_with_backend(&mut legacy).unwrap();
    assert!(legacy.keys.contains_key(&foreign));
}
