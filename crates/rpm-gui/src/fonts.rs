//! System TTF font loader so Turkish & Unicode glyphs render cleanly across OSes.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui::{self, FontData, FontDefinitions, FontFamily};

/// Family of the headings and buttons. Read it through [`semibold`]: `egui` panics if a text
/// uses a family that was never registered.
const SEMIBOLD: &str = "rpm_semibold";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FontLoadReport {
    pub proportional_loaded: bool,
    pub semibold_loaded: bool,
    pub monospace_loaded: bool,
}

#[cfg(target_os = "windows")]
fn windows_font_paths_from(
    windir: Option<std::ffi::OsString>,
    system_root: Option<std::ffi::OsString>,
    files: &[&str],
) -> Vec<PathBuf> {
    let mut roots = Vec::with_capacity(3);
    for candidate in [
        windir.filter(|v| !v.is_empty()).map(PathBuf::from),
        system_root.filter(|v| !v.is_empty()).map(PathBuf::from),
        Some(PathBuf::from(r"C:\Windows")),
    ]
    .into_iter()
    .flatten()
    {
        if !roots.iter().any(|existing: &PathBuf| {
            existing
                .to_string_lossy()
                .eq_ignore_ascii_case(&candidate.to_string_lossy())
        }) {
            roots.push(candidate);
        }
    }

    let mut out = Vec::with_capacity(roots.len() * files.len());
    for root in roots {
        let fonts_dir = root.join("Fonts");
        for name in files {
            out.push(fonts_dir.join(name));
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn windows_font_paths(files: &[&str]) -> Vec<PathBuf> {
    windows_font_paths_from(
        std::env::var_os("WINDIR"),
        std::env::var_os("SystemRoot"),
        files,
    )
}

#[cfg(target_os = "windows")]
fn proportional_candidates() -> Vec<PathBuf> {
    windows_font_paths(&["segoeui.ttf", "arial.ttf", "tahoma.ttf"])
}

#[cfg(target_os = "windows")]
fn semibold_candidates() -> Vec<PathBuf> {
    windows_font_paths(&["seguisb.ttf", "segoeuib.ttf", "arialbd.ttf"])
}

#[cfg(target_os = "windows")]
fn monospace_candidates() -> Vec<PathBuf> {
    windows_font_paths(&["consola.ttf", "lucon.ttf"])
}

#[cfg(target_os = "linux")]
fn proportional_candidates() -> Vec<PathBuf> {
    [
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

#[cfg(target_os = "linux")]
fn semibold_candidates() -> Vec<PathBuf> {
    [
        "/usr/share/fonts/truetype/noto/NotoSans-SemiBold.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

#[cfg(target_os = "linux")]
fn monospace_candidates() -> Vec<PathBuf> {
    [
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

#[cfg(target_os = "macos")]
fn proportional_candidates() -> Vec<PathBuf> {
    [
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

#[cfg(target_os = "macos")]
fn semibold_candidates() -> Vec<PathBuf> {
    vec![PathBuf::from(
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
    )]
}

#[cfg(target_os = "macos")]
fn monospace_candidates() -> Vec<PathBuf> {
    vec![PathBuf::from(
        "/System/Library/Fonts/Supplemental/Courier New.ttf",
    )]
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn proportional_candidates() -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn semibold_candidates() -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn monospace_candidates() -> Vec<PathBuf> {
    Vec::new()
}

fn read_first_font(candidates: &[PathBuf]) -> Option<Vec<u8>> {
    for path in candidates {
        if let Ok(bytes) = fs::read(path) {
            if !bytes.is_empty() {
                return Some(bytes);
            }
        }
    }
    None
}

/// The heavier family for headings and buttons, or the normal one if it is not registered.
pub fn semibold(ctx: &egui::Context) -> FontFamily {
    let family = FontFamily::Name(SEMIBOLD.into());
    if ctx.fonts(|f| f.definitions().families.contains_key(&family)) {
        family
    } else {
        FontFamily::Proportional
    }
}

/// Prepend an OS-provided UTF-8/Turkish-complete font to `Proportional` and `Monospace`,
/// preserving `egui`'s built-in fonts as glyph fallbacks.
pub fn configure_fonts(ctx: &egui::Context) -> FontLoadReport {
    let (fonts, report) = font_definitions(
        read_first_font(&proportional_candidates()),
        read_first_font(&semibold_candidates()),
        read_first_font(&monospace_candidates()),
    );
    ctx.set_fonts(fonts);
    report
}

/// Fonts for layout tests: the ones of this system, or on Windows a font as wide as DejaVu Sans,
/// the usual one on Linux. A layout that is only right with narrow letters fails here too.
#[cfg(test)]
pub(crate) fn configure_test_fonts(ctx: &egui::Context, wide: bool) {
    #[cfg(target_os = "windows")]
    if wide {
        let read = |name| read_first_font(&windows_font_paths(&[name]));
        let mono = read_first_font(&monospace_candidates());
        let (fonts, _) = font_definitions(read("verdana.ttf"), read("verdanab.ttf"), mono);
        ctx.set_fonts(fonts);
        return;
    }
    let _ = wide;
    configure_fonts(ctx);
}

fn font_definitions(
    proportional: Option<Vec<u8>>,
    semibold: Option<Vec<u8>>,
    monospace: Option<Vec<u8>>,
) -> (FontDefinitions, FontLoadReport) {
    let mut fonts = FontDefinitions::default();
    let report = FontLoadReport {
        proportional_loaded: proportional.is_some(),
        semibold_loaded: semibold.is_some(),
        monospace_loaded: monospace.is_some(),
    };
    add_first(
        &mut fonts,
        "rpm_sys_sans",
        FontFamily::Proportional,
        proportional,
    );
    add_first(&mut fonts, "rpm_sys_mono", FontFamily::Monospace, monospace);
    // Without a heavier file the headings use the normal one.
    let family = FontFamily::Name(SEMIBOLD.into());
    let normal = fonts.families[&FontFamily::Proportional].clone();
    fonts.families.insert(family.clone(), normal);
    add_first(&mut fonts, "rpm_sys_semibold", family, semibold);
    (fonts, report)
}

fn add_first(fonts: &mut FontDefinitions, name: &str, family: FontFamily, bytes: Option<Vec<u8>>) {
    if let Some(bytes) = bytes {
        fonts
            .font_data
            .insert(name.into(), Arc::new(FontData::from_owned(bytes)));
        fonts
            .families
            .entry(family)
            .or_default()
            .insert(0, name.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headings_work_without_a_heavier_font_and_before_the_fonts_are_set() {
        let draw = |ctx: &egui::Context| {
            let mut out = ctx.run_ui(Default::default(), |ui| {
                let font = egui::FontId::new(26.0, semibold(ui.ctx()));
                ui.label(egui::RichText::new("Şifrele").font(font));
            });
            out.textures_delta.clear();
        };
        let ctx = egui::Context::default();
        draw(&ctx);
        let (fonts, report) = font_definitions(None, None, None);
        assert_eq!(report, FontLoadReport::default());
        ctx.set_fonts(fonts);
        draw(&ctx);
        assert_eq!(semibold(&ctx), FontFamily::Name(SEMIBOLD.into()));
    }
}

#[cfg(all(test, target_os = "windows"))]
mod windows_tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn windows_font_paths_fall_back_across_windir_system_root_and_default() {
        let paths = windows_font_paths_from(
            Some(OsString::from(r"Z:\NonExistent")),
            Some(OsString::from(r"D:\Windows")),
            &["segoeui.ttf"],
        );
        assert_eq!(
            paths,
            vec![
                PathBuf::from(r"Z:\NonExistent\Fonts\segoeui.ttf"),
                PathBuf::from(r"D:\Windows\Fonts\segoeui.ttf"),
                PathBuf::from(r"C:\Windows\Fonts\segoeui.ttf"),
            ]
        );

        let deduped = windows_font_paths_from(
            Some(OsString::from(r"c:\windows")),
            Some(OsString::from(r"C:\Windows")),
            &["arial.ttf"],
        );
        assert_eq!(deduped, vec![PathBuf::from(r"c:\windows\Fonts\arial.ttf")]);

        let empty = windows_font_paths_from(Some(OsString::from("")), None, &["tahoma.ttf"]);
        assert_eq!(empty, vec![PathBuf::from(r"C:\Windows\Fonts\tahoma.ttf")]);
    }
}
