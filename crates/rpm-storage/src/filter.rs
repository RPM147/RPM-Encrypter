//! Source exclusions and archive selectors. Paths use '/', backslashes in
//! ignore rules escape literals. In explicit exclusions on Windows they
//! separate folders, as in any path typed there. Last match wins (preset, outer to inner
//! .rpmignore, then explicit exclusions). Excluded directories are pruned.
#![forbid(unsafe_code)]

use crate::{
    wiper::{is_link_or_junction, long_fs_path, open_regular_nofollow_readonly, OpenRegularError},
    StorageError,
};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc, Mutex,
    },
};

pub const MAX_RPMIGNORE_BYTES: usize = 256 * 1024;
pub const MAX_RPMIGNORE_RULES: usize = 4096;
pub const DEV_OS_EXCLUDE_PRESET: &[&str] = &[
    "target/",
    "node_modules/",
    ".git/",
    "__pycache__/",
    ".venv/",
    "dist/",
    "build/",
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "*.tmp",
    "*.swp",
    "~*",
];

/// Explicit exclusions that matched nothing, filled in by the scan that uses a
/// [`PathFilterConfig`]. Clones share one list, so the caller can read it after the operation.
/// It is a result, not a setting, and never affects comparisons.
#[derive(Clone, Debug, Default)]
pub struct UnmatchedExcludes(Arc<Mutex<Option<Vec<String>>>>);
impl PartialEq for UnmatchedExcludes {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for UnmatchedExcludes {}
impl UnmatchedExcludes {
    /// Outer and hidden sources are scanned separately. One match in either is enough.
    pub(crate) fn record(&self, filter: &FrozenPathFilter) {
        let mut unused = filter.unused_excludes();
        if let Ok(mut list) = self.0.lock() {
            if let Some(earlier) = list.take() {
                unused.retain(|pattern| earlier.contains(pattern));
            }
            *list = Some(unused);
        }
    }
    /// Read and reset the list.
    pub fn take(&self) -> Vec<String> {
        self.0
            .lock()
            .ok()
            .and_then(|mut list| list.take())
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathFilterConfig {
    pub exclude_patterns: Vec<String>,
    pub use_dev_preset: bool,
    pub respect_rpmignore: bool,
    pub unmatched: UnmatchedExcludes,
}
impl PathFilterConfig {
    pub fn none() -> Self {
        Self {
            exclude_patterns: vec![],
            use_dev_preset: false,
            respect_rpmignore: false,
            unmatched: UnmatchedExcludes::default(),
        }
    }
}
impl Default for PathFilterConfig {
    fn default() -> Self {
        Self {
            respect_rpmignore: true,
            ..Self::none()
        }
    }
}

#[derive(Debug)]
enum Atom {
    Star,
    Any,
    Literal(char),
    Class(bool, Vec<(char, char)>),
}
impl Atom {
    fn accepts(&self, c: char) -> bool {
        match self {
            Self::Any => true,
            Self::Literal(l) => c == *l,
            Self::Class(negative, ranges) => {
                ranges.iter().any(|&(a, b)| a <= c && c <= b) != *negative
            }
            Self::Star => false,
        }
    }
}

fn compile_segment(raw: &str) -> Vec<Atom> {
    let mut chars = raw.chars().peekable();
    let mut atoms = Vec::new();
    let mut no_close = false;
    while let Some(ch) = chars.next() {
        let atom = match ch {
            '*' if matches!(atoms.last(), Some(Atom::Star)) => continue,
            '*' => Atom::Star,
            '?' => Atom::Any,
            '\\' => Atom::Literal(chars.next().unwrap_or('\\')),
            '[' if !no_close => {
                let mut probe = chars.clone();
                let negative = probe.next_if(|c| matches!(c, '!' | '^')).is_some();
                let mut ranges = Vec::new();
                let mut closed = false;
                while let Some(mut a) = probe.next() {
                    if a == ']' && !ranges.is_empty() {
                        closed = true;
                        break;
                    }
                    if a == '\\' {
                        a = probe.next().unwrap_or('\\');
                    }
                    let mut b = a;
                    if probe.peek() == Some(&'-')
                        && !matches!(probe.clone().nth(1), None | Some(']'))
                    {
                        probe.next();
                        b = probe.next().unwrap();
                        if b == '\\' {
                            b = probe.next().unwrap_or('\\');
                        }
                    }
                    ranges.push((a, b));
                }
                if closed {
                    chars = probe;
                    Atom::Class(negative, ranges)
                } else {
                    no_close = true;
                    Atom::Literal('[')
                }
            }
            c => Atom::Literal(c),
        };
        atoms.push(atom);
    }
    atoms
}

// Match both levels (segments and Unicode scalars) with a single star
// checkpoint. Strip mandatory suffixes first. No recursive branching or
// input-sized DP table; linear in input for a fixed compiled pattern.
fn wildcard<T, I: DoubleEndedIterator + Clone>(
    mut pat: &[T],
    mut input: I,
    star: impl Fn(&T) -> bool,
    accepts: impl Fn(&T, I::Item) -> bool,
) -> bool {
    while let Some((last, rest)) = pat.split_last() {
        if star(last) {
            break;
        }
        if !input.next_back().is_some_and(|v| accepts(last, v)) {
            return false;
        }
        pat = rest;
    }
    if pat.is_empty() {
        return input.next().is_none();
    }
    let mut checkpoint = None;
    loop {
        if pat.is_empty() {
            return true;
        } // the final star absorbs the rest
        if star(&pat[0]) {
            pat = &pat[1..];
            checkpoint = Some((pat, input.clone()));
        } else if input.next().is_some_and(|v| accepts(&pat[0], v)) {
            pat = &pat[1..];
        } else if let Some((after, cursor)) = &mut checkpoint {
            if cursor.next().is_none() {
                return false;
            }
            pat = after;
            input = cursor.clone();
        } else {
            return false;
        }
    }
}

#[derive(Debug)]
struct Glob {
    rooted: bool,
    segments: Vec<Option<Vec<Atom>>>,
}
impl Glob {
    fn new(raw: &str, anchor: bool) -> Self {
        let mut segments: Vec<_> = raw
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .map(|s| (s != "**").then(|| compile_segment(s)))
            .collect();
        // A trailing /** selects descendants, leaving the directory itself
        // traversable so a later negation can re-include a child.
        if matches!(segments.last(), Some(None)) && segments.iter().any(Option::is_some) {
            segments.insert(segments.len() - 1, Some(vec![Atom::Star]));
        }
        Self {
            rooted: anchor || raw.contains('/'),
            segments,
        }
    }
    fn matches(&self, path: &str) -> bool {
        let path = if self.rooted {
            path
        } else {
            path.rsplit('/').next().unwrap_or_default()
        };
        wildcard(
            &self.segments,
            path.split('/'),
            Option::is_none,
            |seg, part| {
                seg.as_ref().is_some_and(|atoms| {
                    wildcard(
                        atoms,
                        part.chars(),
                        |a| matches!(a, Atom::Star),
                        Atom::accepts,
                    )
                })
            },
        )
    }
}

/// Literal selectors include descendants. Unanchored basename globs match at
/// any depth. A leading / or ./ anchors them at the root. A trailing slash
/// selects matching directories and their subtrees.
#[derive(Debug, Default)]
pub struct ArchiveSelector {
    // Inspection can supply hundreds of thousands of literal file names.
    literals: HashSet<String>,
    globs: Vec<(Glob, bool)>,
}
impl ArchiveSelector {
    pub fn new(raw: &str) -> Self {
        let mut selector = Self::default();
        selector.insert(raw, true);
        selector
    }
    /// A checked manifest row is always literal, even for names like [draft].txt.
    pub fn literal_paths(paths: &[String]) -> Result<Self, StorageError> {
        Self::build(paths, false)
    }
    pub fn patterns(paths: &[String]) -> Result<Self, StorageError> {
        Self::build(paths, true)
    }
    fn build(paths: &[String], patterns: bool) -> Result<Self, StorageError> {
        let mut selector = Self::default();
        for path in paths {
            selector.insert(path, patterns);
        }
        if selector.literals.is_empty() && selector.globs.is_empty() {
            return Err(StorageError::InvalidPath(
                "no valid archive paths selected for extraction".into(),
            ));
        }
        Ok(selector)
    }
    fn insert(&mut self, raw: &str, patterns: bool) {
        // Names may start or end with spaces. Trimming would select a different file.
        let anchor =
            raw.starts_with(['/', '\\']) || raw.starts_with("./") || raw.starts_with(".\\");
        let path = crate::packager::normalize_archive_selector(raw);
        if path.is_empty() {
            return;
        }
        if patterns && path.contains(['*', '?', '[']) {
            self.globs
                .push((Glob::new(&path, anchor), raw.ends_with(['/', '\\'])));
        } else {
            self.literals.insert(path);
        }
    }
    pub fn matches(&self, entry: &str) -> bool {
        self.matches_entry(
            &crate::packager::normalize_archive_selector(entry),
            entry.ends_with(['/', '\\']),
        )
    }
    pub(crate) fn matches_entry(&self, path: &str, is_dir: bool) -> bool {
        if !self.literals.is_empty()
            && (self.literals.contains(path)
                || path
                    .match_indices('/')
                    .any(|(i, _)| self.literals.contains(&path[..i])))
        {
            return true;
        }
        self.globs.iter().any(|(glob, directory)| {
            if !directory {
                return glob.matches(path);
            }
            (is_dir && glob.matches(path))
                || path
                    .match_indices('/')
                    .any(|(i, _)| glob.matches(&path[..i]))
        })
    }
}

#[derive(Debug)]
struct Rule {
    glob: Glob,
    directory: bool,
    include: bool,
    raw: String,
    matched: AtomicBool,
}
fn parse(raw: &str, from_file: bool) -> Option<Rule> {
    let typed = raw.trim();
    let separators;
    let raw = if cfg!(windows) && !from_file {
        separators = raw.replace('\\', "/");
        separators.as_str()
    } else {
        raw
    };
    let raw = raw.trim_start();
    let trimmed = raw.trim_end();
    // An odd run of backslashes quotes the first trailing whitespace character.
    let raw = if from_file
        && trimmed.len() < raw.len()
        && trimmed.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1
    {
        let end = trimmed.len() + raw[trimmed.len()..].chars().next()?.len_utf8();
        &raw[..end]
    } else {
        trimmed
    };
    if raw.is_empty() || (from_file && raw.starts_with('#')) {
        return None;
    }
    let include = raw.starts_with('!');
    let raw = raw.strip_prefix('!').unwrap_or(raw);
    let directory = raw.ends_with('/');
    let anchor = raw.starts_with('/');
    let raw = raw.trim_matches('/');
    if raw.is_empty() {
        return None;
    }
    Some(Rule {
        glob: Glob::new(raw, anchor),
        directory,
        include,
        raw: typed.to_owned(),
        matched: AtomicBool::new(false),
    })
}
fn decision(rules: &[Rule], path: &str, is_dir: bool) -> Option<bool> {
    rules
        .iter()
        .rev()
        .find(|r| (!r.directory || is_dir) && r.glob.matches(path))
        .map(|r| !r.include)
}

/// A backslash is an ordinary character in Unix file names.
fn with_slashes(path: &Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) {
        text.replace('\\', "/")
    } else {
        text.into_owned()
    }
}

/// Like [`decision`], and remembers every rule that matched, even if a later one decided.
fn explicit_decision(rules: &[Rule], path: &str, is_dir: bool) -> Option<bool> {
    let mut result = None;
    for rule in rules.iter().rev() {
        if result.is_some() && rule.matched.load(Relaxed) {
            continue;
        }
        if (!rule.directory || is_dir) && rule.glob.matches(path) {
            rule.matched.store(true, Relaxed);
            result = result.or(Some(!rule.include));
        }
    }
    result
}

#[derive(Debug, Default)]
pub struct FrozenPathFilter {
    preset: Vec<Rule>,
    explicit: Vec<Rule>,
    // Separate trees even when explicit sources overlap.
    trees: HashMap<PathBuf, HashMap<PathBuf, Vec<Rule>>>,
}
impl FrozenPathFilter {
    /// Exclusions given by the user that matched no scanned path. Files below an excluded
    /// folder are never scanned.
    pub fn unused_excludes(&self) -> Vec<String> {
        self.explicit
            .iter()
            .filter(|rule| !rule.include && !rule.matched.load(Relaxed))
            .map(|rule| rule.raw.clone())
            .collect()
    }
    pub fn excludes(&self, root: &Path, path: &Path, is_dir: bool) -> bool {
        self.excludes_as(root, path, path, is_dir)
    }

    /// Within each scope, consult the vault spelling only if the current one has no answer.
    pub(crate) fn excludes_as(&self, root: &Path, path: &Path, old: &Path, is_dir: bool) -> bool {
        if self.trees.is_empty() && self.explicit.is_empty() && self.preset.is_empty() {
            return false;
        }
        if path == root {
            return false;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            return false;
        };
        let normalized = with_slashes(rel);
        let old = (!std::ptr::eq(path, old) && path != old).then_some(old);
        let previous = old
            .and_then(|p| p.strip_prefix(root).ok())
            .map(with_slashes);
        if let Some(v) = explicit_decision(&self.explicit, &normalized, is_dir)
            .or_else(|| explicit_decision(&self.explicit, previous.as_deref()?, is_dir))
        {
            return v;
        }
        if let Some(tree) = self.trees.get(root) {
            let mut old_parent = old;
            for parent in path.ancestors().skip(1).take_while(|p| p.starts_with(root)) {
                old_parent = old_parent.and_then(Path::parent);
                if let Some(rules) = tree.get(parent) {
                    let local = path.strip_prefix(parent).unwrap();
                    let fallback = || {
                        let other = old?.strip_prefix(old_parent?).ok()?;
                        if other == local {
                            return None;
                        }
                        decision(rules, &with_slashes(other), is_dir)
                    };
                    if let Some(v) = decision(rules, &with_slashes(local), is_dir).or_else(fallback)
                    {
                        return v;
                    }
                }
            }
        }
        decision(&self.preset, &normalized, is_dir)
            .or_else(|| decision(&self.preset, previous.as_deref()?, is_dir))
            .unwrap_or(false)
    }
}

/// Pass one only. Load each directory on entry, after checking for links
/// and pruning excluded parents. Freezing removes the filesystem loader.
pub struct PathFilterBuilder {
    filter: FrozenPathFilter,
    respect: bool,
    remaining: usize,
}
fn rules<'a>(
    lines: impl Iterator<Item = &'a str>,
    from_file: bool,
    remaining: &mut usize,
) -> Result<Vec<Rule>, StorageError> {
    lines
        .filter_map(|s| parse(s, from_file))
        .map(|rule| {
            *remaining = remaining.checked_sub(1).ok_or_else(|| {
                StorageError::LimitExceeded(format!(
                    ".rpmignore / exclusion rules exceed {MAX_RPMIGNORE_RULES}"
                ))
            })?;
            Ok(rule)
        })
        .collect()
}
impl PathFilterBuilder {
    pub fn new(config: &PathFilterConfig) -> Result<Self, StorageError> {
        let mut remaining = MAX_RPMIGNORE_RULES;
        let preset = if config.use_dev_preset {
            rules(DEV_OS_EXCLUDE_PRESET.iter().copied(), false, &mut remaining)?
        } else {
            vec![]
        };
        let explicit = rules(
            config.exclude_patterns.iter().map(String::as_str),
            false,
            &mut remaining,
        )?;
        Ok(Self {
            filter: FrozenPathFilter {
                preset,
                explicit,
                ..Default::default()
            },
            respect: config.respect_rpmignore,
            remaining,
        })
    }
    pub(crate) fn has_rules(&self) -> bool {
        self.remaining != MAX_RPMIGNORE_RULES
    }
    pub fn freeze(self) -> FrozenPathFilter {
        self.filter
    }
    pub fn excludes(&self, root: &Path, path: &Path, is_dir: bool) -> bool {
        self.filter.excludes(root, path, is_dir)
    }
    pub fn load_directory(&mut self, root: &Path, dir: &Path) -> Result<(), StorageError> {
        if !self.respect {
            return Ok(());
        }
        if !dir.strip_prefix(root).is_ok_and(|rel| {
            rel.components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        }) {
            return Err(StorageError::InvalidPath(
                "ignore scope outside source root".into(),
            ));
        }
        let path = dir.join(".rpmignore");
        let error = |e: io::Error| {
            StorageError::Io(io::Error::new(
                e.kind(),
                format!("cannot read {}: {e}", path.display()),
            ))
        };
        let meta = match fs::symlink_metadata(long_fs_path(&path)) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(error(e)),
        };
        if !meta.is_file() || is_link_or_junction(&path, &meta).map_err(error)? {
            return Ok(());
        }
        let (file, meta) = match open_regular_nofollow_readonly(&path) {
            Ok(pair) => pair,
            Err(OpenRegularError::Symlink) => return Ok(()),
            Err(OpenRegularError::Io(e)) => return Err(error(e)),
        };
        if !meta.is_file() {
            return Ok(());
        }
        let mut bytes = Vec::new();
        file.take(MAX_RPMIGNORE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(error)?;
        if bytes.len() > MAX_RPMIGNORE_BYTES {
            return Err(StorageError::LimitExceeded(format!(
                "{} exceeds {MAX_RPMIGNORE_BYTES} bytes",
                path.display()
            )));
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| StorageError::InvalidInput(format!("{} is not UTF-8", path.display())))?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let parsed = rules(text.lines(), true, &mut self.remaining)?;
        if !parsed.is_empty() {
            self.filter
                .trees
                .entry(root.to_owned())
                .or_default()
                .insert(dir.to_owned(), parsed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn selectors_and_path_syntax() {
        for (sel, path, expected) in [
            ("dir", "dir", true),
            ("dir", "dir/file", true),
            ("dir", "dir2/file", false),
            ("file.txt", "x/file.txt", false),
            ("*.pdf", "./dir/a.pdf", true),
            ("docs/*.md", "docs/nested/a.md", false),
            ("docs/**/*.md", "docs/a.md", true),
            (r"./docs\**\*.md", r"\docs\deep\x\a.md", true),
            ("docs/**/*.md", "other/docs/x.md", false),
            ("a?c", "a\u{1f600}c", true),
            ("a?c", "a/c", false),
            ("[abc][a-z][!0-9][^0-9]", "bz_x", true),
            ("[!0-9]", "4", false),
            ("a*b*c", "abbc", true),
            ("a*b*c", "ac", false),
            ("x*/", "a/xyz/f", true),
            ("x*/", "a/xyz", false),
            ("foo/**", "foo/x/y", true),
            ("a/**/b/**/c", "a/x/b/c", true),
        ] {
            assert_eq!(
                ArchiveSelector::new(sel).matches(path),
                expected,
                "{sel} {path}"
            );
        }
        let rows = ArchiveSelector::literal_paths(&["[draft].txt".into()]).unwrap();
        assert!(rows.matches("[draft].txt"));
        assert!(!rows.matches("d.txt"));
        assert!(Glob::new(r"literal\*", false).matches("literal*"));
    }

    #[test]
    fn renamed_paths_prefer_current_spelling_within_each_scope() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let sub = root.join("a");
        fs::create_dir(&sub).unwrap();
        fs::write(root.join(".rpmignore"), "*.tmp\n!a/b/outer\nA/B/outer").unwrap();
        fs::write(
            sub.join(".rpmignore"),
            "B/old\n!B/keep.tmp\n!b/current\nB/current",
        )
        .unwrap();
        let mut builder = PathFilterBuilder::new(&PathFilterConfig {
            exclude_patterns: vec!["A/B/explicit".into(), "!a/b/both".into(), "A/B/both".into()],
            use_dev_preset: true,
            ..Default::default()
        })
        .unwrap();
        builder.load_directory(root, root).unwrap();
        builder.load_directory(root, &sub).unwrap();
        let filter = builder.freeze();
        for (name, excluded) in [
            ("explicit", true),
            ("both", false),
            ("keep.tmp", false),
            ("current", false),
            ("outer", false),
            ("old", true),
            ("other.tmp", true),
        ] {
            assert_eq!(
                filter.excludes_as(
                    root,
                    &root.join("a/b").join(name),
                    &root.join("A/B").join(name),
                    false
                ),
                excluded,
                "{name}"
            );
        }
        assert!(filter.excludes_as(root, &sub.join("Target"), &root.join("A/target"), true));
    }

    #[test]
    fn bom_before_first_rule_or_comment() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let sub = root.join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(root.join(".rpmignore"), "*.key").unwrap();
        for (first, path, is_dir, expected) in [
            ("# comment", "# comment", false, false),
            ("secrets/", "secrets", true, true),
            ("*.key", "private.key", false, true),
            ("!keep.key", "keep.key", false, false),
            ("/anchored", "anchored", false, true),
            ("/anchored", "nested/anchored", false, false),
        ] {
            fs::write(sub.join(".rpmignore"), format!("\u{feff}{first}\r\n")).unwrap();
            let mut builder = PathFilterBuilder::new(&Default::default()).unwrap();
            if first.starts_with('!') {
                builder.load_directory(root, root).unwrap();
            }
            builder.load_directory(root, &sub).unwrap();
            assert_eq!(
                builder.excludes(root, &sub.join(path), is_dir),
                expected,
                "{first}"
            );
            if first.starts_with('#') {
                assert!(!builder.has_rules());
            }
        }
    }

    #[test]
    fn trailing_globstar_selects_children_without_pruning_the_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("dir/sub")).unwrap();
        fs::write(
            root.join(".rpmignore"),
            ".rpmignore\ndir/**\n!dir/keep.txt\nfoo/**",
        )
        .unwrap();
        for path in ["dir/keep.txt", "dir/drop.txt", "dir/sub/drop2.txt", "foo"] {
            fs::write(root.join(path), b"x").unwrap();
        }
        let meta = crate::collect_directory_contents_manifest_with_filter(
            root,
            &Default::default(),
            None,
            &mut |_| {},
        )
        .unwrap();
        let paths: Vec<_> = meta.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["dir/keep.txt", "foo"]);
        for (pattern, path, expected) in [
            ("foo/**", "foo", false),
            ("foo/**", "foo/x", true),
            ("foo/**", "foo/x/y", true),
            ("a/**/b/**", "a/b", false),
            ("a/**/b/**", "a/x/b", false),
            ("a/**/b/**", "a/b/c", true),
            ("a/**/b", "a/b", true),
            ("**/foo", "foo", true),
            ("**", "foo", true),
        ] {
            assert_eq!(
                ArchiveSelector::new(pattern).matches(path),
                expected,
                "{pattern} {path}"
            );
        }
    }

    #[test]
    fn basename_globs_honor_explicit_root_anchors() {
        for raw in ["/*.pdf", "./*.pdf", r"\*.pdf", r".\*.pdf", "*.pdf"] {
            let selector = ArchiveSelector::new(raw);
            assert!(selector.matches("a.pdf"));
            assert_eq!(selector.matches("sub/a.pdf"), raw == "*.pdf", "{raw}");
        }
    }

    #[test]
    fn selectors_keep_leading_and_trailing_spaces() {
        for name in [" report.txt", "report.txt ", "dir/ report.txt"] {
            for selector in [
                ArchiveSelector::new(name),
                ArchiveSelector::literal_paths(&[name.to_owned()]).unwrap(),
            ] {
                assert!(selector.matches(name));
                assert!(!selector.matches("report.txt") && !selector.matches("dir/report.txt"));
            }
        }
        assert!(ArchiveSelector::patterns(&["  ".into()]).is_err());
    }

    #[test]
    fn typed_backslashes_separate_folders_on_windows_only() {
        let rule = parse(r"sub\secret.txt", false).unwrap();
        assert_eq!(rule.glob.matches("sub/secret.txt"), cfg!(windows));
        assert_eq!(rule.raw, r"sub\secret.txt");
        let folder = parse(r"\cache\", false).unwrap();
        assert_eq!(folder.directory, cfg!(windows));
        // .rpmignore files mean the same on every platform.
        let file = parse(r"sub\secret.txt", true).unwrap();
        assert!(!file.glob.matches("sub/secret.txt"));
    }

    #[test]
    fn unmatched_exclusions_are_reported_once_across_compartments() {
        let tmp = tempfile::tempdir().unwrap();
        let mut sources = Vec::new();
        for (dir, file) in [("outer", "a.log"), ("inner", "b.tmp")] {
            let dir = tmp.path().join(dir);
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join(file), b"x").unwrap();
            fs::write(dir.join("keep"), b"x").unwrap();
            sources.push(dir);
        }
        let config = PathFilterConfig {
            // "a.*" is overruled by the later "a.log" and still counts as used.
            exclude_patterns: ["a.*", "a.log", "b.tmp", "typo.txt", "!never"]
                .map(String::from)
                .to_vec(),
            ..Default::default()
        };
        for source in &sources {
            let scan = std::slice::from_ref(source);
            crate::collect_manifest_with_filter(scan, false, &config.clone(), None).unwrap();
        }
        assert_eq!(config.unmatched.take(), ["typo.txt"]);
        assert!(config.unmatched.take().is_empty());
    }

    #[test]
    fn escaped_trailing_space_is_literal_in_ignore_rules() {
        let rule = parse("  foo\\   ", true).unwrap();
        assert!(rule.glob.matches("foo "));
        assert!(!rule.glob.matches("foo"));
        assert!(!rule.glob.matches("foo\\"));
        assert!(parse("foo\\\\ ", true).unwrap().glob.matches("foo\\"));
    }

    #[test]
    fn pathological_stars() {
        let p = ArchiveSelector::new(&("a*".repeat(25) + "b"));
        let input = "a".repeat(200);
        let start = Instant::now();
        assert!(!p.matches(&input));
        assert!(start.elapsed() < Duration::from_millis(50));
    }
    #[test]
    fn scoped_rules_prune_freeze_and_never_climb() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("target");
        fs::create_dir_all(root.join("dir")).unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(tmp.path().join(".rpmignore"), "*").unwrap();
        fs::write(
            root.join(".rpmignore"),
            "#ignored\r\n\\#literal\n/anchored\n*.tmp\n!keep.tmp\ndir/\n!dir/private\n.rpmignore\n",
        )
        .unwrap();
        fs::write(root.join("dir/.rpmignore"), [255]).unwrap();
        fs::write(root.join("sub/.rpmignore"), "!ok.tmp\n/subfile\n").unwrap();
        for file in [
            "#ignored",
            "#literal",
            "anchored",
            "sub/anchored",
            "a.tmp",
            "keep.tmp",
            "sub/ok.tmp",
            "sub/subfile",
            "subfile",
            "dir/private",
            "sub/dir",
        ] {
            fs::write(root.join(file), file).unwrap();
        }
        let sources = [root.clone()];
        let config = PathFilterConfig::default();
        let (meta, frozen) =
            crate::collect_manifest_with_filter(&sources, false, &config, None).unwrap();
        let names: Vec<_> = meta.files.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            names,
            [
                "target/#ignored",
                "target/keep.tmp",
                "target/sub/anchored",
                "target/sub/dir",
                "target/sub/ok.tmp",
                "target/subfile"
            ]
        );
        fs::write(root.join(".rpmignore"), "*").unwrap();
        crate::pack_sources_with_filter(&sources, io::sink(), &meta, &frozen, None, |_| {})
            .unwrap();
        assert!(matches!(
            crate::collect_manifest_with_filter(&sources, false, &config, None),
            Err(StorageError::InvalidInput(_))
        ));
        let explicit = PathFilterConfig {
            exclude_patterns: vec!["*".into()],
            ..config
        };
        assert_eq!(
            crate::collect_manifest_with_filter(&[root.join("a.tmp")], false, &explicit, None)
                .unwrap()
                .0
                .file_count,
            1
        );
    }
    #[test]
    fn reject_invalid_or_unbounded_ignore_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let file = root.join(".rpmignore");
        for data in [
            vec![0; MAX_RPMIGNORE_BYTES + 1],
            vec![255],
            b"x\n".repeat(MAX_RPMIGNORE_RULES + 1),
        ] {
            fs::write(&file, data).unwrap();
            assert!(PathFilterBuilder::new(&Default::default())
                .unwrap()
                .load_directory(root, root)
                .is_err());
        }
        fs::write(file, "a\n".repeat(MAX_RPMIGNORE_RULES)).unwrap();
        let mut builder = PathFilterBuilder::new(&Default::default()).unwrap();
        builder.load_directory(root, root).unwrap();
        let sub = root.join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join(".rpmignore"), "another").unwrap();
        assert!(builder.load_directory(root, &sub).is_err());
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn symlink_ignore_is_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(root.join("rules"), [255]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("rules", root.join(".rpmignore")).unwrap();
        #[cfg(windows)]
        if let Err(e) = std::os::windows::fs::symlink_file("rules", root.join(".rpmignore")) {
            if e.raw_os_error() == Some(1314) {
                return;
            }
            panic!("{e}");
        }
        PathFilterBuilder::new(&Default::default())
            .unwrap()
            .load_directory(root, root)
            .unwrap();
    }
}
