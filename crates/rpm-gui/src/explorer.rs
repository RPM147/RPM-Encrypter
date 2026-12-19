//! Pure Vault Explorer model: file category classification, filters, and folder tree aggregation.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use rpm_core::FileManifestEntry;
use rpm_storage::DEFAULT_PREVIEW_MAX_BYTES;
use zeroize::{Zeroize, Zeroizing};

use crate::i18n::Strings;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ManifestViewMode {
    #[default]
    Tree,
    Flat,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FileCategory {
    Text,
    Image,
    Archive,
    Media,
    Other,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum FileCategoryFilter {
    #[default]
    All,
    Text,
    Image,
    Archive,
    Media,
    Other,
}

impl FileCategoryFilter {
    pub const ALL: [Self; 6] = [
        Self::All,
        Self::Text,
        Self::Image,
        Self::Archive,
        Self::Media,
        Self::Other,
    ];

    pub fn localized_label(self, s: &'static Strings) -> &'static str {
        match self {
            Self::All => s.cat_all,
            Self::Text => s.cat_text,
            Self::Image => s.cat_image,
            Self::Archive => s.cat_archive,
            Self::Media => s.cat_media,
            Self::Other => s.cat_other,
        }
    }

    pub fn matches(self, cat: FileCategory) -> bool {
        match self {
            Self::All => true,
            Self::Text => cat == FileCategory::Text,
            Self::Image => cat == FileCategory::Image,
            Self::Archive => cat == FileCategory::Archive,
            Self::Media => cat == FileCategory::Media,
            Self::Other => cat == FileCategory::Other,
        }
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum SizeFilter {
    #[default]
    All,
    PreviewableOnly,
    Under1MiB,
    From1To16MiB,
    Over16MiB,
}

impl SizeFilter {
    pub const ALL: [Self; 5] = [
        Self::All,
        Self::PreviewableOnly,
        Self::Under1MiB,
        Self::From1To16MiB,
        Self::Over16MiB,
    ];

    pub fn localized_label(self, s: &'static Strings) -> &'static str {
        match self {
            Self::All => s.size_all,
            Self::PreviewableOnly => s.size_previewable,
            Self::Under1MiB => s.size_under_1m,
            Self::From1To16MiB => s.size_1_to_16m,
            Self::Over16MiB => s.size_over_16m,
        }
    }

    pub fn matches(self, bytes: u64) -> bool {
        const ONE_MIB: u64 = 1024 * 1024;
        const SIXTEEN_MIB: u64 = 16 * ONE_MIB;
        match self {
            Self::All => true,
            Self::PreviewableOnly => bytes <= DEFAULT_PREVIEW_MAX_BYTES as u64,
            Self::Under1MiB => bytes < ONE_MIB,
            Self::From1To16MiB => (ONE_MIB..=SIXTEEN_MIB).contains(&bytes),
            Self::Over16MiB => bytes > SIXTEEN_MIB,
        }
    }
}

pub fn classify_file_category(path: &str) -> FileCategory {
    let Some(ext) = Path::new(path).extension().and_then(|e| e.to_str()) else {
        return FileCategory::Other;
    };
    if [
        "txt", "md", "json", "toml", "yaml", "yml", "xml", "csv", "log", "rs", "py", "js", "ts",
        "tsx", "jsx", "c", "h", "cpp", "hpp", "java", "go", "html", "css", "sql", "sh", "ps1",
        "bat", "ini", "cfg", "conf", "env",
    ]
    .iter()
    .any(|s| ext.eq_ignore_ascii_case(s))
    {
        return FileCategory::Text;
    }
    if [
        "png", "jpg", "jpeg", "webp", "gif", "bmp", "svg", "ico", "tif", "tiff",
    ]
    .iter()
    .any(|s| ext.eq_ignore_ascii_case(s))
    {
        return FileCategory::Image;
    }
    if ["zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar", "vault"]
        .iter()
        .any(|s| ext.eq_ignore_ascii_case(s))
    {
        return FileCategory::Archive;
    }
    if [
        "mp3", "wav", "flac", "ogg", "m4a", "mp4", "mkv", "mov", "avi", "webm", "pdf",
    ]
    .iter()
    .any(|s| ext.eq_ignore_ascii_case(s))
    {
        return FileCategory::Media;
    }
    FileCategory::Other
}

pub fn category_badge(cat: FileCategory) -> &'static str {
    match cat {
        FileCategory::Text => "[TXT]",
        FileCategory::Image => "[IMG]",
        FileCategory::Archive => "[ARC]",
        FileCategory::Media => "[MED]",
        FileCategory::Other => "[BIN]",
    }
}

pub fn file_basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())
        .unwrap_or(path)
}

/// Normalize text for case-insensitive Unicode/Turkish filtering (`İ`/`ı` -> `i`, strips combining
/// dot above `U+0307`, and normalizes `\` -> `/`).
pub fn fold_case_for_filter(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push('/'),
            'İ' | 'ı' => out.push('i'),
            '\u{0307}' => {}
            other => {
                for lc in other.to_lowercase() {
                    if lc != '\u{0307}' {
                        out.push(lc);
                    }
                }
            }
        }
    }
    out
}

pub fn matches_filters(
    entry: &FileManifestEntry,
    query_folded: &str,
    category: FileCategoryFilter,
    size: SizeFilter,
) -> bool {
    if !query_folded.is_empty() {
        let norm = fold_case_for_filter(&entry.path);
        let q = fold_case_for_filter(query_folded);
        if !norm.contains(&q) {
            return false;
        }
    }
    if !category.matches(classify_file_category(&entry.path)) {
        return false;
    }
    size.matches(entry.size)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FolderSelectionState {
    None,
    Partial,
    All,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestTreeNode {
    pub name: String,
    pub full_path: String,
    pub dirs: BTreeMap<String, ManifestTreeNode>,
    pub files: Vec<usize>,
    pub total_files: usize,
    pub total_bytes: u64,
}

impl ManifestTreeNode {
    fn sort_and_aggregate(&mut self, manifest: &[FileManifestEntry]) {
        self.files.sort_by(|&a, &b| {
            let pa = &manifest[a].path;
            let pb = &manifest[b].path;
            let ba = fold_case_for_filter(file_basename(pa));
            let bb = fold_case_for_filter(file_basename(pb));
            ba.cmp(&bb).then_with(|| pa.cmp(pb))
        });

        let mut total_files = self.files.len();
        let mut total_bytes: u64 = self
            .files
            .iter()
            .map(|&idx| manifest[idx].size)
            .fold(0u64, u64::saturating_add);

        for child in self.dirs.values_mut() {
            child.sort_and_aggregate(manifest);
            total_files = total_files.saturating_add(child.total_files);
            total_bytes = total_bytes.saturating_add(child.total_bytes);
        }

        self.total_files = total_files;
        self.total_bytes = total_bytes;
    }
}

pub fn build_manifest_tree(manifest: &[FileManifestEntry], indices: &[usize]) -> ManifestTreeNode {
    let mut root = ManifestTreeNode::default();
    for &idx in indices {
        let Some(entry) = manifest.get(idx) else {
            continue;
        };
        let segments: Vec<&str> = entry
            .path
            .split(['/', '\\'])
            .filter(|s| !s.is_empty())
            .collect();
        if segments.is_empty() {
            continue;
        }
        let mut node = &mut root;
        for &dir_seg in &segments[..segments.len() - 1] {
            let next_path = if node.full_path.is_empty() {
                dir_seg.to_owned()
            } else {
                format!("{}/{dir_seg}", node.full_path)
            };
            node = node
                .dirs
                .entry(dir_seg.to_owned())
                .or_insert_with(|| ManifestTreeNode {
                    name: dir_seg.to_owned(),
                    full_path: next_path,
                    ..Default::default()
                });
        }
        node.files.push(idx);
    }
    root.sort_and_aggregate(manifest);
    root
}

fn count_selected_in_subtree(
    node: &ManifestTreeNode,
    manifest: &[FileManifestEntry],
    selected: &HashSet<String>,
) -> (usize, usize) {
    let mut sel_count = 0usize;
    let mut tot_count = 0usize;
    for &idx in &node.files {
        if let Some(entry) = manifest.get(idx) {
            tot_count += 1;
            if selected.contains(&entry.path) {
                sel_count += 1;
            }
        }
    }
    for child in node.dirs.values() {
        let (cs, ct) = count_selected_in_subtree(child, manifest, selected);
        sel_count += cs;
        tot_count += ct;
    }
    (sel_count, tot_count)
}

pub fn folder_selection_state(
    node: &ManifestTreeNode,
    manifest: &[FileManifestEntry],
    selected: &HashSet<String>,
) -> FolderSelectionState {
    let (sel_count, tot_count) = count_selected_in_subtree(node, manifest, selected);
    if sel_count == 0 || tot_count == 0 {
        FolderSelectionState::None
    } else if sel_count == tot_count {
        FolderSelectionState::All
    } else {
        FolderSelectionState::Partial
    }
}

pub fn set_folder_selection(
    node: &ManifestTreeNode,
    manifest: &[FileManifestEntry],
    selected: &mut HashSet<String>,
    select: bool,
) {
    for &idx in &node.files {
        if let Some(entry) = manifest.get(idx) {
            if select {
                selected.insert(entry.path.clone());
            } else {
                selected.remove(&entry.path);
            }
        }
    }
    for child in node.dirs.values() {
        set_folder_selection(child, manifest, selected, select);
    }
}

// Stable indices avoid copying full paths into the tree. Each folder refers to
// a prefix of one manifest entry, even when that file is currently filtered out.

struct EntryKey {
    folded: Zeroizing<String>,
    basename: Zeroizing<String>,
    category: FileCategory,
    parent: usize,
    shown: bool,
}

#[derive(Default)]
struct Folder {
    path_entry: usize,
    end: usize,
    parent: usize,
    children: Vec<usize>,
    files: Vec<usize>,
    count: usize,
    selected: usize,
    bytes: u64,
    expanded: [bool; 2],
}

#[derive(Clone, Copy, Zeroize)]
pub(crate) struct Row {
    pub index: usize,
    pub depth: usize,
    pub folder: bool,
}

#[derive(Default)]
pub(crate) struct ExplorerCache {
    keys: Vec<EntryKey>,
    dirs: Vec<Folder>,
    pub indices: Vec<usize>,
    pub rows: Vec<Row>,
    pub selected_bytes: u64,
    selection_len: usize,
    query: Zeroizing<String>,
    filters: Option<(FileCategoryFilter, SizeFilter)>,
    mode: Option<ManifestViewMode>,
    filtered: bool,
    pub selection_dirty: bool,
    rows_dirty: bool,
}

impl Drop for ExplorerCache {
    fn drop(&mut self) {
        self.indices.zeroize();
        self.rows.zeroize();
        self.selected_bytes.zeroize();
        self.selection_len.zeroize();
        for dir in &mut self.dirs {
            dir.children.zeroize();
            dir.files.zeroize();
            dir.count.zeroize();
            dir.selected.zeroize();
            dir.bytes.zeroize();
            dir.parent.zeroize();
            dir.end.zeroize();
            dir.path_entry.zeroize();
            dir.expanded.zeroize();
        }
        for key in &mut self.keys {
            key.shown.zeroize();
            key.parent.zeroize();
            key.category = FileCategory::Other;
        }
    }
}

impl ExplorerCache {
    pub fn new(manifest: &[FileManifestEntry], open: bool) -> Self {
        let mut cache = Self::default();
        cache.dirs.push(Folder::default());
        cache.keys.reserve_exact(manifest.len());
        let mut lookup = BTreeMap::new();
        for (i, e) in manifest.iter().enumerate() {
            let mut parent = 0;
            let mut parts = e
                .path
                .split(['/', '\\'])
                .filter(|s| !s.is_empty())
                .peekable();
            while let Some(name) = parts.next() {
                if parts.peek().is_none() {
                    break;
                }
                parent = *lookup.entry((parent, name)).or_insert_with(|| {
                    let idx = cache.dirs.len();
                    let end = name.as_ptr() as usize - e.path.as_ptr() as usize + name.len();
                    cache.dirs.push(Folder {
                        parent,
                        path_entry: i,
                        end,
                        expanded: [open, true],
                        ..Default::default()
                    });
                    idx
                });
            }
            cache.dirs[parent].files.push(i);
            cache.keys.push(EntryKey {
                folded: Zeroizing::new(fold_case_for_filter(&e.path)),
                basename: Zeroizing::new(fold_case_for_filter(file_basename(&e.path))),
                category: classify_file_category(&e.path),
                parent,
                shown: false,
            });
        }
        for ((parent, _), idx) in lookup {
            cache.dirs[parent].children.push(idx);
        }
        for dir in &mut cache.dirs {
            dir.files.sort_unstable_by(|&a, &b| {
                cache.keys[a]
                    .basename
                    .cmp(&cache.keys[b].basename)
                    .then_with(|| manifest[a].path.cmp(&manifest[b].path))
                    .then(a.cmp(&b))
            });
        }
        cache
    }
    pub fn expand_all(&mut self, open: bool) {
        for dir in &mut self.dirs {
            dir.expanded[0] = open;
        }
        self.rows_dirty = true;
    }
    pub fn toggle(&mut self, i: usize) {
        let open = &mut self.dirs[i].expanded[self.filtered as usize];
        *open = !*open;
        self.rows_dirty = true;
    }
    pub fn category(&self, i: usize) -> FileCategory {
        self.keys[i].category
    }
    pub fn folder<'a>(
        &self,
        i: usize,
        manifest: &'a [FileManifestEntry],
    ) -> (&'a str, usize, usize, u64, bool) {
        let d = &self.dirs[i];
        (
            &manifest[d.path_entry].path[..d.end],
            d.count,
            d.selected,
            d.bytes,
            d.expanded[self.filtered as usize],
        )
    }
    pub fn select(
        &mut self,
        i: usize,
        manifest: &[FileManifestEntry],
        selected: &mut HashSet<String>,
        check: bool,
    ) {
        let mut stack = vec![i];
        while let Some(id) = stack.pop() {
            let dir = &self.dirs[id];
            stack.extend_from_slice(&dir.children);
            for &idx in &dir.files {
                if self.keys[idx].shown {
                    let path = &manifest[idx].path;
                    if check {
                        selected.insert(path.clone());
                    } else if let Some(mut old) = selected.take(path) {
                        old.zeroize();
                    }
                }
            }
        }
        self.selection_dirty = true;
    }
    pub fn refresh(
        &mut self,
        manifest: &[FileManifestEntry],
        selected: &HashSet<String>,
        query: &str,
        filters: (FileCategoryFilter, SizeFilter),
        mode: ManifestViewMode,
    ) {
        if self.keys.len() != manifest.len() || self.dirs.is_empty() {
            *self = Self::new(manifest, manifest.len() <= 200);
        }
        let query = query.trim();
        if self.filters != Some(filters) || self.query.as_str() != query {
            self.query = Zeroizing::new(query.to_owned());
            self.filters = Some(filters);
            self.filtered = !query.is_empty() || filters != Default::default();
            let folded = Zeroizing::new(fold_case_for_filter(query));
            self.indices.zeroize();
            for (i, k) in self.keys.iter_mut().enumerate() {
                k.shown = filters.0.matches(k.category)
                    && filters.1.matches(manifest[i].size)
                    && (folded.is_empty() || k.folded.contains(folded.as_str()));
                if k.shown {
                    self.indices.push(i);
                }
            }
            self.rows_dirty = true;
            self.selection_dirty = true;
        }
        if self.selection_dirty || selected.len() != self.selection_len {
            self.selection_len = selected.len();
            self.selected_bytes = 0;
            for d in &mut self.dirs {
                d.count = 0;
                d.selected = 0;
                d.bytes = 0;
            }
            for (k, e) in self.keys.iter().zip(manifest) {
                let checked = selected.contains(&e.path);
                if checked {
                    self.selected_bytes = self.selected_bytes.saturating_add(e.size);
                }
                if k.shown {
                    let d = &mut self.dirs[k.parent];
                    d.count += 1;
                    d.selected += usize::from(checked);
                    d.bytes = d.bytes.saturating_add(e.size);
                }
            }
            for i in (1..self.dirs.len()).rev() {
                let (before, after) = self.dirs.split_at_mut(i);
                let d = &after[0];
                let parent = &mut before[d.parent];
                parent.count += d.count;
                parent.selected += d.selected;
                parent.bytes = parent.bytes.saturating_add(d.bytes);
            }
            self.selection_dirty = false;
        }
        if !self.rows_dirty && self.mode == Some(mode) {
            return;
        }
        self.mode = Some(mode);
        self.rows_dirty = false;
        self.rows.zeroize();
        if mode == ManifestViewMode::Flat {
            self.rows.extend(self.indices.iter().map(|&index| Row {
                index,
                depth: 0,
                folder: false,
            }));
            return;
        }
        if self.dirs.is_empty() || self.indices.is_empty() {
            return;
        }
        // Explicit stack keeps hostile deeply nested metadata off the call stack.
        let mut stack = vec![Row {
            index: 0,
            depth: 0,
            folder: true,
        }];
        while let Some(row) = stack.pop() {
            if !row.folder {
                self.rows.push(row);
                continue;
            }
            let dir = &self.dirs[row.index];
            if dir.count == 0 {
                continue;
            }
            let mut depth = row.depth;
            if row.index != 0 {
                self.rows.push(row);
                if !dir.expanded[self.filtered as usize] {
                    continue;
                }
                depth += 1;
            }
            stack.extend(
                dir.files
                    .iter()
                    .rev()
                    .filter(|&&i| self.keys[i].shown)
                    .map(|&index| Row {
                        index,
                        depth,
                        folder: false,
                    }),
            );
            stack.extend(dir.children.iter().rev().map(|&index| Row {
                index,
                depth,
                folder: true,
            }));
        }
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    #[test]
    fn select_all_filtered_handles_fresh_and_reset_empty_trees() {
        let mut inspect = crate::state::InspectFields::default();
        assert_eq!(inspect.view_mode, ManifestViewMode::Tree);
        inspect.select_all_filtered();
        assert!(inspect.selected_paths.is_empty());
        assert!(inspect.explorer.rows.is_empty());

        inspect.set_manifest(
            "sample.vault".into(),
            vec![FileManifestEntry {
                path: "docs/file".into(),
                size: 42,
                modified_unix: 0,
            }],
        );
        inspect.select_all_filtered();
        assert!(inspect.selected_paths.contains("docs/file"));
        inspect.refresh_explorer();
        assert_eq!(inspect.explorer.selected_bytes, 42);

        inspect.reset_manifest();
        inspect.select_all_filtered();
        assert!(inspect.selected_paths.is_empty());
        assert!(inspect.explorer.rows.is_empty());
        assert!(inspect.explorer.indices.is_empty());
        assert_eq!(inspect.explorer.selected_bytes, 0);
    }

    #[test]
    fn filtered_tree_selection_expansion_and_sort_are_consistent() {
        let manifest: Vec<_> = ["docs/İz.TXT", "docs/A.txt", "docs/sub/a.png", "other.bin"]
            .iter()
            .enumerate()
            .map(|(i, path)| FileManifestEntry {
                path: path.to_string(),
                size: 1 << i,
                modified_unix: 0,
            })
            .collect();
        let mut cache = ExplorerCache::new(&manifest, false);
        let mut selected = HashSet::new();
        let tree = ManifestViewMode::Tree;
        cache.refresh(&manifest, &selected, "", Default::default(), tree);
        assert_eq!(cache.rows.len(), 2);
        let docs = cache.rows[0].index;
        cache.toggle(docs);
        cache.refresh(&manifest, &selected, "", Default::default(), tree);
        assert_eq!(cache.rows.len(), 5);
        assert_eq!(cache.rows[2].index, 1);
        let filters = (FileCategoryFilter::Text, SizeFilter::All);
        cache.refresh(&manifest, &selected, "iz", filters, tree);
        assert_eq!(cache.indices, [0]);
        cache.select(docs, &manifest, &mut selected, true);
        cache.refresh(&manifest, &selected, "", Default::default(), tree);
        assert_eq!(cache.folder(docs, &manifest), ("docs", 3, 1, 7, true));
        assert_eq!(cache.selected_bytes, 1);
        cache.expand_all(true);
        cache.refresh(&manifest, &selected, "", Default::default(), tree);
        assert_eq!(cache.rows.len(), 6);
        cache.refresh(&manifest, &selected, "", filters, ManifestViewMode::Flat);
        assert_eq!(cache.indices, [0, 1]);
        assert_eq!(cache.rows.len(), 2);
        cache.select(docs, &manifest, &mut selected, false);
        cache.refresh(&manifest, &selected, "", filters, ManifestViewMode::Flat);
        assert_eq!(cache.selected_bytes, 0);
    }
}
