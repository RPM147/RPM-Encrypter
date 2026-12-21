//! Pre-flight source scanning, Vault v5 size/RS overhead math, and container fit estimation.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use rpm_core::constants::{DEFAULT_CHUNK_SIZE, HIDDEN_MINI_HEADER_WIRE_SIZE};
use rpm_core::rs::{RS_BLOCK_DATA_CAP, RS_BLOCK_WIRE_SIZE};

use crate::state::{
    ContainerSizeError, ContainerSizePreset, SplitSizeError, SplitSizePreset, CONTAINER_MAX_MIB,
    CONTAINER_MIB,
};

pub const MAX_SCAN_ENTRIES: u64 = 250_000;
pub const MAX_EXCLUDED_SCAN_ENTRIES: u64 = 50_000;
pub const RS_HEADER_BYTES: u64 = 48;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceSizeSummary {
    pub excluded_files: u64,
    pub excluded_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub raw_bytes: u64,
    pub skipped_symlinks: u64,
    pub unreadable_entries: u64,
    pub truncated: bool,
}

impl SourceSizeSummary {
    pub fn total_entries(&self) -> u64 {
        self.file_count.saturating_add(self.dir_count)
    }
}

struct Scan<'a> {
    summary: SourceSizeSummary,
    filter: rpm_storage::PathFilterBuilder,
    cancel: &'a AtomicBool,
    visited: u64,
    excluded_visited: u64,
}
impl Scan<'_> {
    // The packager never enters excluded directories. Count their contents
    // best-effort without consuming the included scan's budget or diagnostics.
    fn count_excluded(
        &mut self,
        path: &std::path::Path,
        meta: &fs::Metadata,
        depth: usize,
    ) -> Option<()> {
        if meta.is_file() {
            self.summary.excluded_files += 1;
            self.summary.excluded_bytes = self.summary.excluded_bytes.saturating_add(meta.len());
        } else if meta.is_dir()
            && self.excluded_visited < MAX_EXCLUDED_SCAN_ENTRIES
            && depth < rpm_storage::UnpackLimits::default().max_path_depth
            && rpm_storage::is_real_directory(path)
        {
            let Ok(entries) = fs::read_dir(path) else {
                return Some(());
            };
            for entry in entries {
                if self.cancel.load(Ordering::Relaxed) {
                    return None;
                }
                if self.excluded_visited >= MAX_EXCLUDED_SCAN_ENTRIES {
                    break;
                }
                self.excluded_visited += 1;
                let Ok(entry) = entry else {
                    continue;
                };
                let child = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&child) {
                    self.count_excluded(&child, &meta, depth + 1)?;
                }
            }
        }
        Some(())
    }

    fn visit(
        &mut self,
        root: &std::path::Path,
        path: &std::path::Path,
        depth: usize,
    ) -> Option<()> {
        if self.cancel.load(Ordering::Relaxed) {
            return None;
        }
        if depth > rpm_storage::UnpackLimits::default().max_path_depth {
            return Some(());
        }
        let meta = fs::symlink_metadata(path);
        if self
            .filter
            .excludes(root, path, meta.as_ref().is_ok_and(fs::Metadata::is_dir))
        {
            if self.excluded_visited >= MAX_EXCLUDED_SCAN_ENTRIES {
                return Some(());
            }
            self.excluded_visited += 1;
            if let Ok(meta) = meta {
                return self.count_excluded(path, &meta, depth);
            }
            return Some(());
        }
        if self.visited >= MAX_SCAN_ENTRIES {
            self.summary.truncated = true;
            return Some(());
        }
        self.visited += 1;
        let Ok(meta) = meta else {
            self.summary.unreadable_entries += 1;
            return Some(());
        };
        if meta.file_type().is_symlink() || (meta.is_dir() && !rpm_storage::is_real_directory(path))
        {
            self.summary.skipped_symlinks += 1;
            return Some(());
        }
        if meta.is_file() {
            self.summary.file_count += 1;
            self.summary.raw_bytes = self.summary.raw_bytes.saturating_add(meta.len());
        } else if meta.is_dir() {
            self.summary.dir_count += 1;
            if depth == rpm_storage::UnpackLimits::default().max_path_depth {
                return Some(());
            }
            if self.filter.load_directory(root, path).is_err() {
                self.summary.unreadable_entries += 1;
                self.summary.truncated = true;
                return Some(());
            }
            let Ok(entries) = fs::read_dir(path) else {
                self.summary.unreadable_entries += 1;
                return Some(());
            };
            for entry in entries {
                if self.cancel.load(Ordering::Relaxed) {
                    return None;
                }
                match entry {
                    Ok(entry) => self.visit(root, &entry.path(), depth + 1)?,
                    Err(_) => {
                        if self.visited >= MAX_SCAN_ENTRIES {
                            self.summary.truncated = true;
                            break;
                        }
                        self.visited += 1;
                        self.summary.unreadable_entries += 1;
                    }
                }
                if self.summary.truncated {
                    break;
                }
            }
        }
        Some(())
    }
}

pub fn scan_sources_sync(paths: &[PathBuf], cancel: &AtomicBool) -> Option<SourceSizeSummary> {
    scan_sources_sync_with_filter(paths, &rpm_storage::PathFilterConfig::none(), cancel)
}
pub fn scan_sources_sync_with_filter(
    paths: &[PathBuf],
    filter: &rpm_storage::PathFilterConfig,
    cancel: &AtomicBool,
) -> Option<SourceSizeSummary> {
    let Ok(filter) = rpm_storage::PathFilterBuilder::new(filter) else {
        return Some(SourceSizeSummary {
            truncated: true,
            unreadable_entries: 1,
            ..Default::default()
        });
    };
    let mut scan = Scan {
        summary: Default::default(),
        filter,
        cancel,
        visited: 0,
        excluded_visited: 0,
    };
    for path in paths {
        scan.visit(path, path, 1)?;
        if scan.summary.truncated {
            break;
        }
    }
    Some(scan.summary)
}

/// Exact Reed-Solomon envelope size in bytes for an inner Vault v5 byte stream of `inner_bytes`.
pub fn rs_wire_size(inner_bytes: u64) -> u64 {
    let blocks = inner_bytes.max(1).div_ceil(RS_BLOCK_DATA_CAP as u64);
    RS_HEADER_BYTES.saturating_add(blocks.saturating_mul(RS_BLOCK_WIRE_SIZE as u64))
}

fn estimate_compartment_bytes(summary: &SourceSizeSummary, include_outer_header: bool) -> u64 {
    let tar_bytes = summary
        .raw_bytes
        .saturating_add(summary.file_count.saturating_mul(1024))
        .saturating_add(summary.dir_count.saturating_mul(512))
        .saturating_add(1024);
    let meta_base: u64 = if include_outer_header { 4096 } else { 2048 };
    let meta_bytes = meta_base.saturating_add(summary.file_count.saturating_mul(96));
    let chunks = tar_bytes.max(1).div_ceil(u64::from(DEFAULT_CHUNK_SIZE));
    let chunk_overhead = chunks.saturating_mul(20);
    meta_bytes
        .saturating_add(tar_bytes)
        .saturating_add(chunk_overhead)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContainerFitStatus {
    NoContainer,
    InvalidContainer(ContainerSizeError),
    Fits {
        used_bytes: u64,
        container_bytes: u64,
        free_bytes: u64,
    },
    CompressionDependent {
        required_uncompressed: u64,
        container_bytes: u64,
        suggested_mib: u64,
    },
    ExceedsContainer {
        required_bytes: u64,
        container_bytes: u64,
        suggested_mib: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SplitEstimateStatus {
    Off,
    Invalid(SplitSizeError),
    TooManyParts {
        part_bytes: u64,
        estimated_parts: u64,
    },
    Parts {
        part_bytes: u64,
        estimated_parts: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptPreflightEstimate {
    pub outer: SourceSizeSummary,
    pub hidden: SourceSizeSummary,
    pub outer_estimated_bytes: u64,
    pub hidden_estimated_bytes: u64,
    pub total_inner_required_bytes: u64,
    pub estimated_disk_bytes: u64,
    pub rs_overhead_bytes: u64,
    pub fit: ContainerFitStatus,
    pub split: SplitEstimateStatus,
}

#[allow(clippy::too_many_arguments)]
pub fn estimate_encrypt_preflight(
    outer: &SourceSizeSummary,
    hidden: &SourceSizeSummary,
    enable_hidden: bool,
    compress: bool,
    hidden_compress: bool,
    reed_solomon: bool,
    container_preset: ContainerSizePreset,
    container_custom_mb: &str,
) -> EncryptPreflightEstimate {
    estimate_encrypt_preflight_with_split(
        outer,
        hidden,
        enable_hidden,
        compress,
        hidden_compress,
        reed_solomon,
        container_preset,
        container_custom_mb,
        SplitSizePreset::None,
        "",
    )
}

#[allow(clippy::too_many_arguments)]
pub fn estimate_encrypt_preflight_with_split(
    outer: &SourceSizeSummary,
    hidden: &SourceSizeSummary,
    enable_hidden: bool,
    compress: bool,
    hidden_compress: bool,
    reed_solomon: bool,
    container_preset: ContainerSizePreset,
    container_custom_mb: &str,
    split_preset: SplitSizePreset,
    split_custom_mb: &str,
) -> EncryptPreflightEstimate {
    let outer_estimated_bytes = estimate_compartment_bytes(outer, true);
    let hidden_estimated_bytes = if enable_hidden {
        estimate_compartment_bytes(hidden, false)
    } else {
        0
    };
    let mut total_inner_required_bytes = outer_estimated_bytes;
    if enable_hidden {
        total_inner_required_bytes = total_inner_required_bytes
            .saturating_add(hidden_estimated_bytes)
            .saturating_add(HIDDEN_MINI_HEADER_WIRE_SIZE as u64);
    }

    let resolved_container = match container_preset.resolve_bytes(container_custom_mb) {
        Ok(Some(bytes)) => Ok(Some(bytes)),
        Ok(None) if enable_hidden => Err(ContainerSizeError::RequiredForHidden),
        Ok(None) => Ok(None),
        Err(err) => Err(err),
    };

    let (inner_base, fit) = match resolved_container {
        Err(err) => (
            total_inner_required_bytes,
            ContainerFitStatus::InvalidContainer(err),
        ),
        Ok(None) => (total_inner_required_bytes, ContainerFitStatus::NoContainer),
        Ok(Some(container_bytes)) => {
            let any_compressed = compress || (enable_hidden && hidden_compress);
            if total_inner_required_bytes <= container_bytes {
                (
                    container_bytes,
                    ContainerFitStatus::Fits {
                        used_bytes: total_inner_required_bytes,
                        container_bytes,
                        free_bytes: container_bytes - total_inner_required_bytes,
                    },
                )
            } else {
                let mut suggested_mib = total_inner_required_bytes
                    .div_ceil(CONTAINER_MIB)
                    .clamp(1, CONTAINER_MAX_MIB);
                let near_full = total_inner_required_bytes.saturating_mul(20)
                    >= suggested_mib
                        .saturating_mul(CONTAINER_MIB)
                        .saturating_mul(19);
                if (enable_hidden || near_full) && suggested_mib < CONTAINER_MAX_MIB {
                    suggested_mib += 1;
                }
                let status = if any_compressed {
                    ContainerFitStatus::CompressionDependent {
                        required_uncompressed: total_inner_required_bytes,
                        container_bytes,
                        suggested_mib,
                    }
                } else {
                    ContainerFitStatus::ExceedsContainer {
                        required_bytes: total_inner_required_bytes,
                        container_bytes,
                        suggested_mib,
                    }
                };
                (container_bytes, status)
            }
        }
    };

    let estimated_disk_bytes = if reed_solomon {
        rs_wire_size(inner_base)
    } else {
        inner_base
    };
    let rs_overhead_bytes = if reed_solomon {
        estimated_disk_bytes.saturating_sub(inner_base)
    } else {
        0
    };

    let split = match split_preset.resolve_bytes(split_custom_mb) {
        Ok(None) => SplitEstimateStatus::Off,
        Ok(Some(part_bytes)) => {
            let estimated_parts = estimated_disk_bytes.max(1).div_ceil(part_bytes);
            if estimated_parts > rpm_storage::MAX_SPLIT_PARTS as u64 {
                SplitEstimateStatus::TooManyParts {
                    part_bytes,
                    estimated_parts,
                }
            } else {
                SplitEstimateStatus::Parts {
                    part_bytes,
                    estimated_parts,
                }
            }
        }
        Err(err) => SplitEstimateStatus::Invalid(err),
    };

    EncryptPreflightEstimate {
        outer: outer.clone(),
        hidden: hidden.clone(),
        outer_estimated_bytes,
        hidden_estimated_bytes,
        total_inner_required_bytes,
        estimated_disk_bytes,
        rs_overhead_bytes,
        fit,
        split,
    }
}

#[test]
fn excluded_budget_and_depth_limits_do_not_truncate_other_branches() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let target = root.join("target");
    let deep = root.join("deep");
    for dir in [&target, &deep] {
        fs::create_dir(dir).unwrap();
        fs::write(dir.join("a"), b"x").unwrap();
        fs::write(dir.join("b"), b"x").unwrap();
    }
    let sibling = root.join("included");
    let next = root.join("next");
    fs::write(&sibling, b"123").unwrap();
    fs::write(&next, b"45").unwrap();
    let mut scan = Scan {
        summary: Default::default(),
        filter: rpm_storage::PathFilterBuilder::new(&rpm_storage::PathFilterConfig {
            use_dev_preset: true,
            ..Default::default()
        })
        .unwrap(),
        cancel: &AtomicBool::new(false),
        visited: 0,
        // Exercise the boundary without creating 50,000 files.
        excluded_visited: MAX_EXCLUDED_SCAN_ENTRIES - 2,
    };
    scan.visit(root, &target, 2).unwrap();
    assert_eq!(scan.excluded_visited, MAX_EXCLUDED_SCAN_ENTRIES);
    assert_eq!(scan.visited, 0);
    assert_eq!(scan.summary.excluded_files, 1);
    scan.visit(
        root,
        &deep,
        rpm_storage::UnpackLimits::default().max_path_depth,
    )
    .unwrap();
    scan.visit(root, &sibling, 2).unwrap();
    scan.visit(&next, &next, 1).unwrap();
    assert!(!scan.summary.truncated);
    assert_eq!((scan.summary.file_count, scan.summary.raw_bytes), (2, 5));
}

#[cfg(any(unix, windows))]
#[test]
fn excluded_links_do_not_raise_scan_warnings() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let excluded = root.join("node_modules");
    fs::create_dir(&excluded).unwrap();
    fs::write(root.join("included"), b"data").unwrap();
    for name in ["one", "two"] {
        let link = excluded.join(name);
        #[cfg(unix)]
        std::os::unix::fs::symlink("../included", link).unwrap();
        #[cfg(windows)]
        if let Err(err) = std::os::windows::fs::symlink_file(root.join("included"), link) {
            if err.raw_os_error() == Some(1314) {
                return; // Windows without symlink privileges
            }
            panic!("{err}");
        }
    }
    let filter = rpm_storage::PathFilterConfig {
        use_dev_preset: true,
        ..Default::default()
    };
    let summary =
        scan_sources_sync_with_filter(&[root.to_owned()], &filter, &AtomicBool::new(false))
            .unwrap();
    assert_eq!(summary.skipped_symlinks, 0);
    assert_eq!(summary.unreadable_entries, 0);
    assert_eq!(summary.excluded_files, 0);
    assert_eq!(summary.file_count, 1);
}

#[test]
fn filtered_scan_counts_excluded_files_and_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir(root.join("target")).unwrap();
    fs::write(root.join("target/x"), b"1234").unwrap();
    fs::write(root.join("a.log"), b"123").unwrap();
    fs::write(root.join(".rpmignore"), b"*.log").unwrap();
    let f = rpm_storage::PathFilterConfig {
        use_dev_preset: true,
        ..Default::default()
    };
    let s = scan_sources_sync_with_filter(&[root.to_owned()], &f, &AtomicBool::new(false)).unwrap();
    assert_eq!(
        (
            s.file_count,
            s.raw_bytes,
            s.excluded_files,
            s.excluded_bytes
        ),
        (1, 5, 2, 7)
    );
}
