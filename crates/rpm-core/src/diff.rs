//! Compare authenticated file manifests in memory, from A to B.
use std::cmp::Ordering;

use crate::{CryptoError, FileManifestEntry, VaultMetadata};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangedEntry {
    pub before: FileManifestEntry,
    pub after: FileManifestEntry,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct VaultDiff {
    pub added: Vec<FileManifestEntry>,
    pub removed: Vec<FileManifestEntry>,
    pub changed: Vec<ChangedEntry>,
    pub unchanged: Vec<FileManifestEntry>,
}

fn index(metadata: &VaultMetadata) -> Result<Vec<&FileManifestEntry>, CryptoError> {
    let mut entries: Vec<_> = metadata.files.iter().collect();
    entries.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    if entries.windows(2).any(|w| w[0].path == w[1].path) {
        // Retain the original first-duplicate diagnostic even for multiple collisions.
        let mut seen = std::collections::HashSet::new();
        for entry in &metadata.files {
            if !seen.insert(&entry.path) {
                return Err(CryptoError::InvalidFormat(format!(
                    "duplicate manifest path: {}",
                    entry.path
                )));
            }
        }
    }
    Ok(entries)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiffOptions {
    pub ignore_mtime: bool,
}

/// Match exact archive paths. Each category is ordered lexicographically by path.
pub fn diff_metadata(a: &VaultMetadata, b: &VaultMetadata) -> Result<VaultDiff, CryptoError> {
    diff_metadata_with_options(a, b, DiffOptions::default())
}

pub fn diff_metadata_with_options(
    a: &VaultMetadata,
    b: &VaultMetadata,
    opts: DiffOptions,
) -> Result<VaultDiff, CryptoError> {
    let mut right = index(b)?.into_iter().peekable();
    let mut diff = VaultDiff::default();
    for before in index(a)? {
        while let Some(&after) = right.peek() {
            match after.path.cmp(&before.path) {
                Ordering::Less => {
                    diff.added.push(after.clone());
                    right.next();
                }
                _ => break,
            }
        }
        match right.next_if(|after| after.path == before.path) {
            None => diff.removed.push(before.clone()),
            Some(after) => {
                let unchanged = if opts.ignore_mtime {
                    before.size == after.size
                } else {
                    before == after
                };
                if unchanged {
                    diff.unchanged.push(after.clone());
                } else {
                    diff.changed.push(ChangedEntry {
                        before: before.clone(),
                        after: after.clone(),
                    });
                }
            }
        }
    }
    diff.added.extend(right.cloned());
    Ok(diff)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_legacy_timestamp_compares_as_zero() {
        let old: VaultMetadata = serde_json::from_value(serde_json::json!({
            "filename": "a", "source_type": "file", "original_size": 1, "file_count": 1,
            "created_at": "", "compressed": false, "files": [{"path":"a", "size":1}]
        }))
        .unwrap();
        let mut new = old.clone();
        new.files[0].modified_unix = 42;
        let diff = diff_metadata(&old, &new).unwrap();
        assert_eq!(diff.changed[0].before.modified_unix, 0);
        assert_eq!(diff.changed[0].after.modified_unix, 42);
        for ignore_mtime in [false, true] {
            let opts = DiffOptions { ignore_mtime };
            let diff = diff_metadata_with_options(&old, &new, opts).unwrap();
            assert_eq!(diff.unchanged.len(), usize::from(ignore_mtime));
            assert_eq!(diff.changed.len(), usize::from(!ignore_mtime));
            let mut resized = new.clone();
            resized.files[0].size += 1;
            assert_eq!(
                diff_metadata_with_options(&old, &resized, opts)
                    .unwrap()
                    .changed
                    .len(),
                1
            );
        }
    }
}
