//! Exercise the tar layer independently of vault staging and authentication.
use rpm_storage::packager::{pack_sources, unpack_vault_stream_selected};
use rpm_storage::pipe::{bounded_pipe, PIPE_MAX_CHUNK_BYTES};
use rpm_storage::{StorageError, UnpackLimits};
use std::fs;
use std::io::{self, Read};

struct ShortReads<R>(R);
impl<R: Read> Read for ShortReads<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(997);
        self.0.read(&mut out[..n])
    }
}

#[test]
fn fragmented_tar_preserves_file_boundaries_and_component_selection() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("tree");
    fs::create_dir_all(root.join("data")).unwrap();
    fs::create_dir_all(root.join("database")).unwrap();
    fs::write(root.join("database/skip"), b"not selected").unwrap();
    let data: Vec<_> = (0..4 * PIPE_MAX_CHUNK_BYTES + 31)
        .map(|i| (i % 251) as u8)
        .collect();
    let sizes = [
        0,
        1,
        PIPE_MAX_CHUNK_BYTES - 1,
        PIPE_MAX_CHUNK_BYTES,
        PIPE_MAX_CHUNK_BYTES + 1,
        data.len(),
    ];
    for size in sizes {
        fs::write(root.join(format!("data/{size}")), &data[..size]).unwrap();
    }
    for compress in [false, true] {
        let dest = tmp.path().join(format!("output-{compress}"));
        let mut tar = vec![];
        pack_sources(
            std::slice::from_ref(&root),
            &mut tar,
            compress,
            None,
            |_| {},
        )
        .unwrap();
        let count = unpack_vault_stream_selected(
            ShortReads(tar.as_slice()),
            &dest,
            compress,
            &["tree/data".into()],
            UnpackLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(count, sizes.len() as u64);
        assert!(!dest.join("tree/database").exists());
        for size in sizes {
            assert_eq!(
                fs::read(dest.join(format!("tree/data/{size}"))).unwrap(),
                data[..size]
            );
        }
    }
}

#[test]
fn short_tar_flush_propagates_disconnected_reader() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("small");
    fs::write(&path, b"test").unwrap();
    let (writer, reader) = bounded_pipe(1);
    drop(reader);
    assert!(matches!(
        pack_sources(&[path], writer, false, None, |_| {}),
        Err(StorageError::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe
    ));
}
