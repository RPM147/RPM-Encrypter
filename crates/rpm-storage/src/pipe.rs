//! Bounded in-memory byte pipe connecting tar packaging/unpacking directly to
//! v5 Chunked AEAD streaming without ever touching plaintext temp files on disk.

use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex};
use zeroize::Zeroizing;

pub const PIPE_MAX_CHUNK_BYTES: usize = 64 * 1024;

struct Ring {
    bytes: Zeroizing<Vec<u8>>,
    head: usize,
    len: usize,
    closed: bool,
    reader_waiting: bool,
    writer_waiting: bool,
}
struct Pipe {
    state: Mutex<Ring>,
    readable: Condvar,
    writable: Condvar,
    rendezvous: bool,
}

pub struct PipeWriter(Arc<Pipe>);
pub struct PipeReader(Arc<Pipe>);

pub fn bounded_pipe(capacity: usize) -> (PipeWriter, PipeReader) {
    let pipe = Arc::new(Pipe {
        state: Mutex::new(Ring {
            bytes: Zeroizing::new(vec![
                0;
                capacity
                    .max(1)
                    .checked_mul(PIPE_MAX_CHUNK_BYTES)
                    .expect("pipe capacity overflow")
            ]),
            head: 0,
            len: 0,
            closed: false,
            reader_waiting: false,
            writer_waiting: false,
        }),
        readable: Condvar::new(),
        writable: Condvar::new(),
        rendezvous: capacity == 0,
    });
    (PipeWriter(pipe.clone()), PipeReader(pipe))
}

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(PIPE_MAX_CHUNK_BYTES);
        let pipe = &self.0;
        let mut ring = pipe.state.lock().unwrap_or_else(|e| e.into_inner());
        // A write is accepted as one complete chunk, even across wrap-around.
        while !ring.closed
            && (ring.bytes.len() - ring.len < n
                || (pipe.rendezvous && (!ring.reader_waiting || ring.len != 0)))
        {
            ring.writer_waiting = true;
            ring = pipe.writable.wait(ring).unwrap_or_else(|e| e.into_inner());
            ring.writer_waiting = false;
        }
        if ring.closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader dropped"));
        }
        let tail = (ring.head + ring.len) % ring.bytes.len();
        let first = n.min(ring.bytes.len() - tail);
        ring.bytes[tail..tail + first].copy_from_slice(&buf[..first]);
        ring.bytes[..n - first].copy_from_slice(&buf[first..n]);
        ring.len += n;
        if ring.reader_waiting {
            pipe.readable.notify_one();
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Read for PipeReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let pipe = &self.0;
        let mut ring = pipe.state.lock().unwrap_or_else(|e| e.into_inner());
        while ring.len == 0 && !ring.closed {
            ring.reader_waiting = true;
            if pipe.rendezvous && ring.writer_waiting {
                pipe.writable.notify_one();
            }
            ring = pipe.readable.wait(ring).unwrap_or_else(|e| e.into_inner());
            ring.reader_waiting = false;
        }
        let n = out.len().min(ring.len);
        let first = n.min(ring.bytes.len() - ring.head);
        out[..first].copy_from_slice(&ring.bytes[ring.head..ring.head + first]);
        out[first..n].copy_from_slice(&ring.bytes[..n - first]);
        ring.head = (ring.head + n) % ring.bytes.len();
        ring.len -= n;
        if ring.writer_waiting {
            pipe.writable.notify_one();
        }
        Ok(n)
    }
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed = true;
        self.0.writable.notify_one();
    }
}
impl Drop for PipeWriter {
    fn drop(&mut self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed = true;
        self.0.readable.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ring_wrap_short_reads_eof_and_disconnect() {
        for capacity in [0, 1, 3] {
            let (tx, mut rx) = bounded_pipe(capacity);
            let data: Vec<_> = (0..5 * PIPE_MAX_CHUNK_BYTES)
                .map(|i| (i % 251) as u8)
                .collect();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let mut writer = tx;
                    for part in data.chunks(19001) {
                        writer.write_all(part).unwrap();
                    }
                });
                for part in data.chunks(3001) {
                    let mut buf = [0; 3001];
                    rx.read_exact(&mut buf[..part.len()]).unwrap();
                    assert_eq!(&buf[..part.len()], part);
                }
                assert_eq!(rx.read(&mut [0]).unwrap(), 0);
            });
            let (mut tx, rx) = bounded_pipe(capacity);
            drop(rx);
            assert_eq!(
                tx.write(&[1]).unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
        }
    }
}
