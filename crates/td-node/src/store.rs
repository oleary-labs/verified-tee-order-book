//! Where sealed snapshots live: untrusted storage, keyed by height.
//!
//! Integrity comes from the snapshot format and the state-root check, not
//! from the store, so a store may lose, truncate, corrupt or roll back
//! files. Recovery tries the newest snapshot first and falls back to older
//! ones (see `Replica::recover`).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use faults::{FaultyWriter, Injector};
use types::Height;

pub trait SnapshotStore {
    fn put(&mut self, height: Height, bytes: &[u8]) -> io::Result<()>;
    /// Stored heights, newest first.
    fn heights(&self) -> io::Result<Vec<Height>>;
    fn get(&self, height: Height) -> io::Result<Vec<u8>>;
    /// Deletes all but the newest `keep` snapshots.
    fn prune(&mut self, keep: usize) -> io::Result<()>;
}

/// An in-memory store, for simulation.
#[derive(Clone, Debug, Default)]
pub struct MemStore(pub BTreeMap<Height, Vec<u8>>);

impl SnapshotStore for MemStore {
    fn put(&mut self, height: Height, bytes: &[u8]) -> io::Result<()> {
        self.0.insert(height, bytes.to_vec());
        Ok(())
    }

    fn heights(&self) -> io::Result<Vec<Height>> {
        Ok(self.0.keys().rev().copied().collect())
    }

    fn get(&self, height: Height) -> io::Result<Vec<u8>> {
        self.0
            .get(&height)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no snapshot"))
    }

    fn prune(&mut self, keep: usize) -> io::Result<()> {
        while self.0.len() > keep {
            self.0.pop_first();
        }
        Ok(())
    }
}

/// One file per snapshot in a directory. A snapshot is written to a
/// temporary file, synced, then renamed into place, so a crash mid-write
/// never leaves a partial file under a snapshot's name.
///
/// Fault points: `snapshot.write` (each 64 KiB write), `snapshot.sync`
/// (before the fsync) and `snapshot.rename` (before the rename).
pub struct FileStore {
    dir: PathBuf,
    faults: Arc<Injector>,
}

const WRITE_CHUNK: usize = 64 << 10;

impl FileStore {
    pub fn open(dir: &Path, faults: Arc<Injector>) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        Ok(FileStore {
            dir: dir.to_owned(),
            faults,
        })
    }

    pub fn path(&self, height: Height) -> PathBuf {
        self.dir.join(format!("{height:020}.snap"))
    }
}

impl SnapshotStore for FileStore {
    fn put(&mut self, height: Height, bytes: &[u8]) -> io::Result<()> {
        let tmp = self.dir.join(format!("{height:020}.tmp"));
        let file = OpenOptions::new().create(true).truncate(true).write(true).open(&tmp)?;
        let mut w = FaultyWriter::new(file, &self.faults, "snapshot.write");
        for chunk in bytes.chunks(WRITE_CHUNK) {
            w.write_all(chunk)?;
        }
        self.faults.crash_point("snapshot.sync");
        w.into_inner().sync_all()?;
        self.faults.crash_point("snapshot.rename");
        fs::rename(&tmp, self.path(height))?;
        // Make the rename durable.
        File::open(&self.dir)?.sync_all()
    }

    fn heights(&self) -> io::Result<Vec<Height>> {
        let mut out: Vec<Height> = Vec::new();
        for e in fs::read_dir(&self.dir)? {
            let name = e?.file_name();
            let name = name.to_string_lossy();
            if let Some(h) = name.strip_suffix(".snap").and_then(|n| n.parse().ok()) {
                out.push(h);
            }
        }
        out.sort_unstable_by(|a, b| b.cmp(a));
        Ok(out)
    }

    fn get(&self, height: Height) -> io::Result<Vec<u8>> {
        fs::read(self.path(height))
    }

    fn prune(&mut self, keep: usize) -> io::Result<()> {
        for h in self.heights()?.into_iter().skip(keep) {
            fs::remove_file(self.path(h))?;
        }
        Ok(())
    }
}
