//! The commit worker: owns the tree on its own thread and applies change
//! sets in height order, so hashing block h overlaps matching block h+1.
//! The tree is a pure function of the change-set sequence, so pipelining
//! doesn't affect the roots.

use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::time::Instant; // det-allow: timing for reporting only

use types::hash::{Hash32, HashFunction};

use crate::{Change, Tree};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Committed {
    pub height: u64,
    pub root: Hash32,
    pub changes: usize,
    /// Time spent applying this block's changes.
    pub apply_ns: u64,
}

pub struct CommitWorker {
    tx: Option<Sender<(u64, Vec<Change>)>>,
    rx: Receiver<Committed>,
    handle: Option<JoinHandle<()>>,
}

impl CommitWorker {
    pub fn spawn<H: HashFunction + Send + 'static>(mut tree: Tree<H>) -> Self {
        let (tx, in_rx) = mpsc::channel::<(u64, Vec<Change>)>();
        let (out_tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut last = None;
            while let Ok((height, changes)) = in_rx.recv() {
                assert!(
                    last.is_none_or(|l| height > l),
                    "change sets must arrive in height order"
                );
                last = Some(height);
                let t = Instant::now(); // det-allow: timing for reporting only, not part of the root
                let root = tree.apply(&changes);
                let apply_ns = t.elapsed().as_nanos() as u64;
                if out_tx
                    .send(Committed {
                        height,
                        root,
                        changes: changes.len(),
                        apply_ns,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        CommitWorker {
            tx: Some(tx),
            rx,
            handle: Some(handle),
        }
    }

    /// Hands off a block's sorted changes. Doesn't wait for hashing.
    pub fn submit(&self, height: u64, changes: Vec<Change>) {
        self.tx
            .as_ref()
            .expect("worker running")
            .send((height, changes))
            .expect("worker alive");
    }

    /// The next committed root, in height order. Blocks until it's ready.
    pub fn recv(&self) -> Committed {
        self.rx.recv().expect("worker alive")
    }
}

impl Drop for CommitWorker {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
