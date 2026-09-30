//! Cutting a workload log into blocks, the way a sequencer would.

use std::io::Read;

use borsh::BorshSerialize;
use workload::Entry;
use workload::log::{LogReader, TimedEntry};

use crate::InputError;

/// A block closes when an entry arrives in a later time window, or when it
/// reaches `max_entries`. Empty windows produce no block, so heights count
/// non-empty blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRule {
    pub interval_ns: u64,
    pub max_entries: usize,
}

impl Default for BlockRule {
    fn default() -> Self {
        BlockRule {
            interval_ns: 100_000_000,
            max_entries: 10_000,
        }
    }
}

#[derive(BorshSerialize, Clone, Debug, PartialEq, Eq)]
pub struct BlockEntry {
    pub index: u64,
    pub t_ns: u64,
    pub entry: Entry,
}

#[derive(BorshSerialize, Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub height: u64,
    /// Arrival time of the last entry; non-decreasing across heights.
    pub time_ns: u64,
    pub entries: Vec<BlockEntry>,
}

#[derive(Clone, Debug)]
pub struct Batcher {
    rule: BlockRule,
    height: u64,
    window: Option<u64>,
    open: Vec<BlockEntry>,
}

impl Batcher {
    pub fn new(rule: BlockRule) -> Self {
        assert!(rule.interval_ns > 0 && rule.max_entries > 0, "invalid block rule");
        Batcher {
            rule,
            height: 1,
            window: None,
            open: Vec::new(),
        }
    }

    fn closes(&self, t_ns: u64) -> bool {
        self.window
            .is_some_and(|w| t_ns / self.rule.interval_ns != w || self.open.len() >= self.rule.max_entries)
    }

    /// The height an entry arriving at `t_ns` would be placed in.
    pub fn height_for(&self, t_ns: u64) -> u64 {
        self.height + u64::from(self.closes(t_ns))
    }

    /// Adds an entry, returning the block it closed, if any.
    pub fn push(&mut self, e: TimedEntry) -> Option<Block> {
        let closed = if self.closes(e.t_ns) { self.close() } else { None };
        self.window = Some(e.t_ns / self.rule.interval_ns);
        self.open.push(BlockEntry {
            index: e.index,
            t_ns: e.t_ns,
            entry: e.entry,
        });
        closed
    }

    /// Closes the open block because an entry at `t_ns` would not fit in it.
    fn close_for(&mut self, t_ns: u64) -> Option<Block> {
        if self.closes(t_ns) { self.close() } else { None }
    }

    fn close(&mut self) -> Option<Block> {
        if self.open.is_empty() {
            return None;
        }
        let entries = std::mem::take(&mut self.open);
        let block = Block {
            height: self.height,
            time_ns: entries.last().expect("non-empty").t_ns,
            entries,
        };
        self.height += 1;
        self.window = None;
        Some(block)
    }

    pub fn finish(mut self) -> Option<Block> {
        self.close()
    }
}

/// Blocks from a workload log. A decode failure becomes an [`InputError`]
/// at the height the bad entry would have landed in; any block the entry's
/// arrival time closes is emitted first. A bad trailer checksum is reported
/// after the last block.
pub struct LogBlocks<R: Read> {
    reader: Option<LogReader<R>>,
    batcher: Option<Batcher>,
    pending: Option<Result<(u64, Block), InputError>>,
    done: bool,
}

impl<R: Read> LogBlocks<R> {
    pub fn new(reader: LogReader<R>, rule: BlockRule) -> Self {
        LogBlocks {
            reader: Some(reader),
            batcher: Some(Batcher::new(rule)),
            pending: None,
            done: false,
        }
    }
}

impl<R: Read> Iterator for LogBlocks<R> {
    type Item = Result<(u64, Block), InputError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(p) = self.pending.take() {
            return Some(p);
        }
        if self.done {
            return None;
        }
        let reader = self.reader.as_mut().expect("present until done");
        let batcher = self.batcher.as_mut().expect("present until done");
        loop {
            match reader.next_entry() {
                Some(Ok(e)) => {
                    if let Some(b) = batcher.push(e) {
                        return Some(Ok((b.height, b)));
                    }
                }
                Some(Err(err)) => {
                    self.done = true;
                    let closed = err.t_ns.and_then(|t| batcher.close_for(t));
                    let height = closed.as_ref().map_or(batcher.height, |b| b.height + 1);
                    let error = Err(InputError {
                        height,
                        detail: err.to_string(),
                    });
                    return match closed {
                        Some(b) => {
                            self.pending = Some(error);
                            Some(Ok((b.height, b)))
                        }
                        None => Some(error),
                    };
                }
                None => {
                    self.done = true;
                    let batcher = self.batcher.take().expect("present");
                    let height = batcher.height;
                    let last = batcher.finish();
                    let next_height = last.as_ref().map_or(height, |b| b.height + 1);
                    if let Err(e) = self.reader.take().expect("present").finish() {
                        self.pending = Some(Err(InputError {
                            height: next_height,
                            detail: e.to_string(),
                        }));
                    }
                    return match last {
                        Some(b) => Some(Ok((b.height, b))),
                        None => self.pending.take(),
                    };
                }
            }
        }
    }
}
