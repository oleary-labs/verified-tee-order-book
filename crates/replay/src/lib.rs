//! Replay runner (implementation plan, chunk 0).
//!
//! A [`Stage`] consumes one input per height and writes its outputs into a
//! hasher. The runner records, for every height, a digest of the input and a
//! digest of the stage's output. Two traces of the same input can then be
//! compared with [`first_divergence`], which reports the first height where
//! they differ.
//!
//! The runner is generic over the input type. Chunk 0 drives it with blocks
//! cut from a workload log ([`blocks`]); later chunks drive it with
//! `FinalizedBlock`s.

pub mod blocks;
pub mod stages;

use std::fmt;
use std::io::{self, Read, Write};

use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest, Sha256};

pub use sha2::Sha256 as Hasher;
pub use workload::log::Hash32;

/// A deterministic state machine under test.
pub trait Stage<I> {
    fn name(&self) -> &'static str;
    /// Processes the input for `height`, writing every output that replicas
    /// must agree on into `out`.
    fn step(&mut self, height: u64, input: &I, out: &mut Sha256);
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeightRecord {
    pub height: u64,
    pub input: Hash32,
    pub output: Hash32,
}

/// Why a replay stopped before consuming all input.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct InputError {
    /// The height the bad input would have been part of.
    pub height: u64,
    pub detail: String,
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "input error at height {}: {}", self.height, self.detail)
    }
}

pub const TRACE_MAGIC: [u8; 8] = *b"VTOBTRCE";
pub const TRACE_FORMAT_VERSION: u16 = 1;

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Trace {
    pub magic: [u8; 8],
    pub format_version: u16,
    pub stage: String,
    /// Identifies the input source, such as a workload header digest.
    pub source: Hash32,
    /// Contiguous heights starting at 1.
    pub records: Vec<HeightRecord>,
    /// Set if the replay stopped on bad input.
    pub error: Option<InputError>,
}

impl Trace {
    pub fn write_to<W: Write>(&self, mut w: W) -> io::Result<()> {
        self.serialize(&mut w)?;
        w.flush()
    }

    pub fn read_from<R: Read>(mut r: R) -> io::Result<Trace> {
        let t = Trace::deserialize_reader(&mut r)?;
        if t.magic != TRACE_MAGIC || t.format_version != TRACE_FORMAT_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a trace file, or an unsupported version",
            ));
        }
        Ok(t)
    }

    pub fn last_height(&self) -> u64 {
        self.records.last().map_or(0, |r| r.height)
    }
}

/// Feeds `inputs` through `stage`, one height at a time. Stops at the first
/// input error, recording it in the trace.
pub fn run<I, S>(stage: &mut S, source: Hash32, inputs: impl IntoIterator<Item = Result<(u64, I), InputError>>) -> Trace
where
    I: BorshSerialize,
    S: Stage<I>,
{
    let mut records = Vec::new();
    let mut error = None;
    let mut buf = Vec::new();
    for item in inputs {
        match item {
            Ok((height, input)) => {
                let expected = records.len() as u64 + 1;
                assert_eq!(height, expected, "inputs must cover contiguous heights starting at 1");
                buf.clear();
                input.serialize(&mut buf).expect("serializing to a Vec cannot fail");
                let input_digest: Hash32 = Sha256::digest(&buf).into();
                let mut out = Sha256::new();
                stage.step(height, &input, &mut out);
                records.push(HeightRecord {
                    height,
                    input: input_digest,
                    output: out.finalize().into(),
                });
            }
            Err(e) => {
                error = Some(e);
                break;
            }
        }
    }
    Trace {
        magic: TRACE_MAGIC,
        format_version: TRACE_FORMAT_VERSION,
        stage: stage.name().to_owned(),
        source,
        records,
        error,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DivergenceKind {
    /// The traces came from different sources (header digests differ).
    Source,
    /// Different input at this height.
    Input,
    /// Same input, different output: the stage is nondeterministic, or the builds differ.
    Output,
    /// The left trace ends before this height.
    MissingLeft,
    /// The right trace ends before this height.
    MissingRight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Divergence {
    pub height: u64,
    pub kind: DivergenceKind,
}

impl fmt::Display for Divergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            DivergenceKind::Source => "traces come from different sources",
            DivergenceKind::Input => "inputs differ",
            DivergenceKind::Output => "same input, outputs differ",
            DivergenceKind::MissingLeft => "left trace ends before this height",
            DivergenceKind::MissingRight => "right trace ends before this height",
        };
        write!(f, "first divergence at height {}: {what}", self.height)
    }
}

/// The first height at which two traces differ, or `None` if they are identical.
pub fn first_divergence(a: &Trace, b: &Trace) -> Option<Divergence> {
    if a.source != b.source {
        return Some(Divergence {
            height: 0,
            kind: DivergenceKind::Source,
        });
    }
    for (ra, rb) in a.records.iter().zip(&b.records) {
        let kind = if ra.input != rb.input {
            DivergenceKind::Input
        } else if ra.output != rb.output {
            DivergenceKind::Output
        } else {
            continue;
        };
        return Some(Divergence {
            height: ra.height,
            kind,
        });
    }
    let (la, lb) = (a.records.len(), b.records.len());
    if la != lb || a.error != b.error {
        // One trace stopped early, or both stopped at the same height for different reasons.
        let height = la.min(lb) as u64 + 1;
        let kind = if la <= lb && (la < lb || a.error.is_some()) {
            DivergenceKind::MissingLeft
        } else {
            DivergenceKind::MissingRight
        };
        return Some(Divergence { height, kind });
    }
    None
}
