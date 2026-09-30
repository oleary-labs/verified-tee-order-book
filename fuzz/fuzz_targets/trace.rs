//! Arbitrary bytes never panic the trace reader, and diffing a decoded trace
//! against itself finds no divergence.
#![no_main]

use libfuzzer_sys::fuzz_target;
use replay::{Trace, first_divergence};

fuzz_target!(|data: &[u8]| {
    if let Ok(t) = Trace::read_from(data) {
        assert_eq!(first_divergence(&t, &t), None);
    }
});
