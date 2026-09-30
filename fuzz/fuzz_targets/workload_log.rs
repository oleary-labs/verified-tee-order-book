//! Arbitrary bytes never panic the streaming reader, and any log the full
//! decoder accepts re-encodes to exactly the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use workload::log::{LogReader, decode_log, encode_log};

fuzz_target!(|data: &[u8]| {
    if let Ok(mut r) = LogReader::open(data) {
        while let Some(item) = r.next_entry() {
            if item.is_err() {
                break;
            }
        }
        let _ = r.finish();
    }
    if let Ok(w) = decode_log(data) {
        assert_eq!(encode_log(&w).0, data);
    }
});
