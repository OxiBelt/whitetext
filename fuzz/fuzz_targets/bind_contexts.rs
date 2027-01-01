#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| whitetext_fuzz::bind_contexts(data));
