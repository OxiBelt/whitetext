#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| whitetext_fuzz::udp_ecn_dscp(data));
