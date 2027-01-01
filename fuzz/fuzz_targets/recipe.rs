#![no_main]

use kog::kpack;
use libfuzzer_sys::fuzz_target;

// A recipe is decoded with a fixed dictionary. Any input must decode or fail cleanly.
fuzz_target!(|data: &[u8]| {
    let _ = kpack::decode(data, b"0123456789abcdef");
});
