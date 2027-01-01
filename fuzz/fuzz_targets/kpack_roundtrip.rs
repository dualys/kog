#![no_main]

use kog::kpack;
use libfuzzer_sys::fuzz_target;

// Encoding then decoding must return the input exactly.
fuzz_target!(|data: &[u8]| {
    let recipe = kpack::encode(data);
    assert_eq!(kpack::decode(&recipe, &[]).expect("own recipe decodes"), data);
});
