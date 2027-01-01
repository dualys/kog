#![no_main]

use kog::container::Container;
use libfuzzer_sys::fuzz_target;

// Any byte string must be rejected or accepted without panicking. Accepted containers are also
// verified and read, so the payload, outboard and seal paths run too. No key is given, so
// encrypted payloads stop at MissingKey.
fuzz_target!(|data: &[u8]| {
    if let Ok(container) = Container::open(data) {
        let _ = container.verify();
        for section in container.sections() {
            let _ = section.contents(None);
            let _ = section.is_intact();
        }
    }
});
