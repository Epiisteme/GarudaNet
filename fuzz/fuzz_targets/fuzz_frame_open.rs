#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 12 {
        return;
    }
    let key = [0xAB; 16];
    let direction = data[0] & 1;
    let _ = garudanet::frame::open_frame(data, direction, &key);
});
