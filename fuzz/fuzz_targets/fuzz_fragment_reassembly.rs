#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let object_id = data[0];
    let total = u16::from_le_bytes([data[1], data[2]]);
    let checksum = [data[3]; 32];
    let mut reassembler = garudanet::fragment::Reassembler::new(object_id, total, checksum);
    for chunk in data[4..].chunks(66) {
        let offset = if chunk.len() >= 2 {
            u16::from_le_bytes([chunk[0], chunk[1]])
        } else {
            0
        };
        let fragment = garudanet::fragment::Fragment {
            object_id,
            offset,
            total,
            // A trailing chunk may be shorter than its two-byte offset.
            bytes: chunk.get(2..).unwrap_or(&[]).to_vec(),
        };
        let _ = reassembler.push(fragment);
    }
    let _ = reassembler.finish();
});
