#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Write;

fuzz_target!(|data: &[u8]| {
    // One directory per process so parallel fuzz workers do not share a file.
    let dir = std::env::temp_dir().join(format!("garudanet-fuzz-journal-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("journal.bin");
    if let Ok(mut file) = std::fs::File::create(&path) {
        let _ = file.write_all(data);
    }

    struct FuzzAuth;
    impl garudanet::persistence::StateAuthenticator for FuzzAuth {
        fn authenticate(&self, _domain: &[u8], _parts: &[&[u8]]) -> Result<[u8; 32], garudanet::error::Error> {
            Ok([0xAA; 32])
        }
    }

    let journal = garudanet::persistence::Journal::open(&path);
    let _ = journal.recover(&FuzzAuth);
    let _ = std::fs::remove_file(&path);
});
