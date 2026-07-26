#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    let epoch = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let prev_chain = [data[4]; 32];
    let policy = garudanet::protocol::GatewayPolicy::new(1..=3, 2, 1, epoch, prev_chain);
    if policy.is_err() {
        return;
    }
    let mut policy = policy.unwrap();
    let attestation = garudanet::protocol::Attestation {
        epoch,
        aggregate: vec![42],
        accumulator: [0; 32],
        root: [0; 32],
        survivor_bitmap: 0,
        signature: data[8..].to_vec(),
    };
    struct FuzzVerifier;
    impl garudanet::protocol::AttestationVerifier for FuzzVerifier {
        fn verify(&self, _message: &[u8], _signature: &[u8]) -> bool {
            false
        }
    }
    let _ = policy.verify_and_advance(&attestation, &FuzzVerifier);
});
