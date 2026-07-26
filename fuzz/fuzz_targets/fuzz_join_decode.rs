#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = garudanet::join::JoinRequest::decode(data);
    let _ = garudanet::join::JoinResponse::decode(data);
    let _ = garudanet::join::JoinConfirmation::decode(data);
    let _ = garudanet::join::DeviceCertificate::decode(data);
    let _ = garudanet::config::ClusterConfig::decode(data);
});
