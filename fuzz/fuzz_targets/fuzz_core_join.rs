#![no_main]

//! The allocation-free join parsers and reassembly buffer of the embedded
//! core. The parsers must never panic. The reassembly buffer is checked
//! differentially against the host reassembler: whenever the host releases
//! an object, the core releases the same bytes, and neither ever releases
//! bytes other than the object whose digest was announced.

use garudanet::{
    crypto::hash,
    fragment::{Fragment, Reassembler},
    join::JoinResponse,
};
use garudanet_core::{
    CertificateView, FRAGMENT_BYTES, JoinParametersView, JoinResponseView, ObjectBuffer,
};
use libfuzzer_sys::fuzz_target;

const CAPACITY: usize = 2_048;

fuzz_target!(|data: &[u8]| {
    let _ = CertificateView::parse(data);
    let _ = JoinParametersView::parse(data);
    // The core view and the host decoder agree on what is well formed,
    // except that the core also enforces parameter validity and its bounds.
    if let Ok(view) = JoinResponseView::parse(data) {
        let host = JoinResponse::decode(data).expect("host accepts what the core accepts");
        assert_eq!(view.kem_ciphertext.as_slice(), host.kem_ciphertext);
        assert_eq!(view.transcript_signature, host.transcript_signature);
        assert_eq!(
            view.gateway_certificate.device_id,
            host.aggregator_certificate.device_id
        );
        assert_eq!(
            view.gateway_certificate.verifying_key,
            host.aggregator_certificate.verifying_key
        );
    }

    if data.len() < 3 {
        return;
    }
    let total = usize::from(u16::from_le_bytes([data[0], data[1]])) % (CAPACITY + 1);
    let complete = data[2] & 1 == 1;
    let body = &data[3..];
    if total == 0 || body.len() < total {
        return;
    }
    let (object, script) = body.split_at(total);
    let digest = hash(&[b"fragment-object", object]);
    let fragments = total.div_ceil(FRAGMENT_BYTES);
    let mut core = ObjectBuffer::<CAPACITY>::new();
    core.begin(1, total as u16, digest).expect("object fits");
    let mut host = Reassembler::new(1, total as u16, digest);
    let mut push = |start: usize, bytes: &[u8]| {
        let _ = core.push(1, start as u16, total as u16, bytes);
        let _ = host.push(Fragment {
            object_id: 1,
            offset: start as u16,
            total: total as u16,
            bytes: bytes.to_vec(),
        });
    };
    // Fuzz-directed fragments: any order, optionally shortened or corrupted.
    for op in script.chunks_exact(3) {
        let start = usize::from(op[0]) % fragments * FRAGMENT_BYTES;
        let mut end = (start + FRAGMENT_BYTES).min(total);
        if op[1] & 0x80 != 0 {
            end = start + 1 + usize::from(op[1]) % (end - start);
        }
        let mut bytes = object[start..end].to_vec();
        bytes[0] ^= op[2];
        push(start, &bytes);
    }
    if complete {
        for index in 0..fragments {
            let start = index * FRAGMENT_BYTES;
            push(start, &object[start..(start + FRAGMENT_BYTES).min(total)]);
        }
    }
    let core_result = core.finish().map(<[u8]>::to_vec);
    let host_result = host.finish();
    if let Ok(released) = &core_result {
        assert_eq!(released, object);
    }
    if let Ok(released) = &host_result {
        assert_eq!(released, object);
        assert_eq!(core_result.as_ref().ok(), Some(released));
    }
});
