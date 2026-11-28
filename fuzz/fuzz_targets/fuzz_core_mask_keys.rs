#![no_main]

//! The sensor side of mask-key establishment in the embedded core, driven
//! by bytes a relay controls and checked against host sensors.
//!
//! Three sensors hold PA-issued ML-DSA-44 certificates. Sensors 1 and 3 run
//! on the host. Sensor 2 exists twice: in the core, which is the sensor the
//! other two talk to, and on the host, as a twin that sees the same
//! advertisements. The input is a script.
//!
//! *Advertisements.* Up to six objects are delivered: the genuine
//! advertisements of sensors 1 and 3, a second validly signed key of either
//! (a sensor that equivocates), the reflected advertisement of sensor 2
//! itself, copies with one byte changed, relabelled copies, and truncated
//! or extended ones. The host twin takes the batch and the core takes the
//! same objects one at a time. The host accepts the batch exactly when the
//! core accepted every object and completed the set; the core, which
//! streams, may also complete a set around an object it refused. Every
//! peer advertisement the core accepted must be byte-identical to one that
//! peer signed; a reflected copy of its own must carry its own key.
//!
//! *Ciphertexts and confirmations.* When the core has completed its set,
//! sensor 1 sends it a ciphertext and sensor 3 answers the core's bundle.
//! The script may change either object. The core must accept exactly the
//! unmodified object, and only if it saw the same keys as its peers; sensor
//! 3 verifies the signature on the core's bundle under the same condition,
//! and sensor 1 accepts the core's confirmation. `finish` succeeds exactly
//! when both steps did, and until then the store exposes no root.
//!
//! Throughout, raw bytes from the input are offered to the delivery and
//! confirmation parsers, which must refuse them. That a refusal changes
//! nothing is checked through the steps that follow it, which must still
//! come out exactly as stated above.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use garudanet::{
    crypto::hash,
    join::{DeviceCertificate, DeviceRole},
    mask_keys::{
        MaskKeyAdvert, MaskKeyBundle, MaskKeyConfirm, MaskKeyDelivery, MaskKeySetup,
        PeerDirectory as HostDirectory,
    },
    pqc::{
        MlDsa44Identity, MlDsa44Verifier, MlDsa65Identity, MlKem512GenerationKey,
        ml_kem_512_encapsulate,
    },
    pqc_join::issue_ml_dsa_certificate,
    protocol::{AttestationSigner, AttestationVerifier},
};
use garudanet_core::{
    AdvertOutcome, Digest, Error, JoinSignatures, MASK_KEY_ADVERT_BYTES, MASK_KEY_CONFIRM_BYTES,
    ML_KEM_512_CIPHERTEXT_BYTES, ML_KEM_512_PUBLIC_KEY_BYTES, MaskKeyStore, PairwiseRoots,
    PeerDirectory, Result, RootTable, SensorMaskKeys, StagedRoots, derive_pairwise_root,
};
use libfuzzer_sys::fuzz_target;

const CLUSTER: u8 = 1;
const GENERATION: u32 = 1;
const TWIN: u16 = 2;

struct KemStore {
    table: RootTable<4>,
    staged: StagedRoots<4>,
    key: Option<MlKem512GenerationKey>,
    attempt: u32,
    pending: BTreeMap<u16, [u8; 32]>,
}

impl PairwiseRoots for KemStore {
    fn cluster(&self) -> u8 {
        self.table.cluster()
    }
    fn generation(&self) -> u32 {
        self.table.generation()
    }
    fn node(&self) -> u16 {
        self.table.node()
    }
    fn peers(&self) -> u64 {
        self.table.peers()
    }
    fn derive(&mut self, peer: u16, parts: &[&[u8]], output: &mut [u8]) -> Result<()> {
        self.table.derive(peer, parts, output)
    }
}

impl MaskKeyStore for KemStore {
    fn generate_mask_key(
        &mut self,
        public_key: &mut [u8; ML_KEM_512_PUBLIC_KEY_BYTES],
    ) -> Result<()> {
        let key = MlKem512GenerationKey::generate();
        public_key.copy_from_slice(&key.public_key_bytes().map_err(|_| Error::InvalidState)?);
        self.key = Some(key);
        self.attempt += 1;
        Ok(())
    }

    fn mask_key_attempt(&self) -> u32 {
        self.attempt
    }

    fn encapsulate_to(
        &mut self,
        peer: u16,
        peer_public_key: &[u8; ML_KEM_512_PUBLIC_KEY_BYTES],
        ciphertext: &mut [u8; ML_KEM_512_CIPHERTEXT_BYTES],
    ) -> Result<()> {
        let (wire, shared) =
            ml_kem_512_encapsulate(peer_public_key).map_err(|_| Error::Authentication)?;
        ciphertext.copy_from_slice(&wire);
        let mut secret = [0u8; 32];
        secret.copy_from_slice(shared.as_bytes());
        self.pending.insert(peer, secret);
        Ok(())
    }

    fn decapsulate_from(
        &mut self,
        peer: u16,
        ciphertext: &[u8; ML_KEM_512_CIPHERTEXT_BYTES],
    ) -> Result<()> {
        let shared = self
            .key
            .as_ref()
            .ok_or(Error::InvalidState)?
            .decapsulate(ciphertext)
            .map_err(|_| Error::Authentication)?;
        let mut secret = [0u8; 32];
        secret.copy_from_slice(shared.as_bytes());
        self.pending.insert(peer, secret);
        Ok(())
    }

    fn stage_root(&mut self, peer: u16, transcript: &Digest, low: u16, high: u16) -> Result<()> {
        let shared = self.pending.remove(&peer).ok_or(Error::InvalidState)?;
        self.staged
            .stage(peer, &derive_pairwise_root(&shared, transcript, low, high))
    }

    fn derive_staged(&mut self, peer: u16, parts: &[&[u8]], output: &mut [u8]) -> Result<()> {
        self.staged.derive(peer, parts, output)
    }

    fn commit_roots(&mut self) -> Result<()> {
        self.staged.commit(&mut self.table)
    }

    fn discard_staged_roots(&mut self) -> Result<()> {
        self.staged.discard();
        Ok(())
    }

    fn erase_mask_key(&mut self) -> Result<()> {
        self.key = None;
        self.pending.clear();
        Ok(())
    }

    fn mask_key_erased(&self) -> Result<bool> {
        Ok(self.key.is_none())
    }
}

struct Directory {
    keys: BTreeMap<u16, Vec<u8>>,
    digests: BTreeMap<u16, Digest>,
}

impl PeerDirectory for Directory {
    fn members(&self) -> u64 {
        0b111
    }
    fn verifying_key(&self, node: u16) -> Result<&[u8]> {
        self.keys.get(&node).map(Vec::as_slice).ok_or(Error::Roster)
    }
    fn certificate_digest(&self, node: u16) -> Result<Digest> {
        self.digests.get(&node).copied().ok_or(Error::Roster)
    }
    /// The certificates of this harness carry no key commitment.
    fn key_commitment(&self, _node: u16) -> Result<Option<garudanet_core::KeyCommitment>> {
        Ok(None)
    }
}

struct Signatures<'a>(&'a MlDsa44Identity);

impl JoinSignatures for Signatures<'_> {
    fn verify(&mut self, key: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<()> {
        match MlDsa44Verifier::from_public_key_bytes(key) {
            Ok(verifier) if verifier.verify(&message.concat(), signature) => Ok(()),
            _ => Err(Error::Authentication),
        }
    }

    fn sign(&mut self, message: &[&[u8]], output: &mut [u8]) -> Result<usize> {
        let signature = self.0.sign(&message.concat());
        output
            .get_mut(..signature.len())
            .ok_or(Error::Capacity)?
            .copy_from_slice(&signature);
        Ok(signature.len())
    }
}

struct Fixture {
    identities: Vec<MlDsa44Identity>,
    host_directory: HostDirectory,
    directory: Directory,
    /// A second validly signed generation key of sensors 1 and 3: what an
    /// equivocating sensor would show to part of the cluster.
    alternates: [Vec<u8>; 2],
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let authority = MlDsa65Identity::generate();
        let identities: Vec<MlDsa44Identity> =
            (0..3).map(|_| MlDsa44Identity::generate()).collect();
        let certificates: Vec<DeviceCertificate> = (1..=3u16)
            .map(|id| {
                issue_ml_dsa_certificate(
                    id,
                    DeviceRole::Sensor,
                    0,
                    10_000,
                    &identities[usize::from(id) - 1],
                    &authority,
                )
            })
            .collect();
        let host_directory = HostDirectory::verified(
            certificates.iter().cloned(),
            1,
            &BTreeSet::new(),
            &authority.verifier(),
        )
        .expect("fixture directory");
        let directory = Directory {
            keys: certificates
                .iter()
                .map(|c| (c.device_id, c.verifying_key.clone()))
                .collect(),
            digests: certificates
                .iter()
                .map(|c| {
                    (
                        c.device_id,
                        hash(&[
                            b"EPICWSN-v1/certificate-digest",
                            &c.encode().expect("certificate encodes"),
                        ]),
                    )
                })
                .collect(),
        };
        let advert = |id: u16| {
            MaskKeySetup::begin(
                id,
                CLUSTER,
                GENERATION,
                &host_directory,
                &identities[usize::from(id) - 1],
            )
            .expect("fixture advert")
            .1
            .encode()
            .expect("advert encodes")
        };
        let alternates = [advert(1), advert(3)];
        Fixture {
            identities,
            host_directory,
            directory,
            alternates,
        }
    })
}

/// One scripted change to an object: nothing, one byte, or its length.
fn mutate(object: &mut Vec<u8>, op: &[u8], raw: &[u8]) {
    let at = usize::from(op[1]) << 8 | usize::from(op[2]);
    match op[0] >> 3 & 3 {
        0 => {}
        1 if !object.is_empty() => {
            let at = at % object.len();
            object[at] ^= op[3] | 1;
        }
        2 => object.resize(at % 6_000, op[3]),
        _ => *object = raw.to_vec(),
    }
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();
    let identity = &f.identities[usize::from(TWIN) - 1];
    let Some((&count, rest)) = data.split_first() else {
        return;
    };
    let advert_bytes = rest.len().min(4 * usize::from(count % 7));
    let (script, rest) = rest.split_at(advert_bytes);
    let (steps, tail) = rest.split_at(rest.len().min(8));
    let mut step_ops = [0u8; 8];
    step_ops[..steps.len()].copy_from_slice(steps);

    // Sensors 1 and 3 on the host, the twin of sensor 2 on the host, and
    // sensor 2 in the core. Every generation key is fresh.
    let begin = |id: u16| {
        MaskKeySetup::begin(
            id,
            CLUSTER,
            GENERATION,
            &f.host_directory,
            &f.identities[usize::from(id) - 1],
        )
        .expect("host begins")
    };
    let (mut host_low, advert_low) = begin(1);
    let (mut host_high, advert_high) = begin(3);
    let (mut twin, twin_advert) = begin(TWIN);
    let genuine = [
        advert_low.encode().expect("advert encodes"),
        advert_high.encode().expect("advert encodes"),
    ];
    let twin_own = twin_advert.encode().expect("advert encodes");

    let mut store = KemStore {
        table: RootTable::new(CLUSTER, GENERATION, TWIN).expect("fixture table"),
        staged: StagedRoots::new(),
        key: None,
        attempt: 0,
        pending: BTreeMap::new(),
    };
    let mut own = [0u8; MASK_KEY_ADVERT_BYTES];
    let (mut core, own_len) =
        SensorMaskKeys::<4>::begin(&f.directory, &mut store, &mut Signatures(identity), &mut own)
            .expect("core begins");
    let own = &own[..own_len];
    let mut bundle = vec![0u8; core.bundle_len()];

    // The advertisement script. The twin and the core each see their own
    // advertisement where the script reflects one.
    let mut for_twin: Vec<Vec<u8>> = Vec::new();
    let mut for_core: Vec<Vec<u8>> = Vec::new();
    for op in script.chunks_exact(4) {
        let (mut to_twin, mut to_core) = match op[0] & 7 {
            0 | 5 => (genuine[0].clone(), genuine[0].clone()),
            1 | 6 => (genuine[1].clone(), genuine[1].clone()),
            2 | 7 => (twin_own.clone(), own.to_vec()),
            3 => (f.alternates[0].clone(), f.alternates[0].clone()),
            _ => (f.alternates[1].clone(), f.alternates[1].clone()),
        };
        if op[0] >> 3 & 3 == 3 {
            // Relabelled as another sensor.
            to_twin[0] = op[1] % 5;
            to_core[0] = op[1] % 5;
        } else {
            mutate(&mut to_twin, op, &[]);
            mutate(&mut to_core, op, &[]);
        }
        for_twin.push(to_twin);
        for_core.push(to_core);
    }

    // The host twin takes the batch; an object that does not decode fails it.
    let decoded: Option<Vec<MaskKeyAdvert>> = for_twin
        .iter()
        .map(|advert| MaskKeyAdvert::decode(advert).ok())
        .collect();
    let host_ok = match &decoded {
        Some(adverts) => twin.accept_adverts(adverts, &f.host_directory).is_ok(),
        None => false,
    };
    // The core takes the same objects one at a time.
    let mut core_error = false;
    let mut complete = None;
    let mut accepted_genuine = [false; 2];
    for advert in &for_core {
        match core.accept_advert(
            advert,
            &f.directory,
            &mut store,
            &mut Signatures(identity),
            &mut bundle,
        ) {
            Ok(AdvertOutcome::Own) => assert_eq!(
                advert[..7 + ML_KEM_512_PUBLIC_KEY_BYTES],
                own[..7 + ML_KEM_512_PUBLIC_KEY_BYTES],
                "a reflected advertisement carries the sensor's own key"
            ),
            Ok(outcome) => {
                let slot = match advert[0] {
                    1 => 0,
                    3 => 1,
                    other => panic!("accepted an advertisement labelled {other}"),
                };
                accepted_genuine[slot] = *advert == genuine[slot];
                assert!(
                    accepted_genuine[slot] || *advert == f.alternates[slot],
                    "accepted an advertisement no sensor signed"
                );
                if let AdvertOutcome::Complete { bundle_len } = outcome {
                    complete = Some(bundle_len);
                }
            }
            Err(_) => core_error = true,
        }
    }
    let core_ok = complete.is_some() && !core_error;
    assert_eq!(host_ok, core_ok, "advertisement set: host {host_ok}, core {core_ok}");
    assert_eq!(store.peers(), 0, "no usable root during establishment");
    assert_eq!(
        store.staged.peers(),
        if complete.is_some() { 0b100 } else { 0 },
        "a root is staged only once the set is complete"
    );

    // Raw bytes are never a delivery or a confirmation, and refusing them
    // changes nothing.
    let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
    let mut refuse_raw = |core: &mut SensorMaskKeys<4>, store: &mut KemStore| {
        assert!(
            core.accept_delivery(
                tail,
                &f.directory,
                store,
                &mut Signatures(identity),
                &mut confirm
            )
            .is_err()
        );
        assert!(core.accept_confirm(tail, store).is_err());
    };
    refuse_raw(&mut core, &mut store);
    let _ = MaskKeyDelivery::decode(tail);
    let _ = MaskKeyConfirm::decode(tail);

    let Some(len) = complete else {
        assert!(core.finish(&mut store).is_err());
        assert_eq!(store.peers(), 0);
        return;
    };

    // Sensor 2 encapsulates to sensor 3 only. The host decodes the bundle
    // the core signed and re-encodes it to the same bytes.
    let core_bundle = MaskKeyBundle::decode(&bundle[..len]).expect("host decodes the bundle");
    assert_eq!(core_bundle.sender, TWIN);
    assert_eq!(core_bundle.entries.len(), 1);
    assert_eq!(core_bundle.entries[0].0, 3);
    assert_eq!(core_bundle.encode().expect("bundle re-encodes"), &bundle[..len]);

    // Sensors 1 and 3 saw the genuine keys and the core's own.
    let core_advert = MaskKeyAdvert::decode(own).expect("host decodes the core's advert");
    host_low
        .accept_adverts(&[core_advert.clone(), advert_high], &f.host_directory)
        .expect("sensor 1 accepts the genuine set");
    host_high
        .accept_adverts(&[advert_low, core_advert], &f.host_directory)
        .expect("sensor 3 accepts the genuine set");
    let same_view = accepted_genuine == [true; 2];

    // Sensor 1's ciphertext for the core, as the script leaves it.
    let low_bundle = host_low
        .encapsulate(&f.host_directory, &f.identities[0])
        .expect("sensor 1 encapsulates");
    let for_twin = low_bundle
        .deliveries()
        .into_iter()
        .find(|delivery| delivery.recipient == TWIN)
        .expect("a delivery for sensor 2")
        .encode()
        .expect("delivery encodes");
    let mut offered = for_twin.clone();
    mutate(&mut offered, &step_ops[..4], tail);
    let mut confirm_low = [0u8; MASK_KEY_CONFIRM_BYTES];
    let delivered = core
        .accept_delivery(
            &offered,
            &f.directory,
            &mut store,
            &mut Signatures(identity),
            &mut confirm_low,
        )
        .is_ok();
    assert_eq!(
        delivered,
        same_view && offered == for_twin,
        "the core accepts exactly the signed ciphertext, on the same view of the keys"
    );
    if delivered {
        let confirm = MaskKeyConfirm::decode(&confirm_low).expect("host decodes the confirmation");
        host_low
            .accept_confirm(&confirm)
            .expect("sensor 1 holds the root the core confirmed");
    }

    // Sensor 3 verifies the signature on the core's bundle and confirms.
    let from_core = core_bundle
        .deliveries()
        .into_iter()
        .next()
        .expect("a delivery for sensor 3");
    let answered = host_high.accept_delivery(&from_core, &f.host_directory);
    assert_eq!(
        answered.is_ok(),
        same_view,
        "sensor 3 accepts the core's bundle exactly on the same view of the keys"
    );
    let mut confirmed = false;
    if let Ok(confirm_high) = answered {
        let genuine_confirm = confirm_high.encode().to_vec();
        let mut offered = genuine_confirm.clone();
        mutate(&mut offered, &step_ops[4..], tail);
        confirmed = core.accept_confirm(&offered, &mut store).is_ok();
        assert_eq!(
            confirmed,
            offered == genuine_confirm,
            "the core accepts exactly the confirmation sensor 3 computed"
        );
    }
    refuse_raw(&mut core, &mut store);

    assert_eq!(store.peers(), 0, "no usable root before finish");
    let finished = core.finish(&mut store).is_ok();
    assert_eq!(finished, delivered && confirmed);
    if finished {
        assert_eq!(store.peers(), 0b101);
        assert_eq!(store.staged.peers(), 0);
        assert_eq!(store.mask_key_erased(), Ok(true));
    } else {
        assert_eq!(store.peers(), 0);
        core.abort(&mut store).expect("abort");
        assert_eq!(store.staged.peers(), 0);
        assert_eq!(store.mask_key_erased(), Ok(true));
    }
});
