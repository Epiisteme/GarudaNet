//! Allocation-free sensor side of pairwise mask-key establishment.
//!
//! The aggregation rounds need one secret per pair of sensors that the
//! gateway does not know. For one mask-key generation each sensor publishes
//! a fresh ML-KEM-512 public key signed with its ML-DSA identity. For every
//! pair, the sensor with the lower identifier encapsulates to the other's
//! key and signs the digests of all its ciphertexts; the recipient verifies
//! that signature before it decapsulates and answers with a
//! key-confirmation tag. Both ends derive the pairwise root over a
//! transcript that binds the cluster, the generation, both certificates,
//! the full set of advertised keys and the ciphertext.
//!
//! The host reference is `backend/src/mask_keys.rs`. This module runs the
//! sensor side over byte buffers and fixed arrays. It never holds a secret:
//! the ML-KEM key, the shared secrets and the roots stay behind
//! [`MaskKeyStore`], and the peers' verified keys come from
//! [`PeerDirectory`]. Advertisements are processed one at a time, in any
//! order, and a peer's 800-byte key is not kept: the sensor encapsulates to
//! it at once and keeps a 32-byte digest.
//!
//! A sensor whose certificate carries a [`KeyCommitment`] fixed its keys for
//! a run of generations when it was provisioned. It does not sign its
//! advertisement: the advertisement carries the key's inclusion path under
//! the commitment, which a peer checks with one hash per level in place of
//! an ML-DSA-44 verification. The certificate a peer holds for the sender,
//! through [`PeerDirectory::key_commitment`], decides which check applies,
//! and no message can change it. The bundle is signed as before.
//!
//! A committed key is the same in every attempt of a generation. Its
//! advertisement therefore carries a random value drawn for the attempt,
//! which enters the digest of the advertised set that every bundle
//! signature covers, so a bundle signed in an earlier attempt fails at a
//! sensor that has begun again.
//!
//! `backend/tests/core_mask_keys.rs` runs this state machine against host
//! sensors with ML-KEM-512 and ML-DSA, and then runs aggregation epochs on
//! the roots it produces.

use ascon_hash::{AsconHash256, Digest as _};
use zeroize::Zeroize;

use crate::{
    DIGEST_BYTES, Digest, Error, JoinSignatures, MAX_MEMBERS, ML_DSA_44_SIGNATURE_BYTES,
    ML_KEM_512_CIPHERTEXT_BYTES, ML_KEM_512_PUBLIC_KEY_BYTES, PairwiseRoots, Result, hash,
    merkle::KeyCommitment,
    secagg::{KDF_LABEL, MAC_LABEL, bit, contains, ct_eq, ids, valid_id, xof_keyed},
};

const SCOPE_BYTES: usize = 5;
const ADVERT_FIXED_BYTES: usize = 2 + SCOPE_BYTES + ML_KEM_512_PUBLIC_KEY_BYTES + 2;
const BUNDLE_HEADER_BYTES: usize = 2 + SCOPE_BYTES + 1;
const BUNDLE_ENTRY_BYTES: usize = 2 + ML_KEM_512_CIPHERTEXT_BYTES;
const DIGEST_ENTRY_BYTES: usize = 2 + DIGEST_BYTES;
const DELIVERY_FIXED_BYTES: usize = 2 + 2 + SCOPE_BYTES + ML_KEM_512_CIPHERTEXT_BYTES + 1;

/// A sensor's signed generation key: node, scope, key, ML-DSA-44 signature.
/// The largest advertisement: one that carries an inclusion path is shorter.
pub const MASK_KEY_ADVERT_BYTES: usize = ADVERT_FIXED_BYTES + ML_DSA_44_SIGNATURE_BYTES;

/// Length of the random value a committed sensor draws for every attempt.
pub const MASK_KEY_NONCE_BYTES: usize = 16;

/// Encoded length of an advertisement whose key is committed in a tree of
/// `height`: the value drawn for the attempt and the inclusion path.
pub const fn committed_advert_len(height: u8) -> usize {
    ADVERT_FIXED_BYTES + MASK_KEY_NONCE_BYTES + height as usize * DIGEST_BYTES
}
/// Sender, recipient, scope, confirmation tag.
pub const MASK_KEY_CONFIRM_BYTES: usize = 2 + 2 + SCOPE_BYTES + DIGEST_BYTES;

/// Encoded length of the bundle a sensor sends to `recipients` higher peers.
pub const fn mask_key_bundle_len(recipients: usize) -> usize {
    BUNDLE_HEADER_BYTES + recipients * BUNDLE_ENTRY_BYTES + 2 + ML_DSA_44_SIGNATURE_BYTES
}

/// Encoded length of a delivery cut from a bundle with `digests` entries.
pub const fn mask_key_delivery_len(digests: usize) -> usize {
    DELIVERY_FIXED_BYTES + digests * DIGEST_ENTRY_BYTES + 2 + ML_DSA_44_SIGNATURE_BYTES
}

/// The largest delivery a sensor can receive.
pub const MAX_MASK_KEY_DELIVERY_BYTES: usize = mask_key_delivery_len(MAX_MEMBERS - 1);

const ADVERT_LABEL: &[u8] = b"EPICWSN-v1/mask-key-advert";
const BUNDLE_LABEL: &[u8] = b"EPICWSN-v1/mask-key-bundle";
const ADVERTS_LABEL: &[u8] = b"EPICWSN-v1/mask-key-adverts";
const PUBLIC_LABEL: &[u8] = b"EPICWSN-v1/mask-key-public";
const CIPHERTEXT_LABEL: &[u8] = b"EPICWSN-v1/mask-key-ciphertext";
const TRANSCRIPT_LABEL: &[u8] = b"EPICWSN-v1/mask-key-transcript";
const CONFIRM_LABEL: &[u8] = b"mask-key-confirm";
const EXTRACT_LABEL: &[u8] = b"EPICWSN-v1/extract";
const EXPAND_LABEL: &[u8] = b"EPICWSN-v1/expand";
const MASK_SEED_LABEL: &[u8] = b"mask-seed";

/// PA-verified sensor certificates of one cluster, as a device stores them:
/// the verifying key and the certificate digest of every roster member. The
/// directory fixes the roster of a generation. How it reaches the device,
/// at provisioning or over the air, is outside this crate.
pub trait PeerDirectory {
    /// Bitmap of the roster, the owner included; bit `id - 1` stands for `id`.
    fn members(&self) -> u64;
    /// ML-DSA verifying key from the member's verified certificate.
    fn verifying_key(&self, node: u16) -> Result<&[u8]>;
    /// Ascon-Hash256 of `"EPICWSN-v1/certificate-digest"` and what the
    /// authority certified in the member's certificate, without the
    /// authority's evidence: [`crate::CertificateView::digest`]. Sensors
    /// that hold a peer's certificate with a signature, a whole proof, a
    /// cluster proof or none then derive one digest.
    fn certificate_digest(&self, node: u16) -> Result<Digest>;
    /// The commitment to generation keys in the member's verified
    /// certificate, if it carries one. A member with a commitment is
    /// authenticated by inclusion paths and never by a signed key, so a
    /// directory must report every commitment: answering `None` for a
    /// member whose certificate carries one would let that member's key be
    /// accepted under a signature.
    fn key_commitment(&self, node: u16) -> Result<Option<KeyCommitment>>;
}

/// Protected boundary for one mask-key generation. The ML-KEM decapsulation
/// key, every shared secret and every pairwise root stay behind it; this
/// crate sees public keys, ciphertexts and digests only.
///
/// A root is first *staged*: derived from a pending shared secret with
/// [`derive_pairwise_root`] and kept apart from the roots that
/// [`PairwiseRoots`] exposes. A staged root serves key confirmation and
/// nothing else. [`SensorMaskKeys::finish`] commits the staged roots once
/// every pair is confirmed and the generation key is destroyed; until then
/// [`PairwiseRoots::peers`] of the store reports none of them, so an
/// aggregation round cannot be started on a partial or unconfirmed set.
///
/// A sensor whose certificate commits its generation keys derives them from
/// a chain of seeds inside the store: the key of a generation comes from
/// that generation's seed, and the next seed is a one-way function of the
/// current one. For such a store
/// [`generate_mask_key`](Self::generate_mask_key) rebuilds the committed key
/// of the store's generation, the same key in every attempt, and the four
/// methods that follow it apply. Their defaults refuse, so a store that does
/// not implement them cannot serve a committed sensor.
pub trait MaskKeyStore: PairwiseRoots {
    /// Generates the generation's ML-KEM-512 key pair and exports the
    /// public key. Every call starts a new attempt.
    fn generate_mask_key(
        &mut self,
        public_key: &mut [u8; ML_KEM_512_PUBLIC_KEY_BYTES],
    ) -> Result<()>;

    /// Whether this store holds committed generation keys. It must agree
    /// with the sensor's certificate: [`SensorMaskKeys::begin`] refuses a
    /// store that says otherwise, in either direction, so a committed key
    /// is never advertised under a signature and never left unretired.
    fn commits_mask_keys(&self) -> bool {
        false
    }

    /// Fills `nonce` from the health-tested random source. A committed
    /// sensor draws one for every attempt, and the protection against a
    /// replayed earlier attempt is exactly as good as this value is fresh:
    /// a source that repeats after a reset reopens it. An all-zero value is
    /// refused; nothing else about it can be checked here.
    fn mask_key_nonce(&mut self, _nonce: &mut [u8; MASK_KEY_NONCE_BYTES]) -> Result<()> {
        Err(Error::InvalidState)
    }

    /// Writes the inclusion path of the current generation key under the
    /// commitment in this sensor's certificate and returns its length.
    fn mask_key_path(&mut self, _path: &mut [u8]) -> Result<usize> {
        Err(Error::InvalidState)
    }

    /// The number of generation keys this store has generated. It changes
    /// with every [`generate_mask_key`](Self::generate_mask_key), so a
    /// state machine can tell whether the key and the staged roots behind
    /// the store are still those of its own attempt.
    fn mask_key_attempt(&self) -> u32;

    /// Encapsulates to a peer's verified public key, writes the ciphertext
    /// and keeps the shared secret pending for that peer.
    fn encapsulate_to(
        &mut self,
        peer: u16,
        peer_public_key: &[u8; ML_KEM_512_PUBLIC_KEY_BYTES],
        ciphertext: &mut [u8; ML_KEM_512_CIPHERTEXT_BYTES],
    ) -> Result<()>;

    /// Decapsulates a peer's ciphertext with the generation key and keeps
    /// the shared secret pending for that peer.
    fn decapsulate_from(
        &mut self,
        peer: u16,
        ciphertext: &[u8; ML_KEM_512_CIPHERTEXT_BYTES],
    ) -> Result<()>;

    /// Derives the root shared with `peer` from the pending secret and the
    /// transcript, keeps it staged, and erases the pending secret. A root
    /// staged earlier for the same peer is replaced. A staged root is not
    /// visible through [`PairwiseRoots`].
    fn stage_root(&mut self, peer: u16, transcript: &Digest, low: u16, high: u16) -> Result<()>;

    /// Ascon-XOF128 over the staged root shared with `peer` followed by
    /// `parts`. Used for key confirmation only.
    fn derive_staged(&mut self, peer: u16, parts: &[&[u8]], output: &mut [u8]) -> Result<()>;

    /// Makes every staged root available through [`PairwiseRoots`], all or
    /// none.
    fn commit_roots(&mut self) -> Result<()>;

    /// Destroys every staged root.
    fn discard_staged_roots(&mut self) -> Result<()>;

    /// Destroys the generation key and every pending secret.
    fn erase_mask_key(&mut self) -> Result<()>;
    fn mask_key_erased(&self) -> Result<bool>;

    /// Makes the erased key of the store's generation impossible to
    /// rebuild: the chain seed of that generation is replaced by its
    /// successor. A call for a generation that is already retired must
    /// change nothing. [`SensorMaskKeys::finish`] calls it for a committed
    /// sensor after the key is erased and before the roots are committed,
    /// and calls it again if `finish` is repeated.
    fn retire_mask_key(&mut self) -> Result<()> {
        Err(Error::InvalidState)
    }

    /// Whether the key of the store's generation can no longer be rebuilt.
    /// `finish` commits no root of a committed sensor until this holds.
    fn mask_key_retired(&self) -> Result<bool> {
        Ok(false)
    }
}

/// Staged roots of a software [`MaskKeyStore`], for up to `M` member
/// identifiers: the reference for the staging rule and the host-test
/// stand-in. A port with a secure partition stages inside the partition.
pub struct StagedRoots<const M: usize> {
    present: u64,
    roots: [[u8; 32]; M],
}

impl<const M: usize> Default for StagedRoots<M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const M: usize> StagedRoots<M> {
    pub fn new() -> Self {
        Self {
            present: 0,
            roots: [[0; 32]; M],
        }
    }

    /// Bitmap of the peers a root is staged for.
    pub fn peers(&self) -> u64 {
        self.present
    }

    /// Stages the root shared with `peer`, replacing an earlier one.
    pub fn stage(&mut self, peer: u16, root: &[u8; 32]) -> Result<()> {
        if !valid_id(peer) || usize::from(peer) > M {
            return Err(Error::InvalidConfiguration);
        }
        self.roots[usize::from(peer) - 1] = *root;
        self.present |= bit(peer);
        Ok(())
    }

    pub fn derive(&self, peer: u16, parts: &[&[u8]], output: &mut [u8]) -> Result<()> {
        if !contains(self.present, peer) {
            return Err(Error::Roster);
        }
        xof_keyed(&self.roots[usize::from(peer) - 1], parts, output);
        Ok(())
    }

    /// Moves every staged root into `table`. Nothing is moved if the table
    /// already holds a root for one of the peers or cannot hold one.
    pub fn commit(&mut self, table: &mut crate::RootTable<M>) -> Result<()> {
        if table.peers() & self.present != 0 {
            return Err(Error::Duplicate);
        }
        if contains(self.present, table.node()) {
            return Err(Error::InvalidConfiguration);
        }
        for peer in ids(self.present) {
            table.install(peer, &self.roots[usize::from(peer) - 1])?;
        }
        self.discard();
        Ok(())
    }

    pub fn discard(&mut self) {
        self.roots.zeroize();
        self.present = 0;
    }
}

impl<const M: usize> Drop for StagedRoots<M> {
    fn drop(&mut self) {
        self.roots.zeroize();
    }
}

/// The pairwise root of sensors `left` and `right` from an ML-KEM shared
/// secret and the establishment transcript, as on the host. A
/// [`MaskKeyStore`] calls this inside its boundary.
pub fn derive_pairwise_root(
    shared_secret: &[u8],
    transcript: &Digest,
    left: u16,
    right: u16,
) -> [u8; 32] {
    let (first, second) = if left < right {
        (left, right)
    } else {
        (right, left)
    };
    let mut context = [0u8; 4];
    context[..2].copy_from_slice(&first.to_le_bytes());
    context[2..].copy_from_slice(&second.to_le_bytes());
    let mut prk = [0u8; 32];
    xof_keyed(shared_secret, &[EXTRACT_LABEL, transcript], &mut prk);
    let mut root = [0u8; 32];
    xof_keyed(&prk, &[EXPAND_LABEL, MASK_SEED_LABEL, &context], &mut root);
    prk.zeroize();
    root
}

fn scope(cluster: u8, generation: u32) -> [u8; SCOPE_BYTES] {
    let mut out = [0u8; SCOPE_BYTES];
    out[0] = cluster;
    out[1..].copy_from_slice(&generation.to_le_bytes());
    out
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

/// What an accepted advertisement did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvertOutcome {
    /// This sensor's own advertisement, reflected unmodified by the relay.
    /// Nothing changed.
    Own,
    /// More advertisements are needed.
    Pending,
    /// Every peer has advertised. The bundle buffer now holds an encoded
    /// bundle of this length to send; zero for the highest-numbered sensor,
    /// which encapsulates to nobody.
    Complete { bundle_len: usize },
}

/// One sensor's side of pairwise mask-key establishment for one generation,
/// for member identifiers up to `M`.
///
/// The order of calls is [`begin`](Self::begin), one
/// [`accept_advert`](Self::accept_advert) per peer,
/// [`accept_delivery`](Self::accept_delivery) for every lower peer and
/// [`accept_confirm`](Self::accept_confirm) for every higher peer in any
/// order, then [`finish`](Self::finish). Until `finish` returns the roots
/// are staged behind the store and invisible to aggregation: only then has
/// every peer this sensor encapsulated to confirmed the key, and only then
/// is the generation key destroyed.
///
/// A failure of the store or of the signature service while the bundle is
/// being completed is fatal for the generation. Every later call returns
/// [`Error::InvalidState`] until [`abort`](Self::abort), which destroys the
/// generation key and the staged roots; the cluster then runs the
/// generation again, a sensor with committed keys with the same key, or
/// moves to the next one if a committed sensor has already retired this
/// one. The state machine holds no secret, so dropping it
/// leaks nothing; a device that resets mid-establishment finds no committed
/// root, and the next [`begin`](Self::begin) discards what was staged.
pub struct SensorMaskKeys<const M: usize> {
    id: u16,
    cluster: u8,
    generation: u32,
    /// The store's attempt counter after this machine generated its key.
    attempt: u32,
    members: u64,
    own_key_hash: Digest,
    /// Digest of each peer's advertised key, at index `id - 1`.
    key_hashes: [Digest; M],
    advertised: u64,
    advert_digest: Option<Digest>,
    /// Transcript of each pair this sensor encapsulated for, kept until the
    /// peer confirms.
    transcripts: [Digest; M],
    awaiting_confirm: u64,
    rooted: u64,
    /// Recipient and ciphertext digest of each bundle entry, as signed.
    signed_digests: [[u8; DIGEST_ENTRY_BYTES]; M],
    /// This sensor's certificate commits its generation keys.
    committed: bool,
    /// Finished or aborted.
    closed: bool,
    /// Completion failed part-way; only `abort` is accepted.
    failed: bool,
}

impl<const M: usize> SensorMaskKeys<M> {
    const CHECK: () = assert!(M >= 2 && M <= MAX_MEMBERS);

    fn higher(&self) -> u64 {
        self.members & !(bit(self.id) | (bit(self.id) - 1))
    }

    /// Number of peers this sensor encapsulates to.
    pub fn bundle_recipients(&self) -> usize {
        self.higher().count_ones() as usize
    }

    /// Encoded length of this sensor's bundle; zero if it sends none.
    pub fn bundle_len(&self) -> usize {
        match self.bundle_recipients() {
            0 => 0,
            recipients => mask_key_bundle_len(recipients),
        }
    }

    pub fn id(&self) -> u16 {
        self.id
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Generates this sensor's generation key inside the store and writes
    /// its advertisement into `advert`: signed, or, if this sensor's
    /// certificate commits its keys, with the key's inclusion path. Returns the state machine and
    /// the advertisement's length. The store must belong to this sensor,
    /// cluster and generation and must hold no root yet.
    pub fn begin<D, K, S>(
        directory: &D,
        store: &mut K,
        signatures: &mut S,
        advert: &mut [u8],
    ) -> Result<(Self, usize)>
    where
        D: PeerDirectory,
        K: MaskKeyStore,
        S: JoinSignatures,
    {
        let () = Self::CHECK;
        let id = store.node();
        let members = directory.members();
        if !valid_id(id) || !contains(members, id) || members.count_ones() < 2 {
            return Err(Error::Roster);
        }
        if M < MAX_MEMBERS && members >> M != 0 {
            return Err(Error::Capacity);
        }
        if store.peers() != 0 {
            return Err(Error::InvalidState);
        }
        let advert = advert
            .get_mut(..MASK_KEY_ADVERT_BYTES)
            .ok_or(Error::Capacity)?;
        let cluster = store.cluster();
        let generation = store.generation();
        let scope = scope(cluster, generation);
        let commitment = directory.key_commitment(id)?;
        if store.commits_mask_keys() != commitment.is_some() {
            return Err(Error::InvalidState);
        }
        // What an interrupted attempt left staged is not a root.
        store.discard_staged_roots()?;
        let mut public_key = [0u8; ML_KEM_512_PUBLIC_KEY_BYTES];
        if let Err(error) = store.generate_mask_key(&mut public_key) {
            // Whatever a failed generation left behind is destroyed.
            store.erase_mask_key()?;
            if !store.mask_key_erased()? {
                return Err(Error::KeyErasure);
            }
            return Err(error);
        }
        let attempt = store.mask_key_attempt();
        advert[..2].copy_from_slice(&id.to_le_bytes());
        advert[2..7].copy_from_slice(&scope);
        advert[7..7 + ML_KEM_512_PUBLIC_KEY_BYTES].copy_from_slice(&public_key);
        let mut nonce = [0u8; MASK_KEY_NONCE_BYTES];
        let path_at = ADVERT_FIXED_BYTES + MASK_KEY_NONCE_BYTES;
        let authenticated = match commitment {
            // The key is one this sensor committed to: the advertisement
            // carries a value drawn for this attempt and the key's path,
            // which is checked here as a peer will check it, so that a
            // store out of step with the certificate is found before
            // anything is sent.
            Some(commitment) => store
                .mask_key_nonce(&mut nonce)
                .and_then(|()| {
                    if nonce == [0u8; MASK_KEY_NONCE_BYTES] {
                        Err(Error::EntropyHealth)
                    } else {
                        Ok(())
                    }
                })
                .and_then(|()| store.mask_key_path(&mut advert[path_at..]))
                .and_then(|len| {
                    let path = advert[path_at..].get(..len).ok_or(Error::Capacity)?;
                    if commitment.verify(id, generation, &public_key, path) {
                        Ok(MASK_KEY_NONCE_BYTES + len)
                    } else {
                        Err(Error::InvalidState)
                    }
                }),
            None => signatures.sign(
                &[
                    ADVERT_LABEL,
                    &scope,
                    &id.to_le_bytes(),
                    &(ML_KEM_512_PUBLIC_KEY_BYTES as u32).to_le_bytes(),
                    &public_key,
                ],
                &mut advert[ADVERT_FIXED_BYTES..],
            ),
        };
        let signature_len = match authenticated {
            Ok(len) if len <= ML_DSA_44_SIGNATURE_BYTES => len,
            other => {
                store.erase_mask_key()?;
                if !store.mask_key_erased()? {
                    return Err(Error::KeyErasure);
                }
                return Err(other.err().unwrap_or(Error::Capacity));
            }
        };
        advert[ADVERT_FIXED_BYTES - 2..ADVERT_FIXED_BYTES]
            .copy_from_slice(&(signature_len as u16).to_le_bytes());
        let drawn: &[u8] = if commitment.is_some() {
            advert[ADVERT_FIXED_BYTES..path_at].copy_from_slice(&nonce);
            &nonce
        } else {
            &[]
        };
        Ok((
            Self {
                id,
                cluster,
                generation,
                attempt,
                members,
                own_key_hash: hash(&[PUBLIC_LABEL, &public_key, drawn]),
                committed: commitment.is_some(),
                key_hashes: [[0; DIGEST_BYTES]; M],
                advertised: 0,
                advert_digest: None,
                transcripts: [[0; DIGEST_BYTES]; M],
                awaiting_confirm: 0,
                rooted: 0,
                signed_digests: [[0; DIGEST_ENTRY_BYTES]; M],
                closed: false,
                failed: false,
            },
            ADVERT_FIXED_BYTES + signature_len,
        ))
    }

    /// The store must be this sensor's, for this generation, and still in
    /// the attempt this state machine began: after a later `begin` on the
    /// same store, the key and the staged roots behind it belong to the
    /// later state machine, and this one may neither commit nor destroy
    /// them.
    fn check_owner<K: MaskKeyStore>(&self, store: &K) -> Result<()> {
        if store.node() != self.id
            || store.cluster() != self.cluster
            || store.generation() != self.generation
            || store.mask_key_attempt() != self.attempt
        {
            return Err(Error::InvalidState);
        }
        Ok(())
    }

    fn check_store<K: MaskKeyStore>(&self, store: &K) -> Result<()> {
        if self.closed || self.failed {
            return Err(Error::InvalidState);
        }
        self.check_owner(store)
    }

    fn transcript<D: PeerDirectory>(
        &self,
        directory: &D,
        advert_digest: &Digest,
        low: u16,
        high: u16,
        ciphertext: &[u8],
    ) -> Result<Digest> {
        Ok(hash(&[
            TRANSCRIPT_LABEL,
            &scope(self.cluster, self.generation),
            &low.to_le_bytes(),
            &high.to_le_bytes(),
            &directory.certificate_digest(low)?,
            &directory.certificate_digest(high)?,
            advert_digest,
            &hash(&[CIPHERTEXT_LABEL, ciphertext]),
        ]))
    }

    /// Verifies one peer's advertisement. If the peer has a higher
    /// identifier, encapsulates to its key at once and writes the ciphertext
    /// into its slot of `bundle`, which must be [`bundle_len`](Self::bundle_len)
    /// bytes and must be the same buffer in every call. When the last peer
    /// has advertised, the roots this sensor encapsulated for are staged,
    /// the bundle is signed, and its length is returned. If the store or
    /// the signature service fails at that point the generation is lost:
    /// see the type's documentation.
    ///
    /// The set must be complete before anything is derived: a relay cannot
    /// shrink the roster by withholding an advertisement. A reflected copy
    /// of this sensor's own advertisement is accepted, at any time, if it
    /// is unmodified.
    pub fn accept_advert<D, K, S>(
        &mut self,
        advert: &[u8],
        directory: &D,
        store: &mut K,
        signatures: &mut S,
        bundle: &mut [u8],
    ) -> Result<AdvertOutcome>
    where
        D: PeerDirectory,
        K: MaskKeyStore,
        S: JoinSignatures,
    {
        self.check_store(store)?;
        let bundle_len = self.bundle_len();
        let bundle = bundle.get_mut(..bundle_len).ok_or(Error::Capacity)?;
        if advert.len() < ADVERT_FIXED_BYTES
            || advert.len()
                != ADVERT_FIXED_BYTES + usize::from(u16_at(advert, ADVERT_FIXED_BYTES - 2))
        {
            return Err(Error::Malformed);
        }
        let node = u16_at(advert, 0);
        let scope = scope(self.cluster, self.generation);
        if advert[2..7] != scope || !contains(self.members, node) {
            return Err(Error::Roster);
        }
        let public_key: &[u8; ML_KEM_512_PUBLIC_KEY_BYTES] = advert
            [7..7 + ML_KEM_512_PUBLIC_KEY_BYTES]
            .try_into()
            .map_err(|_| Error::Malformed)?;
        // What the digest of the advertised set holds for the sender: its
        // key and, for a committed key, the value it drew for the attempt.
        // That value is not authenticated here. It takes effect through the
        // digest, which every bundle signature covers.
        let commitment = directory.key_commitment(node)?;
        let evidence = &advert[ADVERT_FIXED_BYTES..];
        let (drawn, path) = match commitment {
            Some(_) => evidence
                .split_at_checked(MASK_KEY_NONCE_BYTES)
                .ok_or(Error::Authentication)?,
            None => (&[][..], evidence),
        };
        let key_hash = hash(&[PUBLIC_LABEL, public_key, drawn]);
        if node == self.id {
            // A relay that broadcasts every advertisement also returns this
            // sensor's own, at any time. It is harmless if unmodified.
            return if key_hash == self.own_key_hash {
                Ok(AdvertOutcome::Own)
            } else {
                Err(Error::Authentication)
            };
        }
        if self.advert_digest.is_some() {
            return Err(Error::InvalidState);
        }
        if contains(self.advertised, node) {
            return Err(Error::Duplicate);
        }
        // The sender's certificate says how its key is authenticated.
        match commitment {
            Some(commitment) => {
                if !commitment.verify(node, self.generation, public_key, path) {
                    return Err(Error::Authentication);
                }
            }
            None => signatures
                .verify(
                    directory.verifying_key(node)?,
                    &[
                        ADVERT_LABEL,
                        &scope,
                        &node.to_le_bytes(),
                        &(ML_KEM_512_PUBLIC_KEY_BYTES as u32).to_le_bytes(),
                        public_key,
                    ],
                    path,
                )
                .map_err(|_| Error::Authentication)?,
        }
        if node > self.id {
            let rank = (self.higher() & (bit(node) - 1)).count_ones() as usize;
            let entry = BUNDLE_HEADER_BYTES + rank * BUNDLE_ENTRY_BYTES;
            bundle[entry..entry + 2].copy_from_slice(&node.to_le_bytes());
            let ciphertext: &mut [u8; ML_KEM_512_CIPHERTEXT_BYTES] = (&mut bundle
                [entry + 2..entry + BUNDLE_ENTRY_BYTES])
                .try_into()
                .map_err(|_| Error::Capacity)?;
            store.encapsulate_to(node, public_key, ciphertext)?;
        }
        self.key_hashes[usize::from(node) - 1] = key_hash;
        self.advertised |= bit(node);
        if self.advertised != self.members & !bit(self.id) {
            return Ok(AdvertOutcome::Pending);
        }
        let outcome = self.complete_adverts(directory, store, signatures, bundle);
        if outcome.is_err() {
            // Roots may be staged for some peers and the bundle is unsigned:
            // neither delivering nor confirming may go on from here.
            self.failed = true;
        }
        outcome
    }

    fn complete_adverts<D, K, S>(
        &mut self,
        directory: &D,
        store: &mut K,
        signatures: &mut S,
        bundle: &mut [u8],
    ) -> Result<AdvertOutcome>
    where
        D: PeerDirectory,
        K: MaskKeyStore,
        S: JoinSignatures,
    {
        let id = self.id;
        let scope = scope(self.cluster, self.generation);
        // The digest of the whole advertisement set, in roster order. Both
        // ends of every pair must have seen the same set of keys.
        let mut hasher = AsconHash256::new();
        hasher.update(ADVERTS_LABEL);
        hasher.update(scope);
        for member in ids(self.members) {
            hasher.update(member.to_le_bytes());
            hasher.update(if member == id {
                &self.own_key_hash
            } else {
                &self.key_hashes[usize::from(member) - 1]
            });
        }
        let advert_digest: Digest = hasher.finalize().into();
        self.advert_digest = Some(advert_digest);

        let recipients = self.bundle_recipients();
        if recipients == 0 {
            return Ok(AdvertOutcome::Complete { bundle_len: 0 });
        }
        bundle[..2].copy_from_slice(&id.to_le_bytes());
        bundle[2..7].copy_from_slice(&scope);
        bundle[7] = recipients as u8;
        for (rank, peer) in ids(self.higher()).enumerate() {
            let entry = BUNDLE_HEADER_BYTES + rank * BUNDLE_ENTRY_BYTES;
            let ciphertext = &bundle[entry + 2..entry + BUNDLE_ENTRY_BYTES];
            let transcript = self.transcript(directory, &advert_digest, id, peer, ciphertext)?;
            store.stage_root(peer, &transcript, id, peer)?;
            self.transcripts[usize::from(peer) - 1] = transcript;
            self.awaiting_confirm |= bit(peer);
            self.rooted |= bit(peer);
            let signed = &mut self.signed_digests[rank];
            signed[..2].copy_from_slice(&peer.to_le_bytes());
            signed[2..].copy_from_slice(&hash(&[CIPHERTEXT_LABEL, ciphertext]));
        }
        let signature_at = BUNDLE_HEADER_BYTES + recipients * BUNDLE_ENTRY_BYTES + 2;
        let signature_len = signatures.sign(
            &[
                BUNDLE_LABEL,
                &scope,
                &id.to_le_bytes(),
                &advert_digest,
                &[recipients as u8],
                self.signed_digests[..recipients].as_flattened(),
            ],
            &mut bundle[signature_at..],
        )?;
        if signature_len > ML_DSA_44_SIGNATURE_BYTES {
            return Err(Error::Capacity);
        }
        bundle[signature_at - 2..signature_at]
            .copy_from_slice(&(signature_len as u16).to_le_bytes());
        Ok(AdvertOutcome::Complete {
            bundle_len: signature_at + signature_len,
        })
    }

    /// Accepts the ciphertext a lower-numbered peer addressed to this
    /// sensor and writes the key confirmation into `confirm`. The sender's
    /// signature over its digest list is verified, against this sensor's
    /// own view of the advertised keys, before the generation key is used.
    pub fn accept_delivery<D, K, S>(
        &mut self,
        delivery: &[u8],
        directory: &D,
        store: &mut K,
        signatures: &mut S,
        confirm: &mut [u8; MASK_KEY_CONFIRM_BYTES],
    ) -> Result<()>
    where
        D: PeerDirectory,
        K: MaskKeyStore,
        S: JoinSignatures,
    {
        self.check_store(store)?;
        let advert_digest = self.advert_digest.ok_or(Error::InvalidState)?;
        if delivery.len() < DELIVERY_FIXED_BYTES + 2 {
            return Err(Error::Malformed);
        }
        let count = usize::from(delivery[DELIVERY_FIXED_BYTES - 1]);
        let digests_end = DELIVERY_FIXED_BYTES + count * DIGEST_ENTRY_BYTES;
        if count >= MAX_MEMBERS
            || delivery.len() < digests_end + 2
            || delivery.len() != digests_end + 2 + usize::from(u16_at(delivery, digests_end))
        {
            return Err(Error::Malformed);
        }
        let sender = u16_at(delivery, 0);
        let recipient = u16_at(delivery, 2);
        let scope = scope(self.cluster, self.generation);
        if delivery[4..9] != scope
            || recipient != self.id
            || sender >= self.id
            || !contains(self.members, sender)
        {
            return Err(Error::Roster);
        }
        if contains(self.rooted, sender) {
            return Err(Error::Duplicate);
        }
        let ciphertext: &[u8; ML_KEM_512_CIPHERTEXT_BYTES] = delivery
            [9..9 + ML_KEM_512_CIPHERTEXT_BYTES]
            .try_into()
            .map_err(|_| Error::Malformed)?;
        let digests = &delivery[DELIVERY_FIXED_BYTES..digests_end];
        let ciphertext_digest = hash(&[CIPHERTEXT_LABEL, ciphertext]);
        let mut listed = 0;
        let mut matches = false;
        for entry in digests.chunks_exact(DIGEST_ENTRY_BYTES) {
            if u16_at(entry, 0) == self.id {
                listed += 1;
                matches = entry[2..] == ciphertext_digest;
            }
        }
        if listed != 1 || !matches {
            return Err(Error::Authentication);
        }
        signatures
            .verify(
                directory.verifying_key(sender)?,
                &[
                    BUNDLE_LABEL,
                    &scope,
                    &sender.to_le_bytes(),
                    &advert_digest,
                    &[count as u8],
                    digests,
                ],
                &delivery[digests_end + 2..],
            )
            .map_err(|_| Error::Authentication)?;
        let transcript = self.transcript(directory, &advert_digest, sender, self.id, ciphertext)?;
        // Nothing below leaves this state machine changed on failure: a
        // repeated delivery decapsulates again and replaces the staged root.
        store.decapsulate_from(sender, ciphertext)?;
        store.stage_root(sender, &transcript, sender, self.id)?;
        let tag = confirm_tag(store, sender, &transcript)?;
        self.rooted |= bit(sender);
        confirm[..2].copy_from_slice(&self.id.to_le_bytes());
        confirm[2..4].copy_from_slice(&sender.to_le_bytes());
        confirm[4..9].copy_from_slice(&scope);
        confirm[9..].copy_from_slice(&tag);
        Ok(())
    }

    /// Verifies key confirmation from a higher-numbered peer.
    pub fn accept_confirm<K: MaskKeyStore>(&mut self, confirm: &[u8], store: &mut K) -> Result<()> {
        self.check_store(store)?;
        if confirm.len() != MASK_KEY_CONFIRM_BYTES {
            return Err(Error::Malformed);
        }
        let sender = u16_at(confirm, 0);
        if confirm[4..9] != scope(self.cluster, self.generation) || u16_at(confirm, 2) != self.id {
            return Err(Error::Roster);
        }
        if !contains(self.awaiting_confirm, sender) {
            return Err(Error::InvalidState);
        }
        let expected = confirm_tag(store, sender, &self.transcripts[usize::from(sender) - 1])?;
        if !ct_eq(&expected, &confirm[9..]) {
            return Err(Error::Authentication);
        }
        self.awaiting_confirm &= !bit(sender);
        Ok(())
    }

    /// True once a root exists with every peer and every peer this sensor
    /// encapsulated to has confirmed.
    pub fn is_complete(&self) -> bool {
        self.rooted == self.members & !bit(self.id) && self.awaiting_confirm == 0
    }

    /// Completes establishment: requires [`is_complete`](Self::is_complete),
    /// destroys the generation key, checks that it is gone, for a committed
    /// sensor has the store retire it and checks that too, and only then
    /// commits the staged roots, which the store exposes for aggregation
    /// from here on, and checks that the store now holds a root for every
    /// peer and no other. If erasure or retirement fails nothing is exposed,
    /// and the same holds if the commit fails, provided the store's commit
    /// is all or none as [`MaskKeyStore::commit_roots`] requires: the check
    /// of what the store holds comes after the commit and cannot undo a
    /// partial one. `finish` may be called again or the generation aborted. For a committed sensor a failure after the key was retired
    /// leaves one way forward: `finish` again. Its key for this generation
    /// is gone, so after an abort it takes part again from the next
    /// generation.
    pub fn finish<K: MaskKeyStore>(&mut self, store: &mut K) -> Result<()> {
        self.check_store(store)?;
        if !self.is_complete() {
            return Err(Error::InvalidState);
        }
        store.erase_mask_key()?;
        if !store.mask_key_erased()? {
            return Err(Error::KeyErasure);
        }
        if self.committed {
            store.retire_mask_key()?;
            if !store.mask_key_retired()? {
                return Err(Error::KeyErasure);
            }
        }
        store.commit_roots()?;
        if store.peers() != self.members & !bit(self.id) {
            return Err(Error::InvalidState);
        }
        self.closed = true;
        Ok(())
    }

    /// Abandons establishment: destroys the staged roots and the generation
    /// key. Accepted in every state before a successful `finish`, and may be
    /// repeated. Once another attempt has begun on the same store it is
    /// refused, so that an old state machine cannot destroy the new
    /// attempt's key and roots.
    pub fn abort<K: MaskKeyStore>(&mut self, store: &mut K) -> Result<()> {
        self.check_owner(store)?;
        if self.closed && !self.failed {
            return Err(Error::InvalidState);
        }
        self.closed = true;
        self.failed = true;
        store.discard_staged_roots()?;
        store.erase_mask_key()?;
        if !store.mask_key_erased()? {
            return Err(Error::KeyErasure);
        }
        Ok(())
    }
}

/// Key-confirmation tag over the transcript, under a key derived from the
/// staged pairwise root inside the store.
fn confirm_tag<K: MaskKeyStore>(store: &mut K, peer: u16, transcript: &Digest) -> Result<Digest> {
    let mut key = [0u8; 32];
    store.derive_staged(
        peer,
        &[KDF_LABEL, &[CONFIRM_LABEL.len() as u8], CONFIRM_LABEL],
        &mut key,
    )?;
    let tag = hash(&[
        MAC_LABEL,
        &key,
        &[CONFIRM_LABEL.len() as u8],
        CONFIRM_LABEL,
        transcript,
    ]);
    key.zeroize();
    Ok(tag)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::RootTable;

    /// A toy key-encapsulation mechanism for the core's own tests: correct,
    /// deterministic and not secure. The host suite uses ML-KEM-512.
    pub struct ToyStore<const M: usize> {
        pub table: RootTable<M>,
        seed: u8,
        counter: u8,
        secret: Option<[u8; 32]>,
        pending: [Option<[u8; 32]>; M],
        pub staged: StagedRoots<M>,
        attempt: u32,
        pub erase_works: bool,
        /// Fault injection: key generation fails.
        pub fail_generate: bool,
        /// Fault injection: staging the root of this peer fails.
        pub fail_stage_for: Option<u16>,
        /// Fault injection: the next derivation from a staged root fails.
        pub fail_derive_once: bool,
        /// Fault injection: retiring the generation key fails.
        pub fail_retire: bool,
        /// Fault injection: retiring reports success and does nothing.
        pub retire_is_void: bool,
        /// How often the generation key was retired, and whether at any of
        /// those times the key was still present or a root already
        /// committed.
        pub retired: u32,
        pub retired_too_early: bool,
        pub retired_too_late: bool,
        /// The sensor's keys are committed: one key per generation, the
        /// same in every attempt, until it is retired.
        pub committed: bool,
        pub generation_retired: bool,
        nonces: u8,
        /// Fault injection: the random source returns zeros.
        pub zero_nonce: bool,
        /// Fault injection: the store says it holds no committed keys.
        pub denies_commitment: bool,
    }

    /// The committed toy key of `node` for `generation`.
    pub fn toy_committed_secret(node: u16, generation: u32) -> [u8; 32] {
        hash(&[
            b"toy-committed",
            &node.to_le_bytes(),
            &generation.to_le_bytes(),
        ])
    }

    /// The sibling of every committed toy key: its tree has height one and
    /// holds the key of one generation and a void leaf.
    pub fn toy_sibling() -> Digest {
        hash(&[b"EPICWSN-v1/merkle-void"])
    }

    /// The commitment of `node` to its toy key for `generation` alone.
    pub fn toy_commitment(node: u16, generation: u32) -> KeyCommitment {
        let leaf = crate::merkle_leaf(&[
            b"EPICWSN-v1/mask-key-leaf",
            &node.to_le_bytes(),
            &generation.to_le_bytes(),
            &public_of(&toy_committed_secret(node, generation)),
        ]);
        KeyCommitment {
            first_generation: generation,
            height: 1,
            root: crate::merkle_root_from_path(&leaf, 0, &toy_sibling()).unwrap(),
        }
    }

    fn public_of(secret: &[u8; 32]) -> [u8; ML_KEM_512_PUBLIC_KEY_BYTES] {
        let mut public = [0u8; ML_KEM_512_PUBLIC_KEY_BYTES];
        xof_keyed(secret, &[b"toy-public"], &mut public);
        public
    }

    impl<const M: usize> ToyStore<M> {
        pub fn new(cluster: u8, generation: u32, node: u16) -> Self {
            Self {
                table: RootTable::new(cluster, generation, node).unwrap(),
                seed: node as u8,
                counter: 0,
                secret: None,
                pending: [None; M],
                staged: StagedRoots::new(),
                attempt: 0,
                erase_works: true,
                fail_generate: false,
                fail_stage_for: None,
                fail_derive_once: false,
                fail_retire: false,
                retire_is_void: false,
                retired: 0,
                retired_too_early: false,
                retired_too_late: false,
                committed: false,
                generation_retired: false,
                nonces: 0,
                zero_nonce: false,
                denies_commitment: false,
            }
        }
    }

    impl<const M: usize> PairwiseRoots for ToyStore<M> {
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

    impl<const M: usize> MaskKeyStore for ToyStore<M> {
        fn generate_mask_key(
            &mut self,
            public_key: &mut [u8; ML_KEM_512_PUBLIC_KEY_BYTES],
        ) -> Result<()> {
            let secret = if self.committed {
                if self.generation_retired {
                    return Err(Error::InvalidState);
                }
                toy_committed_secret(self.node(), self.generation())
            } else {
                hash(&[
                    b"toy-secret",
                    &[self.seed],
                    &self.generation().to_le_bytes(),
                    &self.attempt.to_le_bytes(),
                ])
            };
            *public_key = public_of(&secret);
            self.secret = Some(secret);
            self.attempt += 1;
            if self.fail_generate {
                return Err(Error::InvalidState);
            }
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
            self.counter += 1;
            let random = hash(&[b"toy-random", &[self.seed, self.counter]]);
            // The ciphertext carries the randomness under a pad only the key
            // holder can rebuild; the shared secret binds both.
            let mut pad = [0u8; 32];
            xof_keyed(peer_public_key, &[b"toy-pad"], &mut pad);
            ciphertext.fill(0x5c);
            for (out, (r, p)) in ciphertext.iter_mut().zip(random.iter().zip(&pad)) {
                *out = r ^ p;
            }
            self.pending[usize::from(peer) - 1] = Some(hash(&[b"toy-shared", &random]));
            Ok(())
        }

        fn decapsulate_from(
            &mut self,
            peer: u16,
            ciphertext: &[u8; ML_KEM_512_CIPHERTEXT_BYTES],
        ) -> Result<()> {
            let secret = self.secret.ok_or(Error::InvalidState)?;
            let mut pad = [0u8; 32];
            xof_keyed(&public_of(&secret), &[b"toy-pad"], &mut pad);
            let mut random = [0u8; 32];
            for (out, (c, p)) in random.iter_mut().zip(ciphertext.iter().zip(&pad)) {
                *out = c ^ p;
            }
            self.pending[usize::from(peer) - 1] = Some(hash(&[b"toy-shared", &random]));
            Ok(())
        }

        fn stage_root(
            &mut self,
            peer: u16,
            transcript: &Digest,
            low: u16,
            high: u16,
        ) -> Result<()> {
            if self.fail_stage_for == Some(peer) {
                return Err(Error::InvalidState);
            }
            let shared = self.pending[usize::from(peer) - 1]
                .take()
                .ok_or(Error::InvalidState)?;
            self.staged
                .stage(peer, &derive_pairwise_root(&shared, transcript, low, high))
        }

        fn derive_staged(&mut self, peer: u16, parts: &[&[u8]], output: &mut [u8]) -> Result<()> {
            if core::mem::take(&mut self.fail_derive_once) {
                return Err(Error::InvalidState);
            }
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
            if self.erase_works {
                self.secret = None;
                self.pending = [None; M];
            }
            Ok(())
        }

        fn mask_key_erased(&self) -> Result<bool> {
            Ok(self.secret.is_none())
        }

        fn commits_mask_keys(&self) -> bool {
            self.committed && !self.denies_commitment
        }

        fn mask_key_nonce(&mut self, nonce: &mut [u8; MASK_KEY_NONCE_BYTES]) -> Result<()> {
            if !self.committed {
                return Err(Error::InvalidState);
            }
            if self.zero_nonce {
                nonce.fill(0);
                return Ok(());
            }
            self.nonces += 1;
            nonce.copy_from_slice(
                &hash(&[b"toy-nonce", &[self.seed, self.nonces]])[..MASK_KEY_NONCE_BYTES],
            );
            Ok(())
        }

        fn mask_key_path(&mut self, path: &mut [u8]) -> Result<usize> {
            if !self.committed {
                return Err(Error::InvalidState);
            }
            path.get_mut(..DIGEST_BYTES)
                .ok_or(Error::Capacity)?
                .copy_from_slice(&toy_sibling());
            Ok(DIGEST_BYTES)
        }

        fn retire_mask_key(&mut self) -> Result<()> {
            if !self.committed {
                return Err(Error::InvalidState);
            }
            self.retired += 1;
            self.retired_too_early |= self.secret.is_some();
            self.retired_too_late |= self.table.peers() != 0;
            if self.fail_retire {
                return Err(Error::Storage);
            }
            if !self.retire_is_void {
                self.generation_retired = true;
            }
            Ok(())
        }

        fn mask_key_retired(&self) -> Result<bool> {
            Ok(self.generation_retired)
        }
    }

    /// Directory in which every member's verifying key is one byte, its
    /// identifier, and signatures are keyed hashes under that byte.
    pub struct ToyDirectory {
        pub members: u64,
        pub keys: [[u8; 1]; MAX_MEMBERS],
        /// Members whose certificate commits their keys, and the generation
        /// the commitments are for.
        pub committed: u64,
        pub generation: u32,
    }

    impl ToyDirectory {
        pub fn new(count: u16) -> Self {
            Self {
                members: (1u64 << count) - 1,
                keys: core::array::from_fn(|index| [index as u8 + 1]),
                committed: 0,
                generation: 1,
            }
        }
    }

    impl PeerDirectory for ToyDirectory {
        fn members(&self) -> u64 {
            self.members
        }
        fn verifying_key(&self, node: u16) -> Result<&[u8]> {
            if contains(self.members, node) {
                Ok(&self.keys[usize::from(node) - 1])
            } else {
                Err(Error::Roster)
            }
        }
        fn certificate_digest(&self, node: u16) -> Result<Digest> {
            Ok(hash(&[b"toy-certificate", &node.to_le_bytes()]))
        }
        fn key_commitment(&self, node: u16) -> Result<Option<KeyCommitment>> {
            Ok(contains(self.committed, node).then(|| toy_commitment(node, self.generation)))
        }
    }

    /// Signature service of one sensor in the toy scheme. The second field
    /// injects a fault: the signing call with that countdown at zero fails.
    pub struct ToySigner(pub u8, pub Option<u8>);

    fn toy_signature(key: u8, message: &[&[u8]]) -> Digest {
        let mut hasher = AsconHash256::new();
        hasher.update(b"toy-signature");
        hasher.update([key]);
        for part in message {
            hasher.update(part);
        }
        hasher.finalize().into()
    }

    impl JoinSignatures for ToySigner {
        fn verify(&mut self, key: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<()> {
            if key.len() == 1 && signature == toy_signature(key[0], message) {
                Ok(())
            } else {
                Err(Error::Authentication)
            }
        }

        fn sign(&mut self, message: &[&[u8]], output: &mut [u8]) -> Result<usize> {
            if let Some(left) = self.1 {
                if left == 0 {
                    self.1 = None;
                    return Err(Error::InvalidState);
                }
                self.1 = Some(left - 1);
            }
            output
                .get_mut(..32)
                .ok_or(Error::Capacity)?
                .copy_from_slice(&toy_signature(self.0, message));
            Ok(32)
        }
    }
}

#[cfg(test)]
// The tests index parallel arrays of sensors, stores and buffers.
#[allow(clippy::needless_range_loop)]
mod tests {
    use super::test_support::*;
    use super::*;

    const N: usize = 4;
    const ADVERT: usize = ADVERT_FIXED_BYTES + 32;
    /// The buffer is sized for a real ML-DSA-44 signature; the toy
    /// signature is shorter, and the returned length says so.
    const BUNDLE: usize = mask_key_bundle_len(3);

    struct Net {
        directory: ToyDirectory,
        stores: [ToyStore<8>; N],
        signers: [ToySigner; N],
        sensors: [SensorMaskKeys<8>; N],
        adverts: [[u8; ADVERT]; N],
        /// The advertisement of a sensor with committed keys, which is
        /// longer than a toy-signed one, and the length of each sensor's.
        committed_adverts: [[u8; COMMITTED_ADVERT]; N],
        advert_lens: [usize; N],
        bundles: [[u8; BUNDLE]; N],
        bundle_lens: [usize; N],
    }

    fn begin(generation: u32) -> Net {
        begin_with(generation, 0)
    }

    const COMMITTED_ADVERT: usize = committed_advert_len(1);

    /// A copy of the advertisement of sensor `index + 1`, signed or
    /// committed, and its length.
    fn advert_of(net: &Net, index: usize) -> ([u8; COMMITTED_ADVERT], usize) {
        let mut out = [0u8; COMMITTED_ADVERT];
        let len = net.advert_lens[index];
        if len == ADVERT {
            out[..len].copy_from_slice(&net.adverts[index]);
        } else {
            out.copy_from_slice(&net.committed_adverts[index]);
        }
        (out, len)
    }

    /// As [`begin`], with the certificates of the sensors in `committed`
    /// committing their keys.
    fn begin_with(generation: u32, committed: u64) -> Net {
        let mut directory = ToyDirectory::new(N as u16);
        directory.committed = committed;
        directory.generation = generation;
        let mut stores: [ToyStore<8>; N] = core::array::from_fn(|i| {
            let mut store = ToyStore::new(1, generation, i as u16 + 1);
            store.committed = contains(committed, i as u16 + 1);
            store
        });
        let mut signers: [ToySigner; N] = core::array::from_fn(|i| ToySigner(i as u8 + 1, None));
        let mut adverts = [[0u8; ADVERT]; N];
        let mut committed_adverts = [[0u8; COMMITTED_ADVERT]; N];
        let mut advert_lens = [0usize; N];
        let sensors = core::array::from_fn(|i| {
            let mut out = [0u8; MASK_KEY_ADVERT_BYTES];
            let (sensor, len) =
                SensorMaskKeys::begin(&directory, &mut stores[i], &mut signers[i], &mut out)
                    .unwrap();
            if contains(committed, i as u16 + 1) {
                assert_eq!(len, COMMITTED_ADVERT);
                committed_adverts[i].copy_from_slice(&out[..len]);
            } else {
                assert_eq!(len, ADVERT);
                adverts[i].copy_from_slice(&out[..len]);
            }
            advert_lens[i] = len;
            sensor
        });
        Net {
            directory,
            stores,
            signers,
            sensors,
            adverts,
            committed_adverts,
            advert_lens,
            bundles: [[0; BUNDLE]; N],
            bundle_lens: [0; N],
        }
    }

    /// Delivers every advertisement to every sensor, highest sender first.
    fn advertise(net: &mut Net) {
        for i in 0..N {
            let mut outcome = AdvertOutcome::Pending;
            for j in (0..N).rev() {
                let (advert, len) = advert_of(net, j);
                let accepted = net.sensors[i]
                    .accept_advert(
                        &advert[..len],
                        &net.directory,
                        &mut net.stores[i],
                        &mut net.signers[i],
                        &mut net.bundles[i],
                    )
                    .unwrap();
                // The relay reflects the sensor's own advertisement too.
                assert_eq!(accepted == AdvertOutcome::Own, i == j);
                if i != j {
                    outcome = accepted;
                }
            }
            let AdvertOutcome::Complete { bundle_len } = outcome else {
                panic!("sensor {} did not complete", i + 1);
            };
            let recipients = N - 1 - i;
            assert_eq!(net.sensors[i].bundle_recipients(), recipients);
            assert_eq!(
                bundle_len,
                if recipients == 0 {
                    0
                } else {
                    BUNDLE_HEADER_BYTES + recipients * BUNDLE_ENTRY_BYTES + 2 + 32
                }
            );
            net.bundle_lens[i] = bundle_len;
        }
    }

    /// The delivery a relay cuts out of `sender`'s bundle for `recipient`.
    fn delivery(net: &Net, sender: usize, recipient: usize) -> ([u8; 1024], usize) {
        let bundle = &net.bundles[sender][..net.bundle_lens[sender]];
        let count = usize::from(bundle[7]);
        let mut out = [0u8; 1024];
        out[..2].copy_from_slice(&bundle[..2]);
        out[2..4].copy_from_slice(&(recipient as u16 + 1).to_le_bytes());
        out[4..9].copy_from_slice(&bundle[2..7]);
        let mut at = DELIVERY_FIXED_BYTES;
        for rank in 0..count {
            let entry =
                &bundle[BUNDLE_HEADER_BYTES + rank * BUNDLE_ENTRY_BYTES..][..BUNDLE_ENTRY_BYTES];
            if u16_at(entry, 0) == recipient as u16 + 1 {
                out[9..9 + ML_KEM_512_CIPHERTEXT_BYTES].copy_from_slice(&entry[2..]);
            }
            out[at..at + 2].copy_from_slice(&entry[..2]);
            out[at + 2..at + DIGEST_ENTRY_BYTES]
                .copy_from_slice(&hash(&[CIPHERTEXT_LABEL, &entry[2..]]));
            at += DIGEST_ENTRY_BYTES;
        }
        out[DELIVERY_FIXED_BYTES - 1] = count as u8;
        let signature = &bundle[BUNDLE_HEADER_BYTES + count * BUNDLE_ENTRY_BYTES..];
        out[at..at + signature.len()].copy_from_slice(signature);
        (out, at + signature.len())
    }

    fn establish(net: &mut Net) {
        advertise(net);
        for sender in 0..N {
            for recipient in sender + 1..N {
                let (bytes, len) = delivery(net, sender, recipient);
                let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
                net.sensors[recipient]
                    .accept_delivery(
                        &bytes[..len],
                        &net.directory,
                        &mut net.stores[recipient],
                        &mut net.signers[recipient],
                        &mut confirm,
                    )
                    .unwrap();
                net.sensors[sender]
                    .accept_confirm(&confirm, &mut net.stores[sender])
                    .unwrap();
            }
        }
        for i in 0..N {
            assert!(net.sensors[i].is_complete());
            net.sensors[i].finish(&mut net.stores[i]).unwrap();
            assert_eq!(net.stores[i].mask_key_erased(), Ok(true));
        }
    }

    fn root_fingerprint(net: &mut Net, owner: usize, peer: usize) -> [u8; 16] {
        let mut out = [0u8; 16];
        net.stores[owner]
            .derive(peer as u16 + 1, &[b"fingerprint"], &mut out)
            .unwrap();
        out
    }

    #[test]
    fn object_sizes_match_the_host_size_model() {
        assert_eq!(MASK_KEY_ADVERT_BYTES, 3_229);
        assert_eq!(MASK_KEY_CONFIRM_BYTES, 41);
        // Host model: bundle 2430 + 770 k, delivery 3200 + 34 k.
        assert_eq!(mask_key_bundle_len(31), 2_430 + 770 * 31);
        assert_eq!(mask_key_delivery_len(31), 3_200 + 34 * 31);
        assert_eq!(MAX_MASK_KEY_DELIVERY_BYTES, 5_342);
        const {
            assert!(core::mem::size_of::<SensorMaskKeys<32>>() < 3_300);
            assert!(core::mem::size_of::<SensorMaskKeys<64>>() < 6_500);
        }
    }

    #[test]
    fn every_pair_establishes_one_shared_root_and_the_key_is_erased() {
        let mut net = begin(1);
        establish(&mut net);
        let mut seen = [[0u8; 16]; N * N];
        for a in 0..N {
            for b in a + 1..N {
                let left = root_fingerprint(&mut net, a, b);
                assert_eq!(left, root_fingerprint(&mut net, b, a));
                assert!(!seen.contains(&left), "roots of different pairs collide");
                seen[a * N + b] = left;
            }
        }
        // A second generation yields unrelated roots.
        let mut next = begin(2);
        establish(&mut next);
        assert_ne!(
            root_fingerprint(&mut net, 0, 1),
            root_fingerprint(&mut next, 0, 1)
        );
        // Nothing more is accepted once establishment is finished.
        let advert = net.adverts[1];
        assert_eq!(
            net.sensors[0].accept_advert(
                &advert,
                &net.directory,
                &mut net.stores[0],
                &mut net.signers[0],
                &mut net.bundles[0]
            ),
            Err(Error::InvalidState)
        );
    }

    #[test]
    fn adverts_are_checked_one_by_one_and_the_set_must_be_complete() {
        let mut net = begin(1);
        let (sensor, store, signer) =
            (&mut net.sensors[0], &mut net.stores[0], &mut net.signers[0]);
        let bundle = &mut net.bundles[0];
        let mut accept = |sensor: &mut SensorMaskKeys<8>, advert: &[u8]| {
            sensor.accept_advert(advert, &net.directory, store, signer, bundle)
        };
        // A substituted key, a key signed by another sensor, another
        // generation, a sensor outside the roster, a truncated object.
        let mut substituted = net.adverts[1];
        substituted[20] ^= 1;
        assert_eq!(accept(sensor, &substituted), Err(Error::Authentication));
        let mut relabelled = net.adverts[2];
        relabelled[0] = 2;
        assert_eq!(accept(sensor, &relabelled), Err(Error::Authentication));
        let mut other_generation = net.adverts[1];
        other_generation[3] ^= 1;
        assert_eq!(accept(sensor, &other_generation), Err(Error::Roster));
        let mut outsider = net.adverts[1];
        outsider[0] = 9;
        assert_eq!(accept(sensor, &outsider), Err(Error::Roster));
        assert_eq!(
            accept(sensor, &net.adverts[1][..ADVERT - 1]),
            Err(Error::Malformed)
        );
        // A reflected copy of the sensor's own advertisement is harmless
        // unless it was altered.
        assert_eq!(accept(sensor, &net.adverts[0]), Ok(AdvertOutcome::Own));
        let mut altered = net.adverts[0];
        altered[100] ^= 1;
        assert_eq!(accept(sensor, &altered), Err(Error::Authentication));

        assert_eq!(accept(sensor, &net.adverts[1]), Ok(AdvertOutcome::Pending));
        assert_eq!(accept(sensor, &net.adverts[1]), Err(Error::Duplicate));
        assert_eq!(accept(sensor, &net.adverts[3]), Ok(AdvertOutcome::Pending));
        // With one advertisement withheld nothing is derived or signed.
        assert!(!sensor.is_complete());
        let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
        assert_eq!(
            sensor.accept_delivery(&[0; 3300], &net.directory, store, signer, &mut confirm),
            Err(Error::InvalidState)
        );
        assert_eq!(sensor.finish(store), Err(Error::InvalidState));
        assert_eq!((store.peers(), store.staged.peers()), (0, 0));
        assert!(matches!(
            sensor.accept_advert(&net.adverts[2], &net.directory, store, signer, bundle),
            Ok(AdvertOutcome::Complete { .. })
        ));
        // The roots exist, staged: aggregation cannot see them yet.
        assert_eq!((store.peers(), store.staged.peers()), (0, 0b1110));
    }

    #[test]
    fn a_relay_cannot_substitute_redirect_or_replay_a_ciphertext() {
        let mut net = begin(1);
        advertise(&mut net);
        let (good, len) = delivery(&net, 0, 2);
        let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
        let mut accept = |net: &mut Net, recipient: usize, bytes: &[u8]| {
            net.sensors[recipient].accept_delivery(
                bytes,
                &net.directory,
                &mut net.stores[recipient],
                &mut net.signers[recipient],
                &mut confirm,
            )
        };
        // A swapped ciphertext; the same with the digest list repaired; a
        // delivery redirected to another sensor; one from a higher sender;
        // one for another generation; a truncated one.
        let mut swapped = good;
        swapped[40] ^= 1;
        assert_eq!(
            accept(&mut net, 2, &swapped[..len]),
            Err(Error::Authentication)
        );
        let repaired_digest = hash(&[CIPHERTEXT_LABEL, &swapped[9..9 + 768]]);
        let slot = DELIVERY_FIXED_BYTES + DIGEST_ENTRY_BYTES + 2;
        swapped[slot..slot + 32].copy_from_slice(&repaired_digest);
        assert_eq!(
            accept(&mut net, 2, &swapped[..len]),
            Err(Error::Authentication)
        );
        assert_eq!(accept(&mut net, 3, &good[..len]), Err(Error::Roster));
        let mut redirected = good;
        redirected[2] = 4;
        assert_eq!(
            accept(&mut net, 3, &redirected[..len]),
            Err(Error::Authentication)
        );
        let (from_higher, higher_len) = delivery(&net, 2, 3);
        let mut reversed = from_higher;
        reversed[2] = 2;
        assert_eq!(
            accept(&mut net, 1, &reversed[..higher_len]),
            Err(Error::Roster)
        );
        let mut other_generation = good;
        other_generation[5] ^= 1;
        assert_eq!(
            accept(&mut net, 2, &other_generation[..len]),
            Err(Error::Roster)
        );
        assert_eq!(accept(&mut net, 2, &good[..len - 1]), Err(Error::Malformed));
        assert_eq!(
            (net.stores[2].peers(), net.stores[2].staged.peers()),
            (0, 0b1000),
            "only the root it encapsulated for, and that one staged"
        );

        assert_eq!(accept(&mut net, 2, &good[..len]), Ok(()));
        assert_eq!(accept(&mut net, 2, &good[..len]), Err(Error::Duplicate));
    }

    #[test]
    fn confirmation_is_required_bound_to_the_pair_and_cannot_be_forged() {
        let mut net = begin(1);
        advertise(&mut net);
        let (bytes, len) = delivery(&net, 0, 1);
        let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
        net.sensors[1]
            .accept_delivery(
                &bytes[..len],
                &net.directory,
                &mut net.stores[1],
                &mut net.signers[1],
                &mut confirm,
            )
            .unwrap();
        // Sensor 1 has roots with all three peers but no confirmation yet.
        assert!(!net.sensors[0].is_complete());
        assert_eq!(
            net.sensors[0].finish(&mut net.stores[0]),
            Err(Error::InvalidState)
        );

        let mut forged = confirm;
        forged[20] ^= 1;
        assert_eq!(
            net.sensors[0].accept_confirm(&forged, &mut net.stores[0]),
            Err(Error::Authentication)
        );
        let mut misaddressed = confirm;
        misaddressed[2] = 3;
        assert_eq!(
            net.sensors[0].accept_confirm(&misaddressed, &mut net.stores[0]),
            Err(Error::Roster)
        );
        // The tag of the pair (1, 2) does not confirm the pair (1, 3).
        let mut relabelled = confirm;
        relabelled[0] = 3;
        assert_eq!(
            net.sensors[0].accept_confirm(&relabelled, &mut net.stores[0]),
            Err(Error::Authentication)
        );
        assert_eq!(
            net.sensors[0].accept_confirm(&confirm[..40], &mut net.stores[0]),
            Err(Error::Malformed)
        );
        assert_eq!(
            net.sensors[0].accept_confirm(&confirm, &mut net.stores[0]),
            Ok(())
        );
        assert_eq!(
            net.sensors[0].accept_confirm(&confirm, &mut net.stores[0]),
            Err(Error::InvalidState)
        );
        // A confirmation addressed to another sensor is refused as such,
        // and a sensor that encapsulated nothing awaits none.
        assert_eq!(
            net.sensors[3].accept_confirm(&confirm, &mut net.stores[3]),
            Err(Error::Roster)
        );
        let mut unexpected = confirm;
        unexpected[2] = 4;
        assert_eq!(
            net.sensors[3].accept_confirm(&unexpected, &mut net.stores[3]),
            Err(Error::InvalidState)
        );
    }

    #[test]
    fn roots_are_invisible_to_aggregation_until_every_pair_is_confirmed() {
        // The relay delivers sensor 1's ciphertext to sensor 3 and withholds
        // sensor 2's. Sensor 3 holds staged roots with 1 and 4 and nothing
        // an aggregation round could be started on.
        let mut net = begin(1);
        advertise(&mut net);
        let (bytes, len) = delivery(&net, 0, 2);
        let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
        net.sensors[2]
            .accept_delivery(
                &bytes[..len],
                &net.directory,
                &mut net.stores[2],
                &mut net.signers[2],
                &mut confirm,
            )
            .unwrap();
        assert_eq!(
            net.sensors[2].finish(&mut net.stores[2]),
            Err(Error::InvalidState)
        );
        assert_eq!(net.stores[2].staged.peers(), 0b1001);
        assert_eq!(net.stores[2].peers(), 0);
        assert!(crate::SensorSecAgg::<8>::new(&net.stores[2], 3).is_err());
        let mut out = [0u8; 16];
        assert_eq!(
            net.stores[2].derive(1, &[b"mask"], &mut out),
            Err(Error::Roster)
        );
        // Unconfirmed roots on the encapsulating side are staged as well.
        assert_eq!(
            (net.stores[0].peers(), net.stores[0].staged.peers()),
            (0, 0b1110)
        );
        // Abort destroys what was staged, and the store can begin again.
        net.sensors[2].abort(&mut net.stores[2]).unwrap();
        assert_eq!(net.stores[2].staged.peers(), 0);
        assert_eq!(net.stores[2].mask_key_erased(), Ok(true));
        let mut advert = [0u8; MASK_KEY_ADVERT_BYTES];
        assert!(
            SensorMaskKeys::<8>::begin(
                &net.directory,
                &mut net.stores[2],
                &mut net.signers[2],
                &mut advert
            )
            .is_ok()
        );
    }

    #[test]
    fn a_reset_mid_establishment_leaves_no_usable_root() {
        // The state machine is lost with staged roots behind the store. The
        // next attempt starts from nothing.
        let mut net = begin(1);
        advertise(&mut net);
        assert_eq!(net.stores[0].staged.peers(), 0b1110);
        let mut advert = [0u8; MASK_KEY_ADVERT_BYTES];
        let (fresh, _) = SensorMaskKeys::<8>::begin(
            &net.directory,
            &mut net.stores[0],
            &mut net.signers[0],
            &mut advert,
        )
        .unwrap();
        assert_eq!(
            (net.stores[0].peers(), net.stores[0].staged.peers()),
            (0, 0)
        );
        assert!(!fresh.is_complete());
    }

    #[test]
    fn a_fault_while_completing_the_bundle_is_fatal_and_abort_recovers() {
        // The signature service fails on the bundle (its first signature
        // was the advertisement).
        let mut net = begin(1);
        net.signers[0].1 = Some(0);
        let mut last = Ok(AdvertOutcome::Pending);
        for j in 1..N {
            last = net.sensors[0].accept_advert(
                &net.adverts[j],
                &net.directory,
                &mut net.stores[0],
                &mut net.signers[0],
                &mut net.bundles[0],
            );
        }
        assert_eq!(last, Err(Error::InvalidState));
        fatal_then_recoverable(&mut net, 0);

        // The store fails while staging the second of three roots.
        let mut net = begin(1);
        net.stores[0].fail_stage_for = Some(3);
        let mut last = Ok(AdvertOutcome::Pending);
        for j in 1..N {
            last = net.sensors[0].accept_advert(
                &net.adverts[j],
                &net.directory,
                &mut net.stores[0],
                &mut net.signers[0],
                &mut net.bundles[0],
            );
        }
        assert_eq!(last, Err(Error::InvalidState));
        assert_eq!(net.stores[0].staged.peers(), 0b0010, "a prefix was staged");
        net.stores[0].fail_stage_for = None;
        fatal_then_recoverable(&mut net, 0);
    }

    /// After a fatal completion: nothing is accepted, nothing is confirmed
    /// to a lower peer, nothing is visible, and abort clears the store.
    fn fatal_then_recoverable(net: &mut Net, i: usize) {
        let advert = net.adverts[1];
        assert_eq!(
            net.sensors[i].accept_advert(
                &advert,
                &net.directory,
                &mut net.stores[i],
                &mut net.signers[i],
                &mut net.bundles[i],
            ),
            Err(Error::InvalidState)
        );
        let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
        assert_eq!(
            net.sensors[i].accept_delivery(
                &[0; 3300],
                &net.directory,
                &mut net.stores[i],
                &mut net.signers[i],
                &mut confirm,
            ),
            Err(Error::InvalidState)
        );
        assert_eq!(
            net.sensors[i].accept_confirm(&confirm, &mut net.stores[i]),
            Err(Error::InvalidState)
        );
        assert_eq!(
            net.sensors[i].finish(&mut net.stores[i]),
            Err(Error::InvalidState)
        );
        assert_eq!(net.stores[i].peers(), 0);
        net.sensors[i].abort(&mut net.stores[i]).unwrap();
        assert_eq!(net.stores[i].staged.peers(), 0);
        assert_eq!(net.stores[i].mask_key_erased(), Ok(true));
        let mut advert = [0u8; MASK_KEY_ADVERT_BYTES];
        assert!(
            SensorMaskKeys::<8>::begin(
                &net.directory,
                &mut net.stores[i],
                &mut net.signers[i],
                &mut advert
            )
            .is_ok()
        );
    }

    #[test]
    fn a_transient_store_fault_on_a_delivery_can_be_retried() {
        let mut net = begin(1);
        advertise(&mut net);
        let (bytes, len) = delivery(&net, 0, 1);
        let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
        net.stores[1].fail_derive_once = true;
        let accept = |net: &mut Net, confirm: &mut [u8; MASK_KEY_CONFIRM_BYTES]| {
            net.sensors[1].accept_delivery(
                &bytes[..len],
                &net.directory,
                &mut net.stores[1],
                &mut net.signers[1],
                confirm,
            )
        };
        assert_eq!(accept(&mut net, &mut confirm), Err(Error::InvalidState));
        assert_eq!(accept(&mut net, &mut confirm), Ok(()));
        assert_eq!(accept(&mut net, &mut confirm), Err(Error::Duplicate));
        assert_eq!(
            net.sensors[0].accept_confirm(&confirm, &mut net.stores[0]),
            Ok(())
        );
    }

    #[test]
    fn establishment_covers_identifiers_up_to_sixty_four() {
        // Roster {1, 63, 64} on the largest state machine.
        let mut directory = ToyDirectory::new(1);
        directory.members = 1 | 1 << 62 | 1 << 63;
        let nodes = [1u16, 63, 64];
        let mut stores: [ToyStore<64>; 3] = core::array::from_fn(|i| ToyStore::new(1, 1, nodes[i]));
        let mut signers: [ToySigner; 3] = core::array::from_fn(|i| ToySigner(nodes[i] as u8, None));
        let mut adverts = [[0u8; ADVERT]; 3];
        let mut sensors: [SensorMaskKeys<64>; 3] = core::array::from_fn(|i| {
            let mut out = [0u8; MASK_KEY_ADVERT_BYTES];
            let (sensor, len) =
                SensorMaskKeys::begin(&directory, &mut stores[i], &mut signers[i], &mut out)
                    .unwrap();
            adverts[i].copy_from_slice(&out[..len]);
            sensor
        });
        let mut bundles = [[0u8; mask_key_bundle_len(2)]; 3];
        let mut lens = [0usize; 3];
        for i in 0..3 {
            for j in 0..3 {
                if let AdvertOutcome::Complete { bundle_len } = sensors[i]
                    .accept_advert(
                        &adverts[j],
                        &directory,
                        &mut stores[i],
                        &mut signers[i],
                        &mut bundles[i],
                    )
                    .unwrap()
                {
                    lens[i] = bundle_len;
                }
            }
        }
        assert_eq!(
            [
                sensors[0].bundle_recipients(),
                sensors[1].bundle_recipients(),
                sensors[2].bundle_recipients()
            ],
            [2, 1, 0]
        );
        assert_eq!(lens[2], 0);
        assert!(lens[0] > lens[1] && lens[1] > 0);
        assert_eq!(stores[0].staged.peers(), 1 << 62 | 1 << 63);
    }

    #[test]
    fn sensors_with_different_views_of_the_adverts_do_not_agree_on_a_root() {
        // Sensor 3 advertises one key to sensor 1 and another to sensor 2;
        // the toy signer lets the test play a compromised sensor 3.
        let mut net = begin(1);
        let mut other = begin(1);
        let mut second_key = [0u8; ML_KEM_512_PUBLIC_KEY_BYTES];
        ToyStore::<8>::new(1, 7, 3)
            .generate_mask_key(&mut second_key)
            .unwrap();
        let mut forged = net.adverts[2];
        forged[7..7 + ML_KEM_512_PUBLIC_KEY_BYTES].copy_from_slice(&second_key);
        let scope = scope(1, 1);
        ToySigner(3, None)
            .sign(
                &[
                    ADVERT_LABEL,
                    &scope,
                    &3u16.to_le_bytes(),
                    &800u32.to_le_bytes(),
                    &second_key,
                ],
                &mut forged[ADVERT_FIXED_BYTES..],
            )
            .unwrap();
        other.adverts[2] = forged;
        advertise(&mut net);
        // In the other view only sensor 2 matters; it accepts the second key
        // because sensor 3 really signed it.
        for j in [0usize, 2, 3] {
            other.sensors[1]
                .accept_advert(
                    &other.adverts[j],
                    &other.directory,
                    &mut other.stores[1],
                    &mut other.signers[1],
                    &mut other.bundles[1],
                )
                .unwrap();
        }
        // Sensor 1 saw the first key set, sensor 2 the second. Sensor 2
        // refuses sensor 1's ciphertext: the signed digest list covers a
        // different advertisement set.
        let (bytes, len) = delivery(&net, 0, 1);
        let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
        assert_eq!(
            other.sensors[1].accept_delivery(
                &bytes[..len],
                &other.directory,
                &mut other.stores[1],
                &mut other.signers[1],
                &mut confirm,
            ),
            Err(Error::Authentication)
        );
    }

    #[test]
    fn the_generation_key_must_be_attested_erased() {
        let mut net = begin(1);
        net.stores[3].erase_works = false;
        establish_all_but_finish(&mut net);
        assert_eq!(
            net.sensors[3].finish(&mut net.stores[3]),
            Err(Error::KeyErasure)
        );
        net.stores[2].erase_works = false;
        assert_eq!(
            net.sensors[2].abort(&mut net.stores[2]),
            Err(Error::KeyErasure)
        );
        assert_eq!(net.sensors[1].abort(&mut net.stores[1]), Ok(()));
        assert_eq!(
            net.sensors[1].finish(&mut net.stores[1]),
            Err(Error::InvalidState)
        );
        // Nothing was committed while the key was alive, and once the store
        // erases, the same calls succeed.
        assert_eq!(net.stores[3].peers(), 0);
        net.stores[3].erase_works = true;
        assert_eq!(net.sensors[3].finish(&mut net.stores[3]), Ok(()));
        assert_eq!(net.stores[3].peers(), 0b0111);
        net.stores[2].erase_works = true;
        assert_eq!(net.sensors[2].abort(&mut net.stores[2]), Ok(()));
        assert_eq!(
            (net.stores[2].peers(), net.stores[2].staged.peers()),
            (0, 0)
        );
        // Abort acts on the sensor's own store only, and not after finish.
        assert_eq!(
            net.sensors[0].abort(&mut net.stores[3]),
            Err(Error::InvalidState)
        );
        assert_eq!(
            net.sensors[3].abort(&mut net.stores[3]),
            Err(Error::InvalidState)
        );
        assert_eq!(net.stores[3].peers(), 0b0111);
    }

    #[test]
    fn a_state_machine_acts_only_on_its_own_attempt() {
        // Sensor 1 has confirmed every pair and not finished. A second
        // attempt then begins on the same store: the key and the staged
        // roots behind it now belong to that attempt.
        let mut net = begin(1);
        establish_all_but_finish(&mut net);
        assert!(net.sensors[0].is_complete());
        let mut advert = [0u8; MASK_KEY_ADVERT_BYTES];
        let (mut second, _) = SensorMaskKeys::<8>::begin(
            &net.directory,
            &mut net.stores[0],
            &mut net.signers[0],
            &mut advert,
        )
        .unwrap();
        for j in 1..N {
            second
                .accept_advert(
                    &net.adverts[j],
                    &net.directory,
                    &mut net.stores[0],
                    &mut net.signers[0],
                    &mut net.bundles[0],
                )
                .unwrap();
        }
        assert_eq!(net.stores[0].staged.peers(), 0b1110, "unconfirmed roots");
        // The first state machine can neither commit them nor destroy them.
        assert_eq!(
            net.sensors[0].finish(&mut net.stores[0]),
            Err(Error::InvalidState)
        );
        assert_eq!(
            net.sensors[0].abort(&mut net.stores[0]),
            Err(Error::InvalidState)
        );
        let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
        assert_eq!(
            net.sensors[0].accept_confirm(&confirm, &mut net.stores[0]),
            Err(Error::InvalidState)
        );
        assert_eq!(net.stores[0].peers(), 0);
        assert_eq!(net.stores[0].staged.peers(), 0b1110);
        assert_eq!(net.stores[0].mask_key_erased(), Ok(false));
        // The second attempt is unconfirmed and cannot finish either.
        assert_eq!(second.finish(&mut net.stores[0]), Err(Error::InvalidState));
        // An aborted state machine cannot reach into a later attempt.
        second.abort(&mut net.stores[0]).unwrap();
        second.abort(&mut net.stores[0]).unwrap();
        let (mut third, _) = SensorMaskKeys::<8>::begin(
            &net.directory,
            &mut net.stores[0],
            &mut net.signers[0],
            &mut advert,
        )
        .unwrap();
        assert_eq!(second.abort(&mut net.stores[0]), Err(Error::InvalidState));
        assert_eq!(net.stores[0].mask_key_erased(), Ok(false));
        third.abort(&mut net.stores[0]).unwrap();
        confirm[0] = 2;
        assert_eq!(
            third.accept_confirm(&confirm, &mut net.stores[0]),
            Err(Error::InvalidState)
        );
    }

    #[test]
    fn finish_exposes_all_roots_or_none() {
        // The store cannot commit: its table already holds a root for one
        // of the peers. Nothing is exposed, the key is gone, and the
        // generation can be aborted.
        let mut net = begin(1);
        establish_all_but_finish(&mut net);
        net.stores[1].table.install(4, &[9; 32]).unwrap();
        assert_eq!(
            net.sensors[1].finish(&mut net.stores[1]),
            Err(Error::Duplicate)
        );
        assert_eq!(net.stores[1].peers(), 0b1000, "only what was there before");
        assert_eq!(net.stores[1].staged.peers(), 0b1101);
        assert_eq!(net.stores[1].mask_key_erased(), Ok(true));
        assert_eq!(
            net.sensors[1].finish(&mut net.stores[1]),
            Err(Error::Duplicate)
        );
        net.sensors[1].abort(&mut net.stores[1]).unwrap();
        assert_eq!(net.stores[1].staged.peers(), 0);
        // A store that lost a staged root commits the rest; finish reports
        // that the set is not the roster and does not close.
        net.stores[2].staged.discard();
        assert_eq!(
            net.sensors[2].finish(&mut net.stores[2]),
            Err(Error::InvalidState)
        );
        assert_eq!(net.stores[2].peers(), 0);
        net.sensors[2].abort(&mut net.stores[2]).unwrap();
    }

    /// For a committed sensor `finish` has the store retire the generation
    /// key after the key is erased and before any root is committed, and
    /// commits nothing until the store reports the key retired. If retiring
    /// fails nothing is exposed and `finish` can be called again. `abort`
    /// does not retire, and a sensor that signs fresh keys is never asked
    /// to.
    #[test]
    fn finish_retires_a_committed_key_between_erasing_it_and_committing_the_roots() {
        // Sensors 2 and 3 commit their keys; 1 and 4 sign.
        let mut net = begin_with(1, 0b0110);
        establish_all_but_finish(&mut net);
        net.stores[1].fail_retire = true;
        assert_eq!(
            net.sensors[1].finish(&mut net.stores[1]),
            Err(Error::Storage)
        );
        assert_eq!(net.stores[1].peers(), 0, "no root without a retired key");
        assert_eq!(net.stores[1].mask_key_erased(), Ok(true));
        assert_eq!(net.stores[1].retired, 1);
        // A store that says it retired the key and did not.
        net.stores[1].fail_retire = false;
        net.stores[1].retire_is_void = true;
        assert_eq!(
            net.sensors[1].finish(&mut net.stores[1]),
            Err(Error::KeyErasure)
        );
        assert_eq!(net.stores[1].peers(), 0);
        net.stores[1].retire_is_void = false;
        net.sensors[1].finish(&mut net.stores[1]).unwrap();
        assert_eq!(net.stores[1].peers(), 0b1101);
        assert_eq!(net.stores[1].retired, 3);
        assert!(!net.stores[1].retired_too_early && !net.stores[1].retired_too_late);
        assert_eq!(net.stores[1].mask_key_retired(), Ok(true));

        // An aborted committed sensor keeps its key for another attempt.
        net.sensors[2].abort(&mut net.stores[2]).unwrap();
        assert_eq!(net.stores[2].retired, 0);
        assert_eq!(net.stores[2].mask_key_retired(), Ok(false));
        // A signing sensor finishes without any retirement.
        net.sensors[0].finish(&mut net.stores[0]).unwrap();
        assert_eq!(net.stores[0].retired, 0);
        assert_eq!(net.stores[0].peers(), 0b1110);
    }

    /// A committed sensor's advertisement carries a value drawn for the
    /// attempt and a path, and a peer accepts the committed key only: a
    /// signed key, another generation's commitment or a changed path are
    /// refused. A store that cannot serve a committed sensor leaves no key.
    #[test]
    fn a_committed_key_is_advertised_and_accepted_by_its_path() {
        let mut net = begin_with(1, 0b0110);
        let len = net.advert_lens[1];
        assert_eq!(
            len,
            ADVERT_FIXED_BYTES + MASK_KEY_NONCE_BYTES + DIGEST_BYTES
        );
        let good = net.committed_adverts[1];
        let mut bundle = [0u8; BUNDLE];
        let mut offer = |net: &mut Net, advert: &[u8]| {
            net.sensors[0].accept_advert(
                advert,
                &net.directory,
                &mut net.stores[0],
                &mut net.signers[0],
                &mut bundle,
            )
        };
        // Every byte of the path matters; the drawn value is not checked
        // here and takes effect through the digest.
        for at in ADVERT_FIXED_BYTES + MASK_KEY_NONCE_BYTES..len {
            let mut changed = good;
            changed[at] ^= 1;
            assert_eq!(
                offer(&mut net, &changed[..len]),
                Err(Error::Authentication),
                "byte {at}"
            );
        }
        // No path, and no room for the drawn value.
        let mut short = good;
        short[ADVERT_FIXED_BYTES - 2..ADVERT_FIXED_BYTES]
            .copy_from_slice(&(MASK_KEY_NONCE_BYTES as u16).to_le_bytes());
        assert_eq!(
            offer(
                &mut net,
                &short[..ADVERT_FIXED_BYTES + MASK_KEY_NONCE_BYTES]
            ),
            Err(Error::Authentication)
        );
        short[ADVERT_FIXED_BYTES - 2..ADVERT_FIXED_BYTES].copy_from_slice(&3u16.to_le_bytes());
        assert_eq!(
            offer(&mut net, &short[..ADVERT_FIXED_BYTES + 3]),
            Err(Error::Authentication)
        );
        // The same key under the sensor's signature.
        let mut signed = [0u8; ADVERT];
        signed[..ADVERT_FIXED_BYTES].copy_from_slice(&good[..ADVERT_FIXED_BYTES]);
        let signature_len = ToySigner(2, None)
            .sign(
                &[
                    ADVERT_LABEL,
                    &good[2..7],
                    &2u16.to_le_bytes(),
                    &(ML_KEM_512_PUBLIC_KEY_BYTES as u32).to_le_bytes(),
                    &good[7..7 + ML_KEM_512_PUBLIC_KEY_BYTES],
                ],
                &mut signed[ADVERT_FIXED_BYTES..],
            )
            .unwrap();
        signed[ADVERT_FIXED_BYTES - 2..ADVERT_FIXED_BYTES]
            .copy_from_slice(&(signature_len as u16).to_le_bytes());
        assert_eq!(
            offer(&mut net, &signed[..ADVERT_FIXED_BYTES + signature_len]),
            Err(Error::Authentication)
        );
        // The directory is what decides: for a commitment to another
        // generation the genuine advertisement fails as well.
        net.directory.generation = 2;
        assert_eq!(offer(&mut net, &good[..len]), Err(Error::Authentication));
        net.directory.generation = 1;
        assert_eq!(offer(&mut net, &good[..len]), Ok(AdvertOutcome::Pending));

        // A second attempt advertises the same key with another drawn value.
        let mut again = [0u8; MASK_KEY_ADVERT_BYTES];
        net.sensors[1].abort(&mut net.stores[1]).unwrap();
        let (_, again_len) = SensorMaskKeys::<8>::begin(
            &net.directory,
            &mut net.stores[1],
            &mut net.signers[1],
            &mut again,
        )
        .unwrap();
        assert_eq!(again_len, len);
        let key = 7..7 + ML_KEM_512_PUBLIC_KEY_BYTES;
        let drawn = ADVERT_FIXED_BYTES..ADVERT_FIXED_BYTES + MASK_KEY_NONCE_BYTES;
        assert_eq!(again[key.clone()], good[key]);
        assert_ne!(again[drawn.clone()], good[drawn]);

        // A store that does not hold committed keys, for a certificate that
        // commits: nothing is advertised and no key is left.
        let mut store = ToyStore::<8>::new(1, 1, 3);
        let mut out = [0u8; MASK_KEY_ADVERT_BYTES];
        assert_eq!(
            SensorMaskKeys::<8>::begin(&net.directory, &mut store, &mut net.signers[2], &mut out)
                .err(),
            Some(Error::InvalidState)
        );
        assert_eq!(store.mask_key_erased(), Ok(true));
    }

    /// The store and the certificate must agree on whether the keys are
    /// committed, and the value drawn for an attempt must not be zeros.
    /// Either fault ends `begin` with nothing advertised and no key left.
    #[test]
    fn a_store_out_of_step_with_the_certificate_does_not_begin() {
        let mut advert = [0u8; MASK_KEY_ADVERT_BYTES];
        let mut signer = ToySigner(2, None);
        let mut directory = ToyDirectory::new(N as u16);
        directory.committed = 0b0010;
        // The certificate commits and the store says it does not.
        let mut store = ToyStore::<8>::new(1, 1, 2);
        store.committed = true;
        store.denies_commitment = true;
        assert_eq!(
            SensorMaskKeys::<8>::begin(&directory, &mut store, &mut signer, &mut advert).err(),
            Some(Error::InvalidState)
        );
        // The store holds committed keys and the directory reports no
        // commitment: the key would be signed and never retired.
        store.denies_commitment = false;
        directory.committed = 0;
        assert_eq!(
            SensorMaskKeys::<8>::begin(&directory, &mut store, &mut signer, &mut advert).err(),
            Some(Error::InvalidState)
        );
        assert_eq!(store.mask_key_attempt(), 0, "no key was generated");
        // A random source that returns zeros.
        directory.committed = 0b0010;
        store.zero_nonce = true;
        assert_eq!(
            SensorMaskKeys::<8>::begin(&directory, &mut store, &mut signer, &mut advert).err(),
            Some(Error::EntropyHealth)
        );
        assert_eq!(store.mask_key_erased(), Ok(true));
        store.zero_nonce = false;
        SensorMaskKeys::<8>::begin(&directory, &mut store, &mut signer, &mut advert).unwrap();
    }

    /// The methods a committed sensor needs refuse by default, so a store
    /// that does not implement them cannot serve one.
    #[test]
    fn the_defaults_of_a_key_store_refuse_committed_keys() {
        struct Plain(ToyStore<8>);
        impl PairwiseRoots for Plain {
            fn cluster(&self) -> u8 {
                self.0.cluster()
            }
            fn generation(&self) -> u32 {
                self.0.generation()
            }
            fn node(&self) -> u16 {
                self.0.node()
            }
            fn peers(&self) -> u64 {
                self.0.peers()
            }
            fn derive(&mut self, peer: u16, parts: &[&[u8]], output: &mut [u8]) -> Result<()> {
                self.0.derive(peer, parts, output)
            }
        }
        impl MaskKeyStore for Plain {
            fn generate_mask_key(
                &mut self,
                public_key: &mut [u8; ML_KEM_512_PUBLIC_KEY_BYTES],
            ) -> Result<()> {
                self.0.generate_mask_key(public_key)
            }
            fn mask_key_attempt(&self) -> u32 {
                self.0.mask_key_attempt()
            }
            fn encapsulate_to(
                &mut self,
                peer: u16,
                peer_public_key: &[u8; ML_KEM_512_PUBLIC_KEY_BYTES],
                ciphertext: &mut [u8; ML_KEM_512_CIPHERTEXT_BYTES],
            ) -> Result<()> {
                self.0.encapsulate_to(peer, peer_public_key, ciphertext)
            }
            fn decapsulate_from(
                &mut self,
                peer: u16,
                ciphertext: &[u8; ML_KEM_512_CIPHERTEXT_BYTES],
            ) -> Result<()> {
                self.0.decapsulate_from(peer, ciphertext)
            }
            fn stage_root(
                &mut self,
                peer: u16,
                transcript: &Digest,
                low: u16,
                high: u16,
            ) -> Result<()> {
                self.0.stage_root(peer, transcript, low, high)
            }
            fn derive_staged(
                &mut self,
                peer: u16,
                parts: &[&[u8]],
                output: &mut [u8],
            ) -> Result<()> {
                self.0.derive_staged(peer, parts, output)
            }
            fn commit_roots(&mut self) -> Result<()> {
                self.0.commit_roots()
            }
            fn discard_staged_roots(&mut self) -> Result<()> {
                self.0.discard_staged_roots()
            }
            fn erase_mask_key(&mut self) -> Result<()> {
                self.0.erase_mask_key()
            }
            fn mask_key_erased(&self) -> Result<bool> {
                self.0.mask_key_erased()
            }
        }
        let mut plain = Plain(ToyStore::new(1, 1, 2));
        assert!(!plain.commits_mask_keys());
        assert_eq!(
            plain.mask_key_nonce(&mut [0u8; MASK_KEY_NONCE_BYTES]),
            Err(Error::InvalidState)
        );
        assert_eq!(
            plain.mask_key_path(&mut [0u8; 64]),
            Err(Error::InvalidState)
        );
        assert_eq!(plain.retire_mask_key(), Err(Error::InvalidState));
        assert_eq!(plain.mask_key_retired(), Ok(false));
        // With a certificate that commits it does not begin; with one that
        // does not, it signs as before.
        let mut directory = ToyDirectory::new(N as u16);
        directory.committed = 0b0010;
        let mut advert = [0u8; MASK_KEY_ADVERT_BYTES];
        let mut signer = ToySigner(2, None);
        assert_eq!(
            SensorMaskKeys::<8>::begin(&directory, &mut plain, &mut signer, &mut advert).err(),
            Some(Error::InvalidState)
        );
        directory.committed = 0;
        let (_, len) =
            SensorMaskKeys::<8>::begin(&directory, &mut plain, &mut signer, &mut advert).unwrap();
        assert_eq!(len, ADVERT);
    }

    /// A bundle signed in an earlier attempt is refused by a committed
    /// sensor that has begun again, although its own key is the same: the
    /// value it drew for the new attempt is in the digest the signature
    /// must cover.
    #[test]
    fn a_committed_sensor_refuses_a_bundle_of_an_earlier_attempt() {
        let mut net = begin_with(1, 0b1111);
        advertise(&mut net);
        let (old_delivery, old_len) = delivery(&net, 0, N - 1);
        // The highest sensor abandons the attempt and begins again. Every
        // other advertisement is replayed to it unchanged.
        net.sensors[N - 1].abort(&mut net.stores[N - 1]).unwrap();
        let mut out = [0u8; MASK_KEY_ADVERT_BYTES];
        let (mut sensor, _) = SensorMaskKeys::<8>::begin(
            &net.directory,
            &mut net.stores[N - 1],
            &mut net.signers[N - 1],
            &mut out,
        )
        .unwrap();
        let mut bundle = [0u8; BUNDLE];
        for j in 0..N - 1 {
            let (advert, len) = advert_of(&net, j);
            sensor
                .accept_advert(
                    &advert[..len],
                    &net.directory,
                    &mut net.stores[N - 1],
                    &mut net.signers[N - 1],
                    &mut bundle,
                )
                .unwrap();
        }
        let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
        assert_eq!(
            sensor.accept_delivery(
                &old_delivery[..old_len],
                &net.directory,
                &mut net.stores[N - 1],
                &mut net.signers[N - 1],
                &mut confirm,
            ),
            Err(Error::Authentication)
        );
        assert!(!sensor.is_complete());
        assert_eq!(
            sensor.finish(&mut net.stores[N - 1]),
            Err(Error::InvalidState)
        );
    }

    #[test]
    fn a_failed_key_generation_leaves_no_generation_key() {
        let directory = ToyDirectory::new(4);
        let mut advert = [0u8; MASK_KEY_ADVERT_BYTES];
        let mut store = ToyStore::<8>::new(1, 1, 1);
        store.fail_generate = true;
        let mut signer = ToySigner(1, None);
        assert_eq!(
            SensorMaskKeys::<8>::begin(&directory, &mut store, &mut signer, &mut advert).err(),
            Some(Error::InvalidState)
        );
        assert_eq!(store.mask_key_erased(), Ok(true));
        store.erase_works = false;
        assert_eq!(
            SensorMaskKeys::<8>::begin(&directory, &mut store, &mut signer, &mut advert).err(),
            Some(Error::KeyErasure)
        );
    }

    #[test]
    fn a_failed_advertisement_signature_leaves_no_generation_key() {
        let directory = ToyDirectory::new(4);
        let mut advert = [0u8; MASK_KEY_ADVERT_BYTES];
        let mut store = ToyStore::<8>::new(1, 1, 1);
        let mut signer = ToySigner(1, Some(0));
        assert_eq!(
            SensorMaskKeys::<8>::begin(&directory, &mut store, &mut signer, &mut advert).err(),
            Some(Error::InvalidState)
        );
        assert_eq!(store.mask_key_erased(), Ok(true));
        // A store that does not erase is reported, not passed over.
        let mut store = ToyStore::<8>::new(1, 1, 1);
        store.erase_works = false;
        let mut signer = ToySigner(1, Some(0));
        assert_eq!(
            SensorMaskKeys::<8>::begin(&directory, &mut store, &mut signer, &mut advert).err(),
            Some(Error::KeyErasure)
        );
    }

    fn establish_all_but_finish(net: &mut Net) {
        advertise(net);
        for sender in 0..N {
            for recipient in sender + 1..N {
                let (bytes, len) = delivery(net, sender, recipient);
                let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
                net.sensors[recipient]
                    .accept_delivery(
                        &bytes[..len],
                        &net.directory,
                        &mut net.stores[recipient],
                        &mut net.signers[recipient],
                        &mut confirm,
                    )
                    .unwrap();
                net.sensors[sender]
                    .accept_confirm(&confirm, &mut net.stores[sender])
                    .unwrap();
            }
        }
    }

    #[test]
    fn configuration_and_buffers_are_validated() {
        let directory = ToyDirectory::new(4);
        let mut signer = ToySigner(1, None);
        let mut advert = [0u8; MASK_KEY_ADVERT_BYTES];
        // A sensor outside the roster, a state machine too small for the
        // roster, a store that already holds roots, a short buffer.
        let mut outsider = ToyStore::<8>::new(1, 1, 6);
        assert_eq!(
            SensorMaskKeys::<8>::begin(&directory, &mut outsider, &mut signer, &mut advert).err(),
            Some(Error::Roster)
        );
        let mut store = ToyStore::<8>::new(1, 1, 1);
        assert_eq!(
            SensorMaskKeys::<2>::begin(&directory, &mut store, &mut signer, &mut advert).err(),
            Some(Error::Capacity)
        );
        assert_eq!(
            SensorMaskKeys::<8>::begin(&directory, &mut store, &mut signer, &mut advert[..100])
                .err(),
            Some(Error::Capacity)
        );
        assert_eq!(
            store.mask_key_erased(),
            Ok(true),
            "no key before a valid begin"
        );
        store.table.install(2, &[7; 32]).unwrap();
        assert_eq!(
            SensorMaskKeys::<8>::begin(&directory, &mut store, &mut signer, &mut advert).err(),
            Some(Error::InvalidState)
        );
        // The bundle buffer must hold the whole bundle from the first call.
        let mut net = begin(1);
        assert_eq!(
            net.sensors[0].accept_advert(
                &net.adverts[1],
                &net.directory,
                &mut net.stores[0],
                &mut net.signers[0],
                &mut net.bundles[0][..BUNDLE - 1],
            ),
            Err(Error::Capacity)
        );
        // Another sensor's store is refused.
        assert_eq!(
            net.sensors[0].accept_advert(
                &net.adverts[1],
                &net.directory,
                &mut net.stores[1],
                &mut net.signers[0],
                &mut net.bundles[0],
            ),
            Err(Error::InvalidState)
        );
        assert_eq!(
            derive_pairwise_root(&[1; 32], &[2; 32], 5, 3),
            derive_pairwise_root(&[1; 32], &[2; 32], 3, 5)
        );
    }
}
