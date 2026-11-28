#![no_std]
#![forbid(unsafe_code)]

mod join;
mod link;
mod mask_keys;
mod merkle;
mod rounds;
mod secagg;
pub use join::*;
pub use link::*;
pub use mask_keys::*;
pub use merkle::*;
pub use rounds::*;
pub use secagg::*;

pub const MAX_MEMBERS: usize = 64;
pub const MAX_DIMENSIONS: usize = 8;
pub const MAX_FRAGMENTS: usize = 32;
pub const FRAGMENT_BYTES: usize = 64;
pub const RADIO_FRAME_BYTES: usize = 128;
pub const MAX_UPDATE_SIGNATURE_BYTES: usize = 2_600;

// Join object sizes (host↔core parity)
pub const ML_KEM_512_PUBLIC_KEY_BYTES: usize = 800;
pub const ML_KEM_512_CIPHERTEXT_BYTES: usize = 768;
pub const ML_DSA_44_PUBLIC_KEY_BYTES: usize = 1312;
pub const ML_DSA_44_SIGNATURE_BYTES: usize = 2_420;
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3_309;
pub const AEAD_KEY_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 16;
pub const DIGEST_BYTES: usize = 32;
pub const FRAME_HEADER_BYTES: usize = 12;
/// Frame directions, as used in the AEAD nonce.
pub const UPLINK: u8 = 0;
pub const DOWNLINK: u8 = 1;

pub type Digest = [u8; 32];
pub type KeyHandle = u16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Capacity,
    InvalidConfiguration,
    Replay,
    EntropyHealth,
    Storage,
    KeyErasure,
    Authentication,
    /// A wire object does not follow its encoding.
    Malformed,
    /// The peer selected a suite other than the one requested.
    Downgrade,
    /// The operation is not allowed in the current state.
    InvalidState,
    /// A fragment is inconsistent with the object being reassembled.
    Fragment,
    /// The object is not complete yet.
    Incomplete,
    /// Fewer members, survivors or roster echoes than the threshold.
    Threshold,
    /// A second, different survivor roster was presented for one epoch.
    Equivocation,
    /// A member set or member identifier does not match the round.
    Roster,
    /// The same dealer, sender or object was presented twice.
    Duplicate,
    /// A share does not match the dealer's commitment.
    InvalidShare,
}

pub type Result<T> = core::result::Result<T, Error>;

/// Fixed-capacity replacement for allocation-backed radio-path collections.
#[derive(Clone, Copy)]
pub struct BoundedVec<T: Copy + Default, const N: usize> {
    entries: [T; N],
    len: usize,
}

impl<T: Copy + Default, const N: usize> Default for BoundedVec<T, N> {
    fn default() -> Self {
        Self {
            entries: [T::default(); N],
            len: 0,
        }
    }
}

impl<T: Copy + Default, const N: usize> BoundedVec<T, N> {
    pub const fn capacity(&self) -> usize {
        N
    }
    pub const fn len(&self) -> usize {
        self.len
    }
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn as_slice(&self) -> &[T] {
        &self.entries[..self.len]
    }
    pub fn clear(&mut self) {
        self.entries[..self.len].fill(T::default());
        self.len = 0;
    }
    pub fn push(&mut self, value: T) -> Result<()> {
        if self.len == N {
            return Err(Error::Capacity);
        }
        self.entries[self.len] = value;
        self.len += 1;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolLimits<const MEMBERS: usize, const DIMENSIONS: usize, const FRAGMENTS: usize>;

impl<const MEMBERS: usize, const DIMENSIONS: usize, const FRAGMENTS: usize>
    ProtocolLimits<MEMBERS, DIMENSIONS, FRAGMENTS>
{
    pub const CHECK: () = {
        assert!(MEMBERS >= 2 && MEMBERS <= MAX_MEMBERS);
        assert!(DIMENSIONS >= 1 && DIMENSIONS <= MAX_DIMENSIONS);
        assert!(FRAGMENTS >= 1 && FRAGMENTS <= MAX_FRAGMENTS);
    };
    pub const fn new() -> Self {
        let () = Self::CHECK;
        Self
    }
}

impl<const MEMBERS: usize, const DIMENSIONS: usize, const FRAGMENTS: usize> Default
    for ProtocolLimits<MEMBERS, DIMENSIONS, FRAGMENTS>
{
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
pub struct RadioFrame {
    bytes: [u8; RADIO_FRAME_BYTES],
    len: usize,
}

impl Default for RadioFrame {
    fn default() -> Self {
        Self {
            bytes: [0; RADIO_FRAME_BYTES],
            len: 0,
        }
    }
}
impl RadioFrame {
    pub fn set(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > RADIO_FRAME_BYTES {
            return Err(Error::Capacity);
        }
        self.bytes.fill(0);
        self.bytes[..data.len()].copy_from_slice(data);
        self.len = data.len();
        Ok(())
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

pub type FixedRoster = BoundedVec<u16, MAX_MEMBERS>;
pub type FixedReading = BoundedVec<u32, MAX_DIMENSIONS>;

/// Frame header encoding/decoding matching the host `frame.rs` wire format.
pub struct FrameHeader {
    pub version: u8,
    pub message_type: u8,
    pub cluster: u8,
    pub source: u16,
    pub epoch: u32,
    pub sequence: u32,
}

impl FrameHeader {
    pub const VERSION: u8 = 1;
    pub const HEADER_LEN: usize = FRAME_HEADER_BYTES;

    pub fn encode(&self) -> [u8; FRAME_HEADER_BYTES] {
        let mut out = [0u8; FRAME_HEADER_BYTES];
        out[0] = (Self::VERSION << 4) | self.message_type;
        out[1] = self.cluster;
        out[2..4].copy_from_slice(&self.source.to_le_bytes());
        out[4..8].copy_from_slice(&self.epoch.to_le_bytes());
        out[8..12].copy_from_slice(&self.sequence.to_le_bytes());
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() < FRAME_HEADER_BYTES || input[0] >> 4 != Self::VERSION {
            return Err(Error::Authentication);
        }
        Ok(Self {
            version: Self::VERSION,
            message_type: input[0] & 0x0f,
            cluster: input[1],
            source: u16::from_le_bytes(input[2..4].try_into().unwrap()),
            epoch: u32::from_le_bytes(input[4..8].try_into().unwrap()),
            sequence: u32::from_le_bytes(input[8..12].try_into().unwrap()),
        })
    }

    pub fn nonce(&self, direction: u8) -> [u8; NONCE_BYTES] {
        let mut out = [0u8; NONCE_BYTES];
        out[0] = self.cluster;
        out[1..3].copy_from_slice(&self.source.to_le_bytes());
        out[3] = direction;
        out[4..8].copy_from_slice(&self.epoch.to_le_bytes());
        out[8..12].copy_from_slice(&self.sequence.to_le_bytes());
        out
    }
}

#[derive(Clone, Copy)]
pub struct FragmentSlot {
    pub index: u8,
    pub len: u8,
    pub occupied: bool,
    pub bytes: [u8; FRAGMENT_BYTES],
}

impl Default for FragmentSlot {
    fn default() -> Self {
        Self {
            index: 0,
            len: 0,
            occupied: false,
            bytes: [0; FRAGMENT_BYTES],
        }
    }
}

#[derive(Clone, Copy)]
pub struct FragmentBuffer {
    slots: [FragmentSlot; MAX_FRAGMENTS],
    received: u8,
}

impl Default for FragmentBuffer {
    fn default() -> Self {
        Self {
            slots: [FragmentSlot::default(); MAX_FRAGMENTS],
            received: 0,
        }
    }
}

impl FragmentBuffer {
    pub const fn received(&self) -> u8 {
        self.received
    }
    pub fn insert(&mut self, index: u8, bytes: &[u8]) -> Result<()> {
        let index = index as usize;
        if index >= MAX_FRAGMENTS || bytes.len() > FRAGMENT_BYTES {
            return Err(Error::Capacity);
        }
        let slot = &mut self.slots[index];
        if slot.occupied {
            if slot.len as usize == bytes.len() && &slot.bytes[..bytes.len()] == bytes {
                return Ok(());
            }
            return Err(Error::Authentication);
        }
        slot.index = index as u8;
        slot.len = bytes.len() as u8;
        slot.bytes[..bytes.len()].copy_from_slice(bytes);
        slot.occupied = true;
        self.received += 1;
        Ok(())
    }

    pub fn get(&self, index: u8) -> Option<&[u8]> {
        let slot = self.slots.get(index as usize)?;
        slot.occupied.then_some(&slot.bytes[..slot.len as usize])
    }

    pub fn clear(&mut self) {
        self.slots.fill(FragmentSlot::default());
        self.received = 0;
    }
}

#[derive(Clone, Copy, Default)]
struct ReplayEpoch {
    epoch: u32,
    initialized: bool,
    highest: u32,
    bitmap: u64,
}

impl ReplayEpoch {
    fn precheck(&self, epoch: u32, sequence: u32) -> Result<()> {
        if !self.initialized || self.epoch != epoch || sequence > self.highest {
            return Ok(());
        }
        let offset = self.highest - sequence;
        if offset >= 64 || self.bitmap & (1u64 << offset) != 0 {
            Err(Error::Replay)
        } else {
            Ok(())
        }
    }
    fn commit(&mut self, epoch: u32, sequence: u32) -> Result<()> {
        self.precheck(epoch, sequence)?;
        if !self.initialized || self.epoch != epoch {
            *self = Self {
                epoch,
                initialized: true,
                highest: sequence,
                bitmap: 1,
            };
        } else if sequence > self.highest {
            let shift = sequence - self.highest;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = sequence;
        } else {
            self.bitmap |= 1u64 << (self.highest - sequence);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
pub struct ReplayWindow {
    current: ReplayEpoch,
    previous: ReplayEpoch,
}

impl ReplayWindow {
    fn slot(&self, current_epoch: u32, received_epoch: u32) -> Result<&ReplayEpoch> {
        if received_epoch == current_epoch {
            Ok(&self.current)
        } else if received_epoch.checked_add(1) == Some(current_epoch) {
            Ok(&self.previous)
        } else {
            Err(Error::Replay)
        }
    }
    pub fn precheck(&self, current_epoch: u32, received_epoch: u32, sequence: u32) -> Result<()> {
        self.slot(current_epoch, received_epoch)?
            .precheck(received_epoch, sequence)
    }
    /// Call only after AEAD authentication succeeds.
    pub fn commit(&mut self, current_epoch: u32, received_epoch: u32, sequence: u32) -> Result<()> {
        self.precheck(current_epoch, received_epoch, sequence)?;
        if received_epoch == current_epoch {
            if self.current.initialized && self.current.epoch != current_epoch {
                self.previous = self.current;
            }
            self.current.commit(received_epoch, sequence)
        } else {
            self.previous.commit(received_epoch, sequence)
        }
    }
}

pub trait RawEntropy {
    fn next_u32(&mut self) -> Result<u32>;
}

/// Implements a continuous repetition test and a 32-word adaptive bit-count
/// test before entropy reaches key generation.
pub struct HealthTestedTrng<R> {
    raw: R,
    last: Option<u32>,
    repetitions: u8,
    words: u8,
    ones: u16,
}

impl<R: RawEntropy> HealthTestedTrng<R> {
    pub const fn new(raw: R) -> Self {
        Self {
            raw,
            last: None,
            repetitions: 0,
            words: 0,
            ones: 0,
        }
    }
    pub fn fill(&mut self, output: &mut [u8]) -> Result<()> {
        for chunk in output.chunks_mut(4) {
            let word = self.raw.next_u32()?;
            if self.last == Some(word) {
                self.repetitions = self.repetitions.saturating_add(1);
            } else {
                self.repetitions = 1;
            }
            if self.repetitions > 3 {
                return Err(Error::EntropyHealth);
            }
            self.last = Some(word);
            self.ones += word.count_ones() as u16;
            self.words += 1;
            if self.words == 32 {
                if !(256..=768).contains(&self.ones) {
                    return Err(Error::EntropyHealth);
                }
                self.words = 0;
                self.ones = 0;
            }
            let bytes = word.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

/// Operations use opaque handles; plaintext keys never cross the MPU or
/// TrustZone boundary.
pub trait ProtectedKeyStore {
    fn seal(
        &mut self,
        key: KeyHandle,
        nonce: &[u8; 16],
        aad: &[u8],
        plaintext: &[u8],
        output: &mut [u8],
    ) -> Result<usize>;
    fn open(
        &mut self,
        key: KeyHandle,
        nonce: &[u8; 16],
        aad: &[u8],
        ciphertext: &[u8],
        output: &mut [u8],
    ) -> Result<usize>;
    fn erase(&mut self, key: KeyHandle) -> Result<()>;
    fn is_erased(&self, key: KeyHandle) -> Result<bool>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkKeyHandles {
    pub uplink: KeyHandle,
    pub downlink: KeyHandle,
}

/// Secure-world ML-KEM boundary. The ephemeral decapsulation key and the
/// resulting shared secret never cross into unprivileged protocol memory;
/// only the public key and opaque directional link-key handles do.
pub trait ProtectedKemStore: ProtectedKeyStore {
    fn generate_ml_kem512_ephemeral(
        &mut self,
        public_key: &mut [u8; ML_KEM_512_PUBLIC_KEY_BYTES],
    ) -> Result<KeyHandle>;

    fn decapsulate_and_derive_link_keys(
        &mut self,
        ephemeral_key: KeyHandle,
        ciphertext: &[u8; ML_KEM_512_CIPHERTEXT_BYTES],
        transcript: &Digest,
        sensor: u16,
        gateway: u16,
        cluster: u8,
    ) -> Result<LinkKeyHandles>;
}

/// Performs the final permitted operation with an ephemeral ML-KEM private
/// key, then erases and verifies the handle on every success or failure path.
/// An embedded join must not emit M3 unless this function returns `Ok`.
pub fn decapsulate_derive_and_erase<K: ProtectedKemStore>(
    store: &mut K,
    ephemeral_key: KeyHandle,
    ciphertext: &[u8; ML_KEM_512_CIPHERTEXT_BYTES],
    transcript: &Digest,
    sensor: u16,
    gateway: u16,
    cluster: u8,
) -> Result<LinkKeyHandles> {
    let derived = store.decapsulate_and_derive_link_keys(
        ephemeral_key,
        ciphertext,
        transcript,
        sensor,
        gateway,
        cluster,
    );

    // Erasure deliberately happens before propagating a decapsulation error.
    store.erase(ephemeral_key)?;
    if !store.is_erased(ephemeral_key)? {
        return Err(Error::KeyErasure);
    }
    derived
}

pub trait MonotonicStorage {
    fn epoch(&self) -> Result<u32>;
    fn advance_epoch(&mut self, epoch: u32) -> Result<()>;
    fn firmware_floor(&self) -> Result<u32>;
    fn configuration_floor(&self) -> Result<u32>;
}

pub trait AtomicSlots {
    fn read_slot(&self, slot: u8, output: &mut [u8]) -> Result<usize>;
    fn write_and_commit_slot(&mut self, slot: u8, state: &[u8]) -> Result<()>;
}

pub trait Radio {
    fn transmit(&mut self, frame: &RadioFrame) -> Result<()>;
    fn receive(&mut self, frame: &mut RadioFrame) -> Result<()>;
}

pub trait CycleCounter {
    fn cycles(&self) -> u64;
}
pub trait EnergyMeter {
    fn microjoules(&self) -> u64;
}

/// Lifecycle controls expected from the secure boot/TrustZone integration.
/// Production ports must permanently lock invasive debug before provisioning
/// secrets and must fail closed if the lock cannot be attested after reset.
pub trait SecureDebugLifecycle {
    fn permanently_lock_debug(&mut self) -> Result<()>;
    fn debug_is_locked(&self) -> Result<bool>;
}

/// Records clock/voltage glitch, brownout and control-flow redundancy alarms.
pub trait FaultMonitor {
    fn fault_detected(&self) -> Result<bool>;
    fn record_security_fault(&mut self) -> Result<()>;
}

/// Hardware-backed quote over boot, configuration and protocol state.
pub trait RemoteAttestor {
    fn quote(
        &mut self,
        nonce: &[u8; 32],
        state_digest: &Digest,
        output: &mut [u8],
    ) -> Result<usize>;
}

/// GPIO/scope synchronization boundary used by TVLA and energy experiments.
pub trait TraceTrigger {
    fn set_high(&mut self) -> Result<()>;
    fn set_low(&mut self) -> Result<()>;
}

/// Executes an independently supplied security predicate twice. A transient
/// fault must affect both checks identically to be accepted.
pub fn redundant_security_check(
    first: impl FnOnce() -> bool,
    second: impl FnOnce() -> bool,
) -> Result<()> {
    if first() && second() {
        Ok(())
    } else {
        Err(Error::Authentication)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceMeasurement {
    pub cycles: u64,
    pub stack_bytes: u32,
    pub flash_bytes: u32,
    pub energy_microjoules: u64,
}

/// Safe adapter contract implemented by Zephyr or RIOT application crates.
/// The RTOS-specific FFI remains outside this unsafe-free protocol crate.
pub struct EmbeddedPort<R, S, T, K, M> {
    pub radio: R,
    pub slots: S,
    pub trng: T,
    pub keys: K,
    pub monotonic: M,
}

#[cfg(feature = "zephyr")]
pub type ZephyrPort<R, S, T, K, M> = EmbeddedPort<R, S, T, K, M>;
#[cfg(feature = "riot")]
pub type RiotPort<R, S, T, K, M> = EmbeddedPort<R, S, T, K, M>;

#[cfg(test)]
mod tests {
    use super::*;

    struct ConstantEntropy;
    impl RawEntropy for ConstantEntropy {
        fn next_u32(&mut self) -> Result<u32> {
            Ok(7)
        }
    }

    struct MockProtectedKemStore {
        erased: bool,
        derive_fails: bool,
        erasure_effective: bool,
    }

    impl ProtectedKeyStore for MockProtectedKemStore {
        fn seal(
            &mut self,
            _key: KeyHandle,
            _nonce: &[u8; 16],
            _aad: &[u8],
            _plaintext: &[u8],
            _output: &mut [u8],
        ) -> Result<usize> {
            Err(Error::InvalidConfiguration)
        }

        fn open(
            &mut self,
            _key: KeyHandle,
            _nonce: &[u8; 16],
            _aad: &[u8],
            _ciphertext: &[u8],
            _output: &mut [u8],
        ) -> Result<usize> {
            Err(Error::InvalidConfiguration)
        }

        fn erase(&mut self, _key: KeyHandle) -> Result<()> {
            self.erased = self.erasure_effective;
            Ok(())
        }

        fn is_erased(&self, _key: KeyHandle) -> Result<bool> {
            Ok(self.erased)
        }
    }

    impl ProtectedKemStore for MockProtectedKemStore {
        fn generate_ml_kem512_ephemeral(
            &mut self,
            public_key: &mut [u8; ML_KEM_512_PUBLIC_KEY_BYTES],
        ) -> Result<KeyHandle> {
            public_key.fill(7);
            Ok(41)
        }

        fn decapsulate_and_derive_link_keys(
            &mut self,
            _ephemeral_key: KeyHandle,
            _ciphertext: &[u8; ML_KEM_512_CIPHERTEXT_BYTES],
            _transcript: &Digest,
            _sensor: u16,
            _gateway: u16,
            _cluster: u8,
        ) -> Result<LinkKeyHandles> {
            if self.derive_fails {
                Err(Error::Authentication)
            } else {
                Ok(LinkKeyHandles {
                    uplink: 42,
                    downlink: 43,
                })
            }
        }
    }

    #[test]
    fn limits_and_buffers_are_fixed_capacity() {
        let _ = ProtocolLimits::<64, 8, 32>::new();
        let mut values = BoundedVec::<u16, 2>::default();
        values.push(1).unwrap();
        values.push(2).unwrap();
        assert_eq!(values.push(3), Err(Error::Capacity));
        let mut fragments = FragmentBuffer::default();
        fragments.insert(1, b"fragment").unwrap();
        assert_eq!(fragments.get(1), Some(b"fragment".as_slice()));
        assert_eq!(fragments.insert(1, b"forged"), Err(Error::Authentication));
    }

    #[test]
    fn replay_precheck_does_not_mutate_embedded_state() {
        let mut window = ReplayWindow::default();
        window.precheck(4, 4, 1_000_000).unwrap();
        window.precheck(4, 4, 1).unwrap();
        window.commit(4, 4, 1).unwrap();
        assert_eq!(window.precheck(4, 4, 1), Err(Error::Replay));
    }

    #[test]
    fn trng_repetition_health_test_fails_closed() {
        let mut trng = HealthTestedTrng::new(ConstantEntropy);
        assert_eq!(trng.fill(&mut [0u8; 20]), Err(Error::EntropyHealth));
    }

    #[test]
    fn frame_header_encode_decode_roundtrip() {
        let hdr = FrameHeader {
            version: 1,
            message_type: 1,
            cluster: 2,
            source: 42,
            epoch: 7,
            sequence: 99,
        };
        let encoded = hdr.encode();
        let decoded = FrameHeader::decode(&encoded).unwrap();
        assert_eq!(decoded.cluster, 2);
        assert_eq!(decoded.source, 42);
        assert_eq!(decoded.epoch, 7);
        assert_eq!(decoded.sequence, 99);
        assert_eq!(decoded.message_type, 1);
    }

    #[test]
    fn nonce_matches_host_format() {
        let hdr = FrameHeader {
            version: 1,
            message_type: 1,
            cluster: 1,
            source: 42,
            epoch: 3,
            sequence: 9,
        };
        let n = hdr.nonce(0);
        assert_eq!(n[0], 1);
        assert_eq!(n[3], 0);
        assert_eq!(n[8..12], 9u32.to_le_bytes());
    }

    #[test]
    fn join_object_size_constants_match_host() {
        assert_eq!(ML_KEM_512_PUBLIC_KEY_BYTES, 800);
        assert_eq!(ML_KEM_512_CIPHERTEXT_BYTES, 768);
        assert_eq!(ML_DSA_44_PUBLIC_KEY_BYTES, 1312);
        assert_eq!(ML_DSA_65_PUBLIC_KEY_BYTES, 1952);
        assert_eq!(AEAD_KEY_BYTES, 16);
        assert_eq!(NONCE_BYTES, 16);
        assert_eq!(FRAME_HEADER_BYTES, 12);
    }

    #[test]
    fn redundant_security_check_fails_closed_on_disagreement() {
        assert_eq!(redundant_security_check(|| true, || true), Ok(()));
        assert_eq!(
            redundant_security_check(|| true, || false),
            Err(Error::Authentication)
        );
    }

    #[test]
    fn protected_kem_erases_before_returning_link_handles() {
        let mut store = MockProtectedKemStore {
            erased: false,
            derive_fails: false,
            erasure_effective: true,
        };
        let handles = decapsulate_derive_and_erase(
            &mut store,
            41,
            &[0; ML_KEM_512_CIPHERTEXT_BYTES],
            &[1; 32],
            1,
            100,
            1,
        )
        .unwrap();
        assert_eq!(handles.uplink, 42);
        assert_eq!(handles.downlink, 43);
        assert!(store.erased);
    }

    #[test]
    fn protected_kem_erases_after_decapsulation_failure() {
        let mut store = MockProtectedKemStore {
            erased: false,
            derive_fails: true,
            erasure_effective: true,
        };
        assert_eq!(
            decapsulate_derive_and_erase(
                &mut store,
                41,
                &[0; ML_KEM_512_CIPHERTEXT_BYTES],
                &[1; 32],
                1,
                100,
                1,
            ),
            Err(Error::Authentication)
        );
        assert!(store.erased);
    }

    #[test]
    fn protected_kem_fails_closed_when_erasure_is_not_attested() {
        let mut store = MockProtectedKemStore {
            erased: false,
            derive_fails: false,
            erasure_effective: false,
        };
        assert_eq!(
            decapsulate_derive_and_erase(
                &mut store,
                41,
                &[0; ML_KEM_512_CIPHERTEXT_BYTES],
                &[1; 32],
                1,
                100,
                1,
            ),
            Err(Error::KeyErasure)
        );
    }
}
