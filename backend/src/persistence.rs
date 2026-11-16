use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use crate::{
    Digest, Epoch,
    error::{Error, Result},
};

const JOURNAL_MAGIC: &[u8; 4] = b"GNJ2";
const SLOT_MAGIC: &[u8; 4] = b"GNS2";
const ZERO_TAG: Digest = [0; 32];

/// Handle-based authentication keeps the root key inside TrustZone, an
/// MPU-isolated service, or a secure element.
pub trait StateAuthenticator {
    fn authenticate(&self, domain: &[u8], parts: &[&[u8]]) -> Result<Digest>;
}

/// These operations must be backed by non-rollbackable hardware in deployment.
pub trait SecureHardware: StateAuthenticator {
    fn monotonic_epoch(&self) -> Result<Epoch>;
    fn advance_monotonic_epoch(&mut self, epoch: Epoch) -> Result<()>;
    fn minimum_firmware_version(&self) -> Result<u32>;
    fn minimum_configuration_version(&self) -> Result<u32>;
    fn advance_version_floors(&mut self, firmware: u32, configuration: u32) -> Result<()>;
    fn boot_measurement(&self) -> Result<Digest>;
    fn erase_volatile_epoch_keys(&mut self) -> Result<()>;
    fn volatile_epoch_keys_erased(&self) -> Result<bool>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordKind {
    RosterCommitted = 1,
    AttestationCommitted = 2,
    EpochFailed = 3,
    ResetKeyErasure = 4,
}

impl TryFrom<u8> for RecordKind {
    type Error = Error;
    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::RosterCommitted),
            2 => Ok(Self::AttestationCommitted),
            3 => Ok(Self::EpochFailed),
            4 => Ok(Self::ResetKeyErasure),
            _ => Err(Error::Integrity),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub kind: RecordKind,
    pub epoch: Epoch,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedRecord {
    pub record: Record,
    pub previous_tag: Digest,
    pub tag: Digest,
}

pub struct Journal {
    path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPoint {
    None,
    RosterCommitted(Epoch),
    AttestationCommitted(Epoch),
    EpochFailed(Epoch),
    ResetKeyErasure(Epoch),
}

fn record_body(record: &Record, previous_tag: &Digest) -> Result<Vec<u8>> {
    if record.payload.len() > u32::MAX as usize {
        return Err(Error::Persistence);
    }
    let mut body = Vec::with_capacity(41 + record.payload.len());
    body.push(record.kind as u8);
    body.extend_from_slice(&record.epoch.to_le_bytes());
    body.extend_from_slice(&(record.payload.len() as u32).to_le_bytes());
    body.extend_from_slice(previous_tag);
    body.extend_from_slice(&record.payload);
    Ok(body)
}

impl Journal {
    pub fn open(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }

    pub fn append<A: StateAuthenticator>(&self, record: &Record, auth: &A) -> Result<Digest> {
        let previous_tag = self
            .recover(auth)?
            .last()
            .map_or(ZERO_TAG, |entry| entry.tag);
        let body = record_body(record, &previous_tag)?;
        let tag = auth.authenticate(b"GarudaNet/journal/v2", &[&body])?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|_| Error::Persistence)?;
        file.write_all(JOURNAL_MAGIC)
            .and_then(|_| file.write_all(&body))
            .and_then(|_| file.write_all(&tag))
            .and_then(|_| file.sync_data())
            .map_err(|_| Error::Persistence)?;
        Ok(tag)
    }

    pub fn recover<A: StateAuthenticator>(&self, auth: &A) -> Result<Vec<AuthenticatedRecord>> {
        let mut bytes = Vec::new();
        match File::open(&self.path) {
            Ok(mut file) => file
                .read_to_end(&mut bytes)
                .map_err(|_| Error::Persistence)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(Error::Persistence),
        };
        let mut records = Vec::new();
        let mut previous_tag = ZERO_TAG;
        let mut cursor = 0usize;
        while cursor < bytes.len() {
            if bytes.len() - cursor < 4 {
                break;
            }
            if &bytes[cursor..cursor + 4] != JOURNAL_MAGIC {
                return Err(Error::Integrity);
            }
            let start = cursor + 4;
            if bytes.len() - start < 41 {
                break;
            }
            let length =
                u32::from_le_bytes(bytes[start + 5..start + 9].try_into().unwrap()) as usize;
            let body_end = start
                .checked_add(41)
                .and_then(|v| v.checked_add(length))
                .ok_or(Error::Integrity)?;
            let record_end = body_end.checked_add(32).ok_or(Error::Integrity)?;
            if record_end > bytes.len() {
                break;
            }
            let encoded_previous: Digest = bytes[start + 9..start + 41].try_into().unwrap();
            if encoded_previous != previous_tag {
                return Err(Error::Integrity);
            }
            let tag: Digest = bytes[body_end..record_end].try_into().unwrap();
            let expected =
                auth.authenticate(b"GarudaNet/journal/v2", &[&bytes[start..body_end]])?;
            if !crate::crypto::ct_eq(&tag, &expected) {
                return Err(Error::Integrity);
            }
            let record = Record {
                kind: bytes[start].try_into()?,
                epoch: u32::from_le_bytes(bytes[start + 1..start + 5].try_into().unwrap()),
                payload: bytes[start + 41..body_end].to_vec(),
            };
            records.push(AuthenticatedRecord {
                record,
                previous_tag,
                tag,
            });
            previous_tag = tag;
            cursor = record_end;
        }
        Ok(records)
    }

    pub fn recovery_point<A: StateAuthenticator>(&self, auth: &A) -> Result<RecoveryPoint> {
        Ok(
            match self.recover(auth)?.last().map(|entry| &entry.record) {
                None => RecoveryPoint::None,
                Some(record) => match record.kind {
                    RecordKind::RosterCommitted => RecoveryPoint::RosterCommitted(record.epoch),
                    RecordKind::AttestationCommitted => {
                        RecoveryPoint::AttestationCommitted(record.epoch)
                    }
                    RecordKind::EpochFailed => RecoveryPoint::EpochFailed(record.epoch),
                    RecordKind::ResetKeyErasure => RecoveryPoint::ResetKeyErasure(record.epoch),
                },
            },
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableState {
    pub generation: u64,
    pub epoch: Epoch,
    pub firmware_version: u32,
    pub configuration_version: u32,
    pub journal_head: Digest,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootRecoveryProof {
    pub generation: u64,
    pub epoch: Epoch,
    pub firmware_version: u32,
    pub configuration_version: u32,
    pub journal_head: Digest,
    pub boot_measurement: Digest,
    pub volatile_keys_erased: bool,
    pub tag: Digest,
}

impl BootRecoveryProof {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(85);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.firmware_version.to_le_bytes());
        out.extend_from_slice(&self.configuration_version.to_le_bytes());
        out.extend_from_slice(&self.journal_head);
        out.extend_from_slice(&self.boot_measurement);
        out.push(u8::from(self.volatile_keys_erased));
        out
    }

    pub fn verify<A: StateAuthenticator>(&self, auth: &A) -> Result<()> {
        let expected = auth.authenticate(b"GarudaNet/boot-proof/v1", &[&self.signing_bytes()])?;
        if self.volatile_keys_erased && crate::crypto::ct_eq(&expected, &self.tag) {
            Ok(())
        } else {
            Err(Error::Integrity)
        }
    }
}

pub struct AtomicStateStore {
    slot_a: PathBuf,
    slot_b: PathBuf,
}

impl AtomicStateStore {
    pub fn open(base: impl AsRef<Path>) -> Self {
        let base = base.as_ref();
        Self {
            slot_a: base.with_extension("state-a"),
            slot_b: base.with_extension("state-b"),
        }
    }

    fn encode<A: StateAuthenticator>(state: &DurableState, auth: &A) -> Result<Vec<u8>> {
        if state.payload.len() > u32::MAX as usize {
            return Err(Error::Persistence);
        }
        let mut out = Vec::with_capacity(92 + state.payload.len());
        out.extend_from_slice(SLOT_MAGIC);
        out.extend_from_slice(&state.generation.to_le_bytes());
        out.extend_from_slice(&state.epoch.to_le_bytes());
        out.extend_from_slice(&state.firmware_version.to_le_bytes());
        out.extend_from_slice(&state.configuration_version.to_le_bytes());
        out.extend_from_slice(&state.journal_head);
        out.extend_from_slice(&(state.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&state.payload);
        let tag = auth.authenticate(b"GarudaNet/state-slot/v2", &[&out])?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn decode<A: StateAuthenticator>(path: &Path, auth: &A) -> Result<Option<DurableState>> {
        let mut bytes = Vec::new();
        match File::open(path) {
            Ok(mut file) => file
                .read_to_end(&mut bytes)
                .map_err(|_| Error::Persistence)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::Persistence),
        };
        if bytes.len() < 92 || &bytes[..4] != SLOT_MAGIC {
            return Err(Error::Integrity);
        }
        let payload_len = u32::from_le_bytes(bytes[56..60].try_into().unwrap()) as usize;
        let expected_len = 92usize.checked_add(payload_len).ok_or(Error::Integrity)?;
        if bytes.len() != expected_len {
            return Err(Error::Integrity);
        }
        let tag_start = bytes.len() - 32;
        let expected = auth.authenticate(b"GarudaNet/state-slot/v2", &[&bytes[..tag_start]])?;
        if !crate::crypto::ct_eq(&bytes[tag_start..], &expected) {
            return Err(Error::Integrity);
        }
        Ok(Some(DurableState {
            generation: u64::from_le_bytes(bytes[4..12].try_into().unwrap()),
            epoch: u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
            firmware_version: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            configuration_version: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
            journal_head: bytes[24..56].try_into().unwrap(),
            payload: bytes[60..tag_start].to_vec(),
        }))
    }

    fn newest<A: StateAuthenticator>(&self, auth: &A) -> Result<Option<DurableState>> {
        let a = Self::decode(&self.slot_a, auth);
        let b = Self::decode(&self.slot_b, auth);
        match (a, b) {
            (Ok(a), Ok(b)) => Ok([a, b].into_iter().flatten().max_by_key(|s| s.generation)),
            (Ok(Some(state)), Err(Error::Integrity)) | (Err(Error::Integrity), Ok(Some(state))) => {
                Ok(Some(state))
            }
            (Ok(None), Err(Error::Integrity)) | (Err(Error::Integrity), Ok(None)) => {
                Err(Error::Integrity)
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    }

    pub fn commit<H: SecureHardware>(&self, mut state: DurableState, hw: &mut H) -> Result<()> {
        let current = self.newest(hw)?;
        if state.epoch < hw.monotonic_epoch()?
            || state.firmware_version < hw.minimum_firmware_version()?
            || state.configuration_version < hw.minimum_configuration_version()?
        {
            return Err(Error::Replay);
        }
        state.generation = current.as_ref().map_or(1, |s| s.generation + 1);
        let destination = if state.generation % 2 == 1 {
            &self.slot_a
        } else {
            &self.slot_b
        };
        let temporary = destination.with_extension("tmp");
        let bytes = Self::encode(&state, hw)?;
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temporary)
            .map_err(|_| Error::Persistence)?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| Error::Persistence)?;
        std::fs::rename(&temporary, destination).map_err(|_| Error::Persistence)?;
        if let Some(parent) = destination.parent() {
            File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| Error::Persistence)?;
        }
        hw.advance_monotonic_epoch(state.epoch)?;
        hw.advance_version_floors(state.firmware_version, state.configuration_version)
    }

    pub fn recover_at_boot<H: SecureHardware>(
        &self,
        journal: &Journal,
        hw: &mut H,
    ) -> Result<(DurableState, BootRecoveryProof)> {
        let state = self.newest(hw)?.ok_or(Error::Persistence)?;
        let actual_journal_head = journal
            .recover(hw)?
            .last()
            .map_or(ZERO_TAG, |entry| entry.tag);
        if actual_journal_head != state.journal_head {
            return Err(Error::Integrity);
        }
        if state.epoch < hw.monotonic_epoch()?
            || state.firmware_version < hw.minimum_firmware_version()?
            || state.configuration_version < hw.minimum_configuration_version()?
        {
            return Err(Error::Replay);
        }
        hw.advance_monotonic_epoch(state.epoch)?;
        hw.advance_version_floors(state.firmware_version, state.configuration_version)?;
        hw.erase_volatile_epoch_keys()?;
        if !hw.volatile_epoch_keys_erased()? {
            return Err(Error::Integrity);
        }
        let mut proof = BootRecoveryProof {
            generation: state.generation,
            epoch: state.epoch,
            firmware_version: state.firmware_version,
            configuration_version: state.configuration_version,
            journal_head: state.journal_head,
            boot_measurement: hw.boot_measurement()?,
            volatile_keys_erased: true,
            tag: ZERO_TAG,
        };
        proof.tag = hw.authenticate(b"GarudaNet/boot-proof/v1", &[&proof.signing_bytes()])?;
        Ok((state, proof))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedUpdateManifest {
    pub component_id: [u8; 16],
    pub firmware_version: u32,
    pub configuration_version: u32,
    pub image_digest: Digest,
    pub required_boot_measurement: Digest,
    pub signature: Vec<u8>,
}

impl SignedUpdateManifest {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(112);
        out.extend_from_slice(b"GarudaNet/SUIT-manifest/v1");
        out.extend_from_slice(&self.component_id);
        out.extend_from_slice(&self.firmware_version.to_le_bytes());
        out.extend_from_slice(&self.configuration_version.to_le_bytes());
        out.extend_from_slice(&self.image_digest);
        out.extend_from_slice(&self.required_boot_measurement);
        out
    }

    /// RFC 9019-style authorization gate. The bootloader must still stage and
    /// install the image disruption-safely before raising hardware floors.
    pub fn authorize<H, V>(&self, image: &[u8], hw: &H, verifier: &V) -> Result<()>
    where
        H: SecureHardware,
        V: crate::protocol::AttestationVerifier,
    {
        if !verifier.verify(&self.signing_bytes(), &self.signature) {
            return Err(Error::Authentication);
        }
        if crate::crypto::hash(&[b"GarudaNet/update-image/v1", image]) != self.image_digest {
            return Err(Error::Integrity);
        }
        if self.required_boot_measurement != hw.boot_measurement()?
            || self.firmware_version <= hw.minimum_firmware_version()?
            || self.configuration_version < hw.minimum_configuration_version()?
        {
            return Err(Error::Replay);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto::hash, protocol::AttestationVerifier};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Clone)]
    struct MockHardware {
        key: Digest,
        epoch: Epoch,
        firmware: u32,
        configuration: u32,
        measurement: Digest,
        keys_erased: bool,
        erasure_effective: bool,
    }

    impl StateAuthenticator for MockHardware {
        fn authenticate(&self, domain: &[u8], parts: &[&[u8]]) -> Result<Digest> {
            let mut all = Vec::with_capacity(parts.len() + 2);
            all.push(self.key.as_slice());
            all.push(domain);
            all.extend_from_slice(parts);
            Ok(hash(&all))
        }
    }
    impl SecureHardware for MockHardware {
        fn monotonic_epoch(&self) -> Result<Epoch> {
            Ok(self.epoch)
        }
        fn advance_monotonic_epoch(&mut self, epoch: Epoch) -> Result<()> {
            if epoch < self.epoch {
                return Err(Error::Replay);
            }
            self.epoch = epoch;
            Ok(())
        }
        fn minimum_firmware_version(&self) -> Result<u32> {
            Ok(self.firmware)
        }
        fn minimum_configuration_version(&self) -> Result<u32> {
            Ok(self.configuration)
        }
        fn advance_version_floors(&mut self, firmware: u32, configuration: u32) -> Result<()> {
            if firmware < self.firmware || configuration < self.configuration {
                return Err(Error::Replay);
            }
            self.firmware = firmware;
            self.configuration = configuration;
            Ok(())
        }
        fn boot_measurement(&self) -> Result<Digest> {
            Ok(self.measurement)
        }
        fn erase_volatile_epoch_keys(&mut self) -> Result<()> {
            self.keys_erased = self.erasure_effective;
            Ok(())
        }
        fn volatile_epoch_keys_erased(&self) -> Result<bool> {
            Ok(self.keys_erased)
        }
    }
    fn hardware() -> MockHardware {
        MockHardware {
            key: [0xA5; 32],
            epoch: 0,
            firmware: 1,
            configuration: 1,
            measurement: [0x5A; 32],
            keys_erased: false,
            erasure_effective: true,
        }
    }
    fn unique_path(label: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("garudanet-{label}-{unique}"))
    }

    #[test]
    fn authenticated_chain_recovers_torn_tail_and_rejects_rewrite() {
        let path = unique_path("journal");
        let journal = Journal::open(&path);
        let hw = hardware();
        journal
            .append(
                &Record {
                    kind: RecordKind::RosterCommitted,
                    epoch: 4,
                    payload: vec![1, 2, 3],
                },
                &hw,
            )
            .unwrap();
        journal
            .append(
                &Record {
                    kind: RecordKind::AttestationCommitted,
                    epoch: 4,
                    payload: vec![4, 5],
                },
                &hw,
            )
            .unwrap();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"GNJ").unwrap();
        drop(file);
        assert_eq!(
            journal.recovery_point(&hw).unwrap(),
            RecoveryPoint::AttestationCommitted(4)
        );
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[49] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(journal.recover(&hw), Err(Error::Integrity));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn atomic_slots_reject_rollback_and_prove_boot_key_erasure() {
        let base = unique_path("state");
        let store = AtomicStateStore::open(&base);
        let mut hw = hardware();
        let journal_path = unique_path("state-journal");
        let journal = Journal::open(&journal_path);
        let journal_head = journal
            .append(
                &Record {
                    kind: RecordKind::AttestationCommitted,
                    epoch: 8,
                    payload: vec![8],
                },
                &hw,
            )
            .unwrap();
        let state = |epoch, payload| DurableState {
            generation: 0,
            epoch,
            firmware_version: 2,
            configuration_version: 3,
            journal_head,
            payload,
        };
        store.commit(state(7, vec![7]), &mut hw).unwrap();
        store.commit(state(8, vec![8]), &mut hw).unwrap();
        assert_eq!(store.commit(state(7, vec![9]), &mut hw), Err(Error::Replay));
        let (recovered, proof) = store.recover_at_boot(&journal, &mut hw).unwrap();
        assert_eq!(recovered.epoch, 8);
        assert_eq!(recovered.payload, vec![8]);
        assert!(hw.keys_erased);
        proof.verify(&hw).unwrap();
        let journal_bytes = std::fs::read(&journal_path).unwrap();
        std::fs::write(&journal_path, []).unwrap();
        assert!(matches!(
            store.recover_at_boot(&journal, &mut hw),
            Err(Error::Integrity)
        ));
        std::fs::write(&journal_path, journal_bytes).unwrap();
        let mut failed_erasure = hw.clone();
        failed_erasure.keys_erased = false;
        failed_erasure.erasure_effective = false;
        assert!(matches!(
            store.recover_at_boot(&journal, &mut failed_erasure),
            Err(Error::Integrity)
        ));
        let mut newest_slot = std::fs::read(&store.slot_b).unwrap();
        newest_slot[60] ^= 1;
        std::fs::write(&store.slot_b, newest_slot).unwrap();
        hw.keys_erased = false;
        assert!(matches!(
            store.recover_at_boot(&journal, &mut hw),
            Err(Error::Replay)
        ));
        for path in [&store.slot_a, &store.slot_b] {
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_file(journal_path);
    }

    struct TestVerifier;
    impl AttestationVerifier for TestVerifier {
        fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
            signature == hash(&[b"test-update-key", message])
        }
    }

    #[test]
    fn signed_update_manifest_enforces_signature_measurement_and_versions() {
        let hw = hardware();
        let image = b"firmware-v2";
        let mut manifest = SignedUpdateManifest {
            component_id: *b"GARUDANET-SENSOR",
            firmware_version: 2,
            configuration_version: 1,
            image_digest: hash(&[b"GarudaNet/update-image/v1", image]),
            required_boot_measurement: hw.measurement,
            signature: Vec::new(),
        };
        manifest.signature = hash(&[b"test-update-key", &manifest.signing_bytes()]).to_vec();
        manifest.authorize(image, &hw, &TestVerifier).unwrap();
        let mut rollback = manifest.clone();
        rollback.firmware_version = 1;
        rollback.signature = hash(&[b"test-update-key", &rollback.signing_bytes()]).to_vec();
        assert_eq!(
            rollback.authorize(image, &hw, &TestVerifier),
            Err(Error::Replay)
        );
    }
}
