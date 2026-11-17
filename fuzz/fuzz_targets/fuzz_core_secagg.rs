#![no_main]

//! The sensor side of the aggregation rounds in the embedded core, driven
//! by bytes a gateway controls and checked differentially against the host
//! sensor.
//!
//! A core sensor and a host sensor share roots and entropy. Both deal, and
//! the deals must be identical. The input then supplies share deliveries, a
//! participant set, a survivor roster and relayed echoes. After every step
//! the two sensors must agree on acceptance, and whenever both produce an
//! object the bytes must be equal. Nothing may panic.
//!
//! Agreement means the same outcome class: accepted, or refused for the
//! same reason. Flag bits add out-of-order and repeated steps: an echo
//! before the mask, a repeated delivery, a second mask, a second roster, a
//! release for the second roster, an abort before the release.
//!
//! Input: flags(1) ‖ count(1) ‖ count x delivery(156) ‖ participants(8) ‖
//! roster(26) ‖ second roster(26) ‖ echoes(20 each).

use std::collections::BTreeSet;

use garudanet::{
    NodeId,
    error::Error as HostError,
    aggregation::{
        Entropy, PairwiseRoots, RosterEcho, SecAggNode, ShareDelivery, SurvivorRoster,
    },
    crypto::{hash, xof},
    rounds::encode_echoes,
};
use garudanet_core::{JoinSignatures, RootTable, SensorSecAgg, VerifiedRoster};
use libfuzzer_sys::fuzz_target;

const MEMBERS: NodeId = 4;
const THRESHOLD: usize = 3;
const TWIN: NodeId = 2;
const EPOCH: u32 = 1;

struct Fixed {
    seed: [u8; 32],
    counter: u64,
}

impl Fixed {
    fn draw(&mut self, output: &mut [u8]) {
        xof(&[&self.seed, &self.counter.to_le_bytes()], output);
        self.counter += 1;
    }
}

impl Entropy for Fixed {
    fn fill(&mut self, output: &mut [u8]) -> garudanet::error::Result<()> {
        self.draw(output);
        Ok(())
    }
}

impl garudanet_core::Entropy for Fixed {
    fn fill(&mut self, output: &mut [u8]) -> garudanet_core::Result<()> {
        self.draw(output);
        Ok(())
    }
}

/// The signature is not under test here: every roster counts as signed.
struct AcceptAll;

impl JoinSignatures for AcceptAll {
    fn verify(&mut self, _: &[u8], _: &[&[u8]], _: &[u8]) -> garudanet_core::Result<()> {
        Ok(())
    }

    fn sign(&mut self, _: &[&[u8]], _: &mut [u8]) -> garudanet_core::Result<usize> {
        Err(garudanet_core::Error::InvalidState)
    }
}

fn roots() -> PairwiseRoots {
    let roots = (1..=MEMBERS)
        .filter(|peer| *peer != TWIN)
        .map(|peer| {
            let (low, high) = (peer.min(TWIN), peer.max(TWIN));
            (
                peer,
                hash(&[b"fuzz-root", &low.to_le_bytes(), &high.to_le_bytes()]),
            )
        })
        .collect();
    PairwiseRoots::new(1, 1, TWIN, roots).expect("fixture roots")
}

/// Outcome classes shared by the two crates.
#[derive(Debug, PartialEq)]
enum Class {
    Accepted,
    Malformed,
    Authentication,
    Replay,
    Threshold,
    Duplicate,
    InvalidShare,
    InvalidState,
    Roster,
    Equivocation,
    Other,
}

fn host_class<T>(result: &Result<T, HostError>) -> Class {
    match result {
        Ok(_) => Class::Accepted,
        Err(HostError::InvalidFrame) => Class::Malformed,
        Err(HostError::Authentication) => Class::Authentication,
        Err(HostError::Replay) => Class::Replay,
        Err(HostError::Threshold { .. }) => Class::Threshold,
        Err(HostError::DuplicateId) => Class::Duplicate,
        Err(HostError::InvalidShare) => Class::InvalidShare,
        Err(HostError::InvalidState) => Class::InvalidState,
        Err(HostError::RosterMismatch) => Class::Roster,
        Err(HostError::Equivocation) => Class::Equivocation,
        Err(_) => Class::Other,
    }
}

fn core_class<T>(result: &garudanet_core::Result<T>) -> Class {
    use garudanet_core::Error;
    match result {
        Ok(_) => Class::Accepted,
        Err(Error::Malformed) => Class::Malformed,
        Err(Error::Authentication) => Class::Authentication,
        Err(Error::Replay) => Class::Replay,
        Err(Error::Threshold) => Class::Threshold,
        Err(Error::Duplicate) => Class::Duplicate,
        Err(Error::InvalidShare) => Class::InvalidShare,
        Err(Error::InvalidState) => Class::InvalidState,
        Err(Error::Roster) => Class::Roster,
        Err(Error::Equivocation) => Class::Equivocation,
        Err(_) => Class::Other,
    }
}

struct Twins {
    host: SecAggNode,
    core: SensorSecAgg<8>,
    table: RootTable<8>,
}

impl Twins {
    fn deal(&mut self, epoch: u32) {
        let entropy = || Fixed {
            seed: [0x51; 32],
            counter: u64::from(epoch) << 32,
        };
        let mut core_deal = vec![0u8; self.core.deal_len()];
        let core = self
            .core
            .deal(epoch, &mut self.table, &mut entropy(), &mut core_deal);
        let host = self.host.deal(epoch, &mut entropy());
        assert_eq!(host_class(&host), core_class(&core), "deal");
        if let Ok(host) = host {
            assert_eq!(core_deal, host.encode().expect("deal encodes"));
        }
    }

    fn receive(&mut self, delivery: &[u8]) {
        let host = ShareDelivery::decode(delivery)
            .and_then(|delivery| self.host.receive_share(&delivery));
        let core = self.core.receive_share(delivery, &mut self.table);
        assert_eq!(host_class(&host), core_class(&core), "receive_share");
    }

    fn mask(&mut self, bitmap: u64) {
        let participants: BTreeSet<NodeId> = (1..=64u16)
            .filter(|id| bitmap & (1u64 << (id - 1)) != 0)
            .collect();
        let reading = [7u32, 9];
        let host = self.host.mask(&participants, &reading);
        let mut core_input = [0u8; 64];
        let core = self
            .core
            .mask(bitmap, &reading, &mut self.table, &mut core_input);
        assert_eq!(host_class(&host), core_class(&core), "mask");
        if let (Ok(host), Ok(len)) = (&host, core) {
            assert_eq!(host.encode().expect("input encodes"), &core_input[..len]);
        }
    }

    fn roster(bytes: &[u8]) -> (SurvivorRoster, VerifiedRoster) {
        let mut signed = [0u8; SurvivorRoster::ENCODED_BYTES + 2];
        signed[..bytes.len()].copy_from_slice(bytes);
        let roster = SurvivorRoster::decode(&signed[..SurvivorRoster::ENCODED_BYTES])
            .expect("any 26 bytes decode as a roster");
        let verified =
            VerifiedRoster::verify(&signed, &[], &mut AcceptAll).expect("signed roster");
        assert_eq!(verified.digest(), &roster.digest().expect("roster digest"));
        (roster, verified)
    }

    fn echo(&mut self, roster: &(SurvivorRoster, VerifiedRoster)) {
        let host = self.host.echo(&roster.0);
        let mut core_echoes = [0u8; 64 * RosterEcho::ENCODED_BYTES];
        let core = self.core.echo(&roster.1, &mut self.table, &mut core_echoes);
        assert_eq!(host_class(&host), core_class(&core), "echo");
        if let (Ok(host), Ok(len)) = (&host, core) {
            assert_eq!(encode_echoes(host), &core_echoes[..len]);
        }
    }

    fn release(&mut self, roster: &(SurvivorRoster, VerifiedRoster), relayed: &[u8]) -> bool {
        let echoes: Vec<RosterEcho> = relayed
            .chunks_exact(RosterEcho::ENCODED_BYTES)
            .map(|echo| RosterEcho::decode(echo).expect("any 20 bytes decode as an echo"))
            .collect();
        let host = self.host.release(&roster.0, &echoes);
        let mut core_release = [0u8; 512];
        let core = self
            .core
            .release(&roster.1, relayed, &mut self.table, &mut core_release);
        assert_eq!(host_class(&host), core_class(&core), "release");
        if let (Ok(host), Ok(len)) = (&host, core) {
            assert_eq!(
                host.encode().expect("release encodes"),
                &core_release[..len]
            );
            // The release never carries both secrets of one dealer.
            assert!(
                host.self_mask_shares
                    .keys()
                    .all(|dealer| !host.recovery_shares.contains_key(dealer))
            );
            return true;
        }
        false
    }
}

fuzz_target!(|data: &[u8]| {
    let mut table = RootTable::<8>::new(1, 1, TWIN).expect("fixture table");
    roots().install_into(&mut table).expect("fixture roots fit");
    let mut twins = Twins {
        core: SensorSecAgg::<8>::new(&table, THRESHOLD as u8).expect("fixture core"),
        host: SecAggNode::new(roots(), THRESHOLD).expect("fixture host"),
        table,
    };
    twins.deal(EPOCH);

    let flags = data.first().copied().unwrap_or(0);
    let mut rest = data.get(1..).unwrap_or_default();
    let mut take = |len: usize| -> &[u8] {
        let (head, tail) = rest.split_at(len.min(rest.len()));
        rest = tail;
        head
    };
    let count = usize::from(take(1).first().copied().unwrap_or(0) % 4);
    let deliveries: Vec<&[u8]> = (0..count)
        .map(|_| take(ShareDelivery::ENCODED_BYTES))
        .collect();
    let mut bitmap = [0u8; 8];
    let chosen = take(8);
    bitmap[..chosen.len()].copy_from_slice(chosen);
    let bitmap = u64::from_le_bytes(bitmap);
    let first = Twins::roster(take(SurvivorRoster::ENCODED_BYTES));
    let second = Twins::roster(take(SurvivorRoster::ENCODED_BYTES));
    let relayed = &rest[..rest.len() - rest.len() % RosterEcho::ENCODED_BYTES];

    if flags & 0x01 != 0 {
        twins.echo(&first);
    }
    for delivery in &deliveries {
        twins.receive(delivery);
    }
    if flags & 0x08 != 0 {
        if let Some(delivery) = deliveries.first() {
            twins.receive(delivery);
        }
    }
    twins.mask(bitmap);
    if flags & 0x02 != 0 {
        twins.mask(bitmap);
    }
    twins.echo(&first);
    if flags & 0x04 != 0 {
        twins.echo(&second);
    }
    if flags & 0x20 != 0 {
        twins.host.abort_round();
        twins.core.abort_round();
    }
    let chosen = if flags & 0x10 != 0 { &second } else { &first };
    if twins.release(chosen, relayed) {
        // A second release, for either roster, is refused by both.
        assert!(!twins.release(&first, relayed));
        assert!(!twins.release(&second, relayed));
    }
    assert_eq!(twins.host.last_epoch(), twins.core.last_epoch());
    assert_eq!(twins.host.round_epoch(), twins.core.round_epoch());

    // The epoch is spent; the next one deals afresh and identically.
    twins.deal(EPOCH);
    twins.deal(EPOCH + 1);
    assert_eq!(twins.host.last_epoch(), EPOCH + 1);
});
