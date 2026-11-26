use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use zeroize::Zeroize;

pub use crate::aggregation::SurvivorRoster;
use crate::{
    Digest, Epoch, NodeId, Reading, Seed,
    accumulator::{EpochAccumulator, Witness, verify_witness},
    aggregation::{
        EpochContext, RosterEcho, SecretKind, ShareDeal, ShareDelivery, Submission, UnmaskRelease,
        member_bitmap, unmask, validate_threshold,
    },
    error::{Error, Result},
    shamir::{ReconstructionPlan, Share},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggregatorState {
    Idle,
    /// Epoch announced; share deals are being collected.
    Advertised,
    /// Participant set fixed; masked inputs are being collected.
    Collecting,
    RosterCommitted,
    Unmasking,
    Finalized,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSurvivorRoster {
    pub roster: SurvivorRoster,
    pub signature: Vec<u8>,
}

impl SignedSurvivorRoster {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let mut out = b"EPICWSN-v1/survivor-roster".to_vec();
        out.extend_from_slice(&self.roster.encode()?);
        Ok(out)
    }

    /// Wire encoding: the roster, then the length-prefixed signature.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.roster.encode()?;
        let len = u16::try_from(self.signature.len()).map_err(|_| Error::InvalidFrame)?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() < SurvivorRoster::ENCODED_BYTES + 2 {
            return Err(Error::InvalidFrame);
        }
        let (roster, rest) = input.split_at(SurvivorRoster::ENCODED_BYTES);
        let (len, signature) = rest.split_at(2);
        if usize::from(u16::from_le_bytes([len[0], len[1]])) != signature.len() {
            return Err(Error::InvalidFrame);
        }
        Ok(Self {
            roster: SurvivorRoster::decode(roster)?,
            signature: signature.to_vec(),
        })
    }

    /// Authenticates the roster as coming from the aggregator. This protects
    /// against outsiders only. Protection against an equivocating aggregator
    /// comes from the pairwise roster echo in `aggregation::SecAggNode`.
    pub fn verify(&self, verifier: &impl AttestationVerifier) -> Result<()> {
        if verifier.verify(&self.signing_bytes()?, &self.signature) {
            Ok(())
        } else {
            Err(Error::Authentication)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    pub epoch: Epoch,
    pub aggregate: Reading,
    pub accumulator: Digest,
    pub root: Digest,
    pub survivor_bitmap: u64,
    pub signature: Vec<u8>,
}

impl Attestation {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"EPICWSN-v1/attestation".to_vec();
        out.extend_from_slice(&self.epoch.to_le_bytes());
        for value in &self.aggregate {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&self.accumulator);
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.survivor_bitmap.to_le_bytes());
        out
    }
}

pub trait AttestationSigner {
    fn sign(&self, message: &[u8]) -> Vec<u8>;
}
pub trait AttestationVerifier {
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool;
}
impl<T: AttestationSigner + ?Sized> AttestationSigner for &T {
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        (**self).sign(message)
    }
}
impl<T: AttestationVerifier + ?Sized> AttestationVerifier for Box<T> {
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        (**self).verify(message, signature)
    }
}

/// A released share that failed verification against the dealer's
/// commitments. The holder is the party that supplied it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareFault {
    pub holder: NodeId,
    pub dealer: NodeId,
    pub kind: SecretKind,
}

/// Aggregator-side epoch state machine. The aggregator is not trusted for
/// privacy: it only ever holds sealed shares, commitments, hints, masked
/// inputs, and the shares that survivors choose to release.
pub struct Aggregator {
    pub state: AggregatorState,
    cluster: u8,
    generation: u32,
    members: BTreeSet<NodeId>,
    threshold: usize,
    dimensions: usize,
    epoch: Epoch,
    previous_chain: Digest,
    deals: BTreeMap<NodeId, ShareDeal>,
    participants: BTreeSet<NodeId>,
    submissions: BTreeMap<NodeId, Submission>,
    signed_roster: Option<SignedSurvivorRoster>,
    echoes: Vec<RosterEcho>,
    echo_senders: BTreeSet<NodeId>,
    releases: BTreeMap<NodeId, UnmaskRelease>,
    faults: Vec<ShareFault>,
    /// For each dealer, the participants that reported its share pair as
    /// missing or invalid in the current epoch.
    complaints: BTreeMap<NodeId, BTreeSet<NodeId>>,
    complainants: BTreeSet<NodeId>,
    /// Members whose deals are refused until they are released.
    quarantined: BTreeSet<NodeId>,
}

impl Aggregator {
    pub fn new(
        cluster: u8,
        generation: u32,
        members: impl IntoIterator<Item = NodeId>,
        threshold: usize,
        dimensions: usize,
        previous_chain: Digest,
    ) -> Result<Self> {
        let members: BTreeSet<_> = members.into_iter().collect();
        validate_threshold(members.len(), threshold)?;
        member_bitmap(&members)?;
        if dimensions == 0 {
            return Err(Error::InvalidConfig("aggregate needs one dimension"));
        }
        Ok(Self {
            state: AggregatorState::Idle,
            cluster,
            generation,
            members,
            threshold,
            dimensions,
            epoch: 0,
            previous_chain,
            deals: BTreeMap::new(),
            participants: BTreeSet::new(),
            submissions: BTreeMap::new(),
            signed_roster: None,
            echoes: Vec::new(),
            echo_senders: BTreeSet::new(),
            releases: BTreeMap::new(),
            faults: Vec::new(),
            complaints: BTreeMap::new(),
            complainants: BTreeSet::new(),
            quarantined: BTreeSet::new(),
        })
    }

    /// Restores an aggregator whose last advertised epoch was `last_epoch`
    /// and whose accumulator chain stood at `previous_chain`. Both must come
    /// from durable storage. A restarted aggregator that began again at
    /// epoch 0 would advertise epochs it has already used. Quarantines are
    /// operator decisions held in memory: the caller applies them again
    /// after a restart.
    pub fn resume(
        cluster: u8,
        generation: u32,
        members: impl IntoIterator<Item = NodeId>,
        threshold: usize,
        dimensions: usize,
        previous_chain: Digest,
        last_epoch: Epoch,
    ) -> Result<Self> {
        let mut aggregator = Self::new(
            cluster,
            generation,
            members,
            threshold,
            dimensions,
            previous_chain,
        )?;
        aggregator.epoch = last_epoch;
        Ok(aggregator)
    }

    pub fn context(&self) -> EpochContext {
        EpochContext {
            cluster: self.cluster,
            generation: self.generation,
            epoch: self.epoch,
            threshold: self.threshold as u8,
        }
    }

    pub fn participants(&self) -> &BTreeSet<NodeId> {
        &self.participants
    }

    /// The survivor roster of the current epoch, once it is frozen.
    pub fn signed_roster(&self) -> Option<&SignedSurvivorRoster> {
        self.signed_roster.as_ref()
    }

    /// Shares that failed verification in the current epoch.
    pub fn share_faults(&self) -> &[ShareFault] {
        &self.faults
    }

    fn check_complaints(&self, holder: NodeId, dealers: &BTreeSet<NodeId>) -> Result<()> {
        if self.state != AggregatorState::Collecting {
            return Err(Error::InvalidState);
        }
        if !self.participants.contains(&holder)
            || dealers.contains(&holder)
            || !dealers.is_subset(&self.participants)
        {
            return Err(Error::RosterMismatch);
        }
        if self.complainants.contains(&holder) {
            return Err(Error::DuplicateId);
        }
        Ok(())
    }

    /// Records which dealers' share pairs `holder` reports as missing or
    /// invalid. A sealed pair is readable only by its holder, so the
    /// aggregator cannot check a complaint; it records who said what. One
    /// report per participant and epoch.
    pub fn record_complaints(&mut self, holder: NodeId, dealers: &BTreeSet<NodeId>) -> Result<()> {
        self.check_complaints(holder, dealers)?;
        self.complainants.insert(holder);
        for dealer in dealers {
            self.complaints.entry(*dealer).or_default().insert(holder);
        }
        Ok(())
    }

    /// Round 2 for a masked input that carries a complaint. Both are
    /// recorded or neither: a masked input under an invalid complaint is
    /// not an accepted input.
    pub fn submit_with_complaints(
        &mut self,
        submission: Submission,
        dealers: &BTreeSet<NodeId>,
    ) -> Result<()> {
        let holder = submission.node;
        self.check_complaints(holder, dealers)?;
        self.submit(submission)?;
        self.record_complaints(holder, dealers)
    }

    /// Complaints of the current epoch: for each dealer, who reported it.
    pub fn deal_complaints(&self) -> &BTreeMap<NodeId, BTreeSet<NodeId>> {
        &self.complaints
    }

    /// The number of faulty sensors the attribution rule assumes at most:
    /// the collusion bound of the roster, `2t - n - 1`, and at least one.
    pub fn fault_bound(&self) -> usize {
        crate::aggregation::collusion_bound(self.members.len(), self.threshold).max(1)
    }

    /// Holders that reported more dealers than [`fault_bound`]
    /// (Self::fault_bound) allows to be faulty. If the assumption holds and
    /// the holder's deliveries were not corrupted on the way, such a holder
    /// is itself faulty. Its reports are set aside either way.
    pub fn suspect_holders(&self) -> BTreeSet<NodeId> {
        let bound = self.fault_bound();
        let mut reported: BTreeMap<NodeId, usize> = BTreeMap::new();
        for holders in self.complaints.values() {
            for holder in holders {
                *reported.entry(*holder).or_default() += 1;
            }
        }
        reported
            .into_iter()
            .filter(|(_, dealers)| *dealers > bound)
            .map(|(holder, _)| holder)
            .collect()
    }

    /// Dealers reported by more holders than [`fault_bound`]
    /// (Self::fault_bound) allows to be faulty, not counting the
    /// [`suspect_holders`](Self::suspect_holders). If at most that many
    /// sensors are faulty, an honest holder could not use the dealer's
    /// share pair, so the dealer is faulty or its traffic was corrupted on
    /// the way. A complaint that stays below the bound is not resolved
    /// either way: the dealer, the holder or the relay may be at fault, and
    /// it remains in [`deal_complaints`](Self::deal_complaints). With more
    /// faulty sensors than the bound an honest dealer can be framed. The
    /// result is evidence for an operator, not a proof.
    pub fn suspect_dealers(&self) -> BTreeSet<NodeId> {
        let bound = self.fault_bound();
        let set_aside = self.suspect_holders();
        self.complaints
            .iter()
            .filter(|(_, holders)| holders.difference(&set_aside).count() > bound)
            .map(|(dealer, _)| *dealer)
            .collect()
    }

    /// Gives up the current epoch. Nothing is released, and the next epoch
    /// may be advertised. Use it when finalisation cannot reach the
    /// threshold, for example after a dealer's shares proved unusable.
    pub fn abort_epoch(&mut self) {
        if self.state != AggregatorState::Idle && self.state != AggregatorState::Finalized {
            self.releases.clear();
            self.state = AggregatorState::Failed;
        }
    }

    /// Refuses the member's deals from now on, so that it is not a
    /// participant: in the current epoch if it has not dealt yet, and in
    /// every later one. A deal already accepted stays. The roster and the
    /// pairwise roots are unchanged. Refused if fewer members than the
    /// threshold would remain able to deal.
    pub fn quarantine(&mut self, node: NodeId) -> Result<()> {
        if !self.members.contains(&node) {
            return Err(Error::RosterMismatch);
        }
        if !self.quarantined.contains(&node) {
            let remaining = self.members.len() - self.quarantined.len() - 1;
            if remaining < self.threshold {
                return Err(Error::Threshold {
                    got: remaining,
                    required: self.threshold,
                });
            }
        }
        self.quarantined.insert(node);
        Ok(())
    }

    /// Lifts a quarantine.
    pub fn release_quarantine(&mut self, node: NodeId) {
        self.quarantined.remove(&node);
    }

    pub fn quarantined(&self) -> &BTreeSet<NodeId> {
        &self.quarantined
    }

    fn roster(&self) -> Result<&SurvivorRoster> {
        self.signed_roster
            .as_ref()
            .map(|signed| &signed.roster)
            .ok_or(Error::InvalidState)
    }

    /// Round 0. Opens a new epoch and starts collecting share deals.
    pub fn advertise(&mut self, epoch: Epoch) -> Result<EpochContext> {
        if self.state != AggregatorState::Idle
            && self.state != AggregatorState::Finalized
            && self.state != AggregatorState::Failed
        {
            return Err(Error::InvalidState);
        }
        if epoch <= self.epoch {
            return Err(Error::Replay);
        }
        self.epoch = epoch;
        self.deals.clear();
        self.participants.clear();
        self.submissions.clear();
        self.signed_roster = None;
        self.echoes.clear();
        self.echo_senders.clear();
        self.releases.clear();
        self.faults.clear();
        self.complaints.clear();
        self.complainants.clear();
        self.state = AggregatorState::Advertised;
        Ok(self.context())
    }

    /// Round 1. Records one member's share deal for this epoch.
    pub fn accept_deal(&mut self, deal: ShareDeal) -> Result<()> {
        if self.state != AggregatorState::Advertised {
            return Err(Error::InvalidState);
        }
        if deal.context != self.context() {
            return Err(Error::RosterMismatch);
        }
        deal.validate(&self.members)?;
        if self.quarantined.contains(&deal.dealer) {
            return Err(Error::Quarantined);
        }
        if self.deals.contains_key(&deal.dealer) {
            return Err(Error::DuplicateId);
        }
        self.deals.insert(deal.dealer, deal);
        Ok(())
    }

    /// Fixes the participant set to the members that dealt. Every survivor
    /// masks against exactly this set.
    pub fn close_dealing(&mut self) -> Result<BTreeSet<NodeId>> {
        if self.state != AggregatorState::Advertised {
            return Err(Error::InvalidState);
        }
        if self.deals.len() < self.threshold {
            self.state = AggregatorState::Failed;
            return Err(Error::Threshold {
                got: self.deals.len(),
                required: self.threshold,
            });
        }
        self.participants = self.deals.keys().copied().collect();
        self.state = AggregatorState::Collecting;
        Ok(self.participants.clone())
    }

    /// Sealed share pairs that every other participant addressed to `holder`.
    pub fn deliveries_for(&self, holder: NodeId) -> Result<Vec<ShareDelivery>> {
        if self.state != AggregatorState::Collecting {
            return Err(Error::InvalidState);
        }
        if !self.participants.contains(&holder) {
            return Err(Error::RosterMismatch);
        }
        self.deals
            .values()
            .filter(|deal| deal.dealer != holder)
            .map(|deal| deal.delivery_for(holder))
            .collect()
    }

    /// Round 2. Records one participant's masked input.
    pub fn submit(&mut self, submission: Submission) -> Result<()> {
        if self.state != AggregatorState::Collecting {
            return Err(Error::InvalidState);
        }
        if !self.participants.contains(&submission.node)
            || submission.masked.len() != self.dimensions
        {
            return Err(Error::RosterMismatch);
        }
        if self.submissions.contains_key(&submission.node) {
            return Err(Error::DuplicateId);
        }
        self.submissions.insert(submission.node, submission);
        Ok(())
    }

    /// Round 3. Fixes and signs the survivor roster.
    pub fn freeze_roster(
        &mut self,
        signer: &impl AttestationSigner,
    ) -> Result<&SignedSurvivorRoster> {
        if self.state != AggregatorState::Collecting {
            return Err(Error::InvalidState);
        }
        let survivors = self.submissions.keys().copied().collect::<BTreeSet<_>>();
        if survivors.len() < self.threshold {
            self.state = AggregatorState::Failed;
            return Err(Error::Threshold {
                got: survivors.len(),
                required: self.threshold,
            });
        }
        let mut signed = SignedSurvivorRoster {
            roster: SurvivorRoster {
                context: self.context(),
                participants: self.participants.clone(),
                survivors,
            },
            signature: Vec::new(),
        };
        signed.signature = signer.sign(&signed.signing_bytes()?);
        self.state = AggregatorState::RosterCommitted;
        Ok(self.signed_roster.insert(signed))
    }

    /// Stores roster echoes from one survivor for relay. The aggregator
    /// cannot verify or forge the tags; they are keyed between sensors.
    pub fn relay_echoes(&mut self, sender: NodeId, echoes: &[RosterEcho]) -> Result<()> {
        if self.state != AggregatorState::RosterCommitted {
            return Err(Error::InvalidState);
        }
        let roster = self.roster()?;
        if !roster.survivors.contains(&sender)
            || echoes.iter().any(|echo| {
                echo.sender != sender
                    || echo.recipient == sender
                    || !roster.survivors.contains(&echo.recipient)
            })
        {
            return Err(Error::RosterMismatch);
        }
        // One echo set per survivor and one echo per recipient. Without
        // this a single survivor could flood every other survivor's relay.
        let recipients: BTreeSet<NodeId> = echoes.iter().map(|echo| echo.recipient).collect();
        if recipients.len() != echoes.len() || !self.echo_senders.insert(sender) {
            return Err(Error::DuplicateId);
        }
        self.echoes.extend_from_slice(echoes);
        Ok(())
    }

    pub fn echoes_for(&self, recipient: NodeId) -> Vec<RosterEcho> {
        self.echoes
            .iter()
            .copied()
            .filter(|echo| echo.recipient == recipient)
            .collect()
    }

    /// Round 4. Verifies and records the shares one survivor releases. Every
    /// share is checked against the dealer's commitments. A release with a
    /// forged share, a share for the wrong secret kind, or a share from a
    /// non-survivor is rejected as a whole and recorded as a fault.
    pub fn accept_release(&mut self, release: UnmaskRelease) -> Result<()> {
        if self.state != AggregatorState::RosterCommitted
            && self.state != AggregatorState::Unmasking
        {
            return Err(Error::InvalidState);
        }
        let roster = self.roster()?;
        let dropouts = roster.dropouts();
        if !roster.survivors.contains(&release.holder)
            || release.context != roster.context
            || release.roster_digest != roster.digest()?
            || release
                .self_mask_shares
                .keys()
                .any(|dealer| !roster.survivors.contains(dealer))
            || release
                .recovery_shares
                .keys()
                .any(|dealer| !dropouts.contains(dealer))
        {
            return Err(Error::RosterMismatch);
        }
        if self.releases.contains_key(&release.holder) {
            return Err(Error::DuplicateId);
        }
        let mut faults = Vec::new();
        for (kind, shares) in [
            (SecretKind::SelfMask, &release.self_mask_shares),
            (SecretKind::Recovery, &release.recovery_shares),
        ] {
            for (dealer, share) in shares {
                let deal = self.deals.get(dealer).ok_or(Error::RosterMismatch)?;
                if u16::from(share.x) != release.holder
                    || deal.verify_released(kind, share).is_err()
                {
                    faults.push(ShareFault {
                        holder: release.holder,
                        dealer: *dealer,
                        kind,
                    });
                }
            }
        }
        if !faults.is_empty() {
            self.faults.extend(faults);
            return Err(Error::InvalidShare);
        }
        self.releases.insert(release.holder, release);
        self.state = AggregatorState::Unmasking;
        Ok(())
    }

    fn released_shares(&self, kind: SecretKind, dealer: NodeId) -> Vec<Share> {
        self.releases
            .values()
            .filter_map(|release| match kind {
                SecretKind::SelfMask => release.self_mask_shares.get(&dealer),
                SecretKind::Recovery => release.recovery_shares.get(&dealer),
            })
            .cloned()
            .collect()
    }

    /// Reconstructs one secret of one dealer from the released shares.
    ///
    /// Every share in `self.releases` was checked against its dealer's
    /// commitment by [`Self::accept_release`], which stores a release only
    /// if all of its shares pass, so that check is not repeated here. The
    /// shares of every dealer come from the same holders unless a holder
    /// could not open some dealer's share pair, so the interpolation
    /// coefficients are computed once per set of holders and kept in
    /// `plans` for this finalization.
    fn reconstruct(
        &self,
        kind: SecretKind,
        dealer: NodeId,
        plans: &mut BTreeMap<Vec<u8>, ReconstructionPlan>,
    ) -> Result<Seed> {
        let shares = self.released_shares(kind, dealer);
        if shares.len() < self.threshold {
            return Err(Error::Threshold {
                got: shares.len(),
                required: self.threshold,
            });
        }
        let threshold = u8::try_from(self.threshold).map_err(|_| Error::InvalidShare)?;
        let xs: Vec<u8> = shares.iter().map(|share| share.x).collect();
        let plan = match plans.entry(xs) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let plan = ReconstructionPlan::new(entry.key(), threshold)?;
                entry.insert(plan)
            }
        };
        self.deals
            .get(&dealer)
            .ok_or(Error::RosterMismatch)?
            .reconstruct_with(kind, plan, &shares)
    }

    fn recover_and_unmask(&self) -> Result<Reading> {
        let roster = self.roster()?;
        let mut self_seeds = BTreeMap::new();
        let mut pair_seeds = BTreeMap::new();
        let mut plans = BTreeMap::new();
        let result = (|| {
            for survivor in &roster.survivors {
                self_seeds.insert(
                    *survivor,
                    self.reconstruct(SecretKind::SelfMask, *survivor, &mut plans)?,
                );
            }
            for dropout in roster.dropouts() {
                let mut recovery = self.reconstruct(SecretKind::Recovery, dropout, &mut plans)?;
                let deal = self.deals.get(&dropout).ok_or(Error::RosterMismatch)?;
                for survivor in &roster.survivors {
                    let seed = deal.recovered_pair_seed(&recovery, *survivor);
                    match seed {
                        Ok(seed) => pair_seeds.insert((*survivor, dropout), seed),
                        Err(error) => {
                            recovery.zeroize();
                            return Err(error);
                        }
                    };
                }
                recovery.zeroize();
            }
            let submissions: Vec<_> = self.submissions.values().cloned().collect();
            unmask(
                self.epoch,
                &roster.participants,
                &submissions,
                self.dimensions,
                &self_seeds,
                &pair_seeds,
            )
        })();
        self_seeds.values_mut().for_each(Seed::zeroize);
        pair_seeds.values_mut().for_each(Seed::zeroize);
        result
    }

    /// Reconstructs the epoch secrets from verified releases, removes the
    /// masks and signs the aggregate. Returns `Threshold` while too few
    /// releases have arrived; the caller may add releases and retry. Any
    /// verification failure ends the epoch in `Failed`.
    pub fn finalize(
        &mut self,
        signer: &impl AttestationSigner,
    ) -> Result<(Attestation, EpochAccumulator)> {
        if self.state != AggregatorState::RosterCommitted
            && self.state != AggregatorState::Unmasking
        {
            return Err(Error::InvalidState);
        }
        let aggregate = match self.recover_and_unmask() {
            Ok(aggregate) => aggregate,
            Err(error @ Error::Threshold { .. }) => return Err(error),
            Err(error) => {
                self.state = AggregatorState::Failed;
                return Err(error);
            }
        };
        let commitments = self
            .submissions
            .values()
            .map(|s| (s.node, s.commitment))
            .collect();
        let accumulator = EpochAccumulator::build(self.epoch, self.previous_chain, commitments)?;
        let mut attestation = Attestation {
            epoch: self.epoch,
            aggregate,
            accumulator: accumulator.chain,
            root: accumulator.root,
            survivor_bitmap: accumulator.survivor_bitmap,
            signature: Vec::new(),
        };
        attestation.signature = signer.sign(&attestation.signing_bytes());
        self.previous_chain = accumulator.chain;
        self.releases.clear();
        self.state = AggregatorState::Finalized;
        Ok((attestation, accumulator))
    }
}

/// Stateful gateway acceptance policy. It prevents accepting a correctly
/// signed attestation with a stale epoch, undersized roster, unknown member,
/// or wrong aggregate dimension.
pub struct GatewayPolicy {
    allowed_members: u64,
    threshold: u32,
    dimensions: usize,
    last_epoch: Epoch,
    previous_chain: Digest,
}

impl GatewayPolicy {
    pub fn new(
        members: impl IntoIterator<Item = NodeId>,
        threshold: usize,
        dimensions: usize,
        last_epoch: Epoch,
        previous_chain: Digest,
    ) -> Result<Self> {
        let mut allowed_members = 0u64;
        let mut count = 0usize;
        for id in members {
            if id == 0 || id > 64 || allowed_members & (1u64 << (id - 1)) != 0 {
                return Err(Error::InvalidConfig(
                    "gateway member ids must be unique 1..=64",
                ));
            }
            allowed_members |= 1u64 << (id - 1);
            count += 1;
        }
        if threshold == 0 || threshold > count || 2 * threshold <= count || dimensions == 0 {
            return Err(Error::InvalidConfig("invalid gateway policy"));
        }
        Ok(Self {
            allowed_members,
            threshold: threshold as u32,
            dimensions,
            last_epoch,
            previous_chain,
        })
    }

    pub fn verify_and_advance(
        &mut self,
        attestation: &Attestation,
        verifier: &impl AttestationVerifier,
    ) -> Result<()> {
        if attestation.epoch <= self.last_epoch {
            return Err(Error::Replay);
        }
        if attestation.aggregate.len() != self.dimensions
            || attestation.survivor_bitmap & !self.allowed_members != 0
            || attestation.survivor_bitmap.count_ones() < self.threshold
        {
            return Err(Error::RosterMismatch);
        }
        verify_attestation(attestation, &self.previous_chain, verifier)?;
        self.last_epoch = attestation.epoch;
        self.previous_chain = attestation.accumulator;
        Ok(())
    }

    /// Full accumulator-consistency check for audit/release paths where the
    /// gateway has requested one witness for every counted contribution.
    pub fn verify_with_witnesses_and_advance(
        &mut self,
        attestation: &Attestation,
        witnesses: &[Witness],
        verifier: &impl AttestationVerifier,
    ) -> Result<()> {
        let mut witnessed = 0u64;
        for witness in witnesses {
            if witness.epoch != attestation.epoch
                || witness.node == 0
                || witness.node > 64
                || !verify_witness(witness, &attestation.root)
            {
                return Err(Error::Integrity);
            }
            let bit = 1u64 << (witness.node - 1);
            if witnessed & bit != 0 {
                return Err(Error::DuplicateId);
            }
            witnessed |= bit;
        }
        if witnessed != attestation.survivor_bitmap {
            return Err(Error::RosterMismatch);
        }
        self.verify_and_advance(attestation, verifier)
    }
}

pub fn verify_attestation(
    attestation: &Attestation,
    previous_chain: &Digest,
    verifier: &impl AttestationVerifier,
) -> Result<()> {
    if !verifier.verify(&attestation.signing_bytes(), &attestation.signature) {
        return Err(Error::Authentication);
    }
    let expected = crate::crypto::hash(&[
        b"chain",
        previous_chain,
        &attestation.epoch.to_le_bytes(),
        &attestation.root,
        &attestation.survivor_bitmap.to_le_bytes(),
    ]);
    if expected != attestation.accumulator {
        return Err(Error::Integrity);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregation::{
        SecAggNode,
        test_support::{TestEntropy, test_nodes},
    };
    use crate::crypto::hash;

    struct TestSigner;
    impl AttestationSigner for TestSigner {
        fn sign(&self, m: &[u8]) -> Vec<u8> {
            hash(&[b"test", m]).to_vec()
        }
    }
    impl AttestationVerifier for TestSigner {
        fn verify(&self, m: &[u8], s: &[u8]) -> bool {
            s == hash(&[b"test", m])
        }
    }

    struct Epoch1 {
        nodes: Vec<SecAggNode>,
        aggregator: Aggregator,
        roster: SurvivorRoster,
        submissions: Vec<Submission>,
    }

    /// Runs rounds 0 to 3 through the aggregator. `lost` submissions never
    /// arrive, so those nodes become dropouts.
    fn run_to_roster(count: NodeId, threshold: usize, lost: &[NodeId]) -> Epoch1 {
        let mut nodes = test_nodes(count, threshold, 1);
        let mut rng = TestEntropy::new(count as u8);
        let mut aggregator = Aggregator::new(1, 1, 1..=count, threshold, 1, [0; 32]).unwrap();
        aggregator.advertise(1).unwrap();
        for node in nodes.iter_mut() {
            aggregator
                .accept_deal(node.deal(1, &mut rng).unwrap())
                .unwrap();
        }
        let participants = aggregator.close_dealing().unwrap();
        let mut submissions = Vec::new();
        for node in nodes.iter_mut() {
            for delivery in aggregator.deliveries_for(node.id()).unwrap() {
                node.receive_share(&delivery).unwrap();
            }
            let submission = node
                .mask(&participants, &[u32::from(node.id()) * 10])
                .unwrap();
            if !lost.contains(&node.id()) {
                aggregator.submit(submission.clone()).unwrap();
            }
            submissions.push(submission);
        }
        let signed = aggregator.freeze_roster(&TestSigner).unwrap().clone();
        signed.verify(&TestSigner).unwrap();
        Epoch1 {
            nodes,
            aggregator,
            roster: signed.roster,
            submissions,
        }
    }

    fn releases(run: &mut Epoch1) -> Vec<UnmaskRelease> {
        for node in run.nodes.iter_mut() {
            if run.roster.survivors.contains(&node.id()) {
                let echoes = node.echo(&run.roster).unwrap();
                run.aggregator.relay_echoes(node.id(), &echoes).unwrap();
            }
        }
        let mut out = Vec::new();
        for node in run.nodes.iter_mut() {
            if run.roster.survivors.contains(&node.id()) {
                let echoes = run.aggregator.echoes_for(node.id());
                out.push(node.release(&run.roster, &echoes).unwrap());
            }
        }
        out
    }

    #[test]
    fn epoch_fails_closed_below_threshold() {
        let mut a = Aggregator::new(1, 1, 1..=4, 3, 1, [0; 32]).unwrap();
        a.advertise(1).unwrap();
        assert!(matches!(a.close_dealing(), Err(Error::Threshold { .. })));
        assert_eq!(a.state, AggregatorState::Failed);

        // Enough deals but too few masked inputs also fails closed.
        let mut nodes = test_nodes(4, 3, 1);
        let mut rng = TestEntropy::new(1);
        let mut a = Aggregator::new(1, 1, 1..=4, 3, 1, [0; 32]).unwrap();
        a.advertise(1).unwrap();
        for node in nodes.iter_mut() {
            a.accept_deal(node.deal(1, &mut rng).unwrap()).unwrap();
        }
        let participants = a.close_dealing().unwrap();
        a.submit(nodes[0].mask(&participants, &[10]).unwrap())
            .unwrap();
        a.submit(nodes[1].mask(&participants, &[20]).unwrap())
            .unwrap();
        assert!(matches!(
            a.freeze_roster(&TestSigner),
            Err(Error::Threshold {
                got: 2,
                required: 3
            })
        ));
        assert_eq!(a.state, AggregatorState::Failed);
    }

    #[test]
    fn deals_are_bound_to_epoch_roster_and_dealer() {
        let mut nodes = test_nodes(3, 2, 1);
        let mut rng = TestEntropy::new(2);
        let mut a = Aggregator::new(1, 1, 1..=3, 2, 1, [0; 32]).unwrap();
        a.advertise(2).unwrap();
        let stale = nodes[0].deal(1, &mut rng).unwrap();
        assert_eq!(a.accept_deal(stale).unwrap_err(), Error::RosterMismatch);
        let deal = nodes[0].deal(2, &mut rng).unwrap();
        let mut short = deal.clone();
        short.sealed_shares.remove(&3);
        assert_eq!(a.accept_deal(short).unwrap_err(), Error::RosterMismatch);
        a.accept_deal(deal.clone()).unwrap();
        assert_eq!(a.accept_deal(deal).unwrap_err(), Error::DuplicateId);
        // A different generation is a different context.
        let mut other = test_nodes(3, 2, 9);
        let foreign = other[1].deal(2, &mut rng).unwrap();
        assert_eq!(a.accept_deal(foreign).unwrap_err(), Error::RosterMismatch);
    }

    #[test]
    fn dropout_finalization_requires_threshold_releases() {
        let mut run = run_to_roster(4, 3, &[4]);
        assert_eq!(run.roster.dropouts(), [4].into());
        let releases = releases(&mut run);
        // No release yet: nothing can be reconstructed.
        assert!(matches!(
            run.aggregator.finalize(&TestSigner),
            Err(Error::Threshold {
                got: 0,
                required: 3
            })
        ));
        // Two of three required holders: still below threshold, and the
        // epoch stays open for the third.
        run.aggregator.accept_release(releases[0].clone()).unwrap();
        run.aggregator.accept_release(releases[1].clone()).unwrap();
        assert!(matches!(
            run.aggregator.finalize(&TestSigner),
            Err(Error::Threshold {
                got: 2,
                required: 3
            })
        ));
        assert_eq!(run.aggregator.state, AggregatorState::Unmasking);
        run.aggregator.accept_release(releases[2].clone()).unwrap();
        let (attestation, _) = run.aggregator.finalize(&TestSigner).unwrap();
        assert_eq!(attestation.aggregate, vec![60]);
        assert_eq!(attestation.survivor_bitmap, 0b0111);
        assert_eq!(run.aggregator.state, AggregatorState::Finalized);
    }

    #[test]
    fn forged_share_is_rejected_attributed_and_survivable() {
        let mut run = run_to_roster(5, 3, &[5]);
        let mut releases = releases(&mut run);
        // Node 2 forges its share of the dropout's recovery seed.
        releases[1].recovery_shares.get_mut(&5).unwrap().value[7] ^= 0x40;
        // Node 3 forges its share of node 1's self-mask seed.
        releases[2].self_mask_shares.get_mut(&1).unwrap().value[0] ^= 1;
        run.aggregator.accept_release(releases[0].clone()).unwrap();
        assert_eq!(
            run.aggregator
                .accept_release(releases[1].clone())
                .unwrap_err(),
            Error::InvalidShare
        );
        assert_eq!(
            run.aggregator
                .accept_release(releases[2].clone())
                .unwrap_err(),
            Error::InvalidShare
        );
        assert_eq!(
            run.aggregator.share_faults(),
            [
                ShareFault {
                    holder: 2,
                    dealer: 5,
                    kind: SecretKind::Recovery
                },
                ShareFault {
                    holder: 3,
                    dealer: 1,
                    kind: SecretKind::SelfMask
                }
            ]
        );
        // Two forgers out of four survivors leave two honest holders, which
        // is below the threshold of three: the epoch cannot complete.
        run.aggregator.accept_release(releases[3].clone()).unwrap();
        assert!(matches!(
            run.aggregator.finalize(&TestSigner),
            Err(Error::Threshold {
                got: 2,
                required: 3
            })
        ));

        // With a single forger the honest majority still completes, and the
        // aggregate is exact.
        let mut run = run_to_roster(5, 3, &[5]);
        let mut releases = self::releases(&mut run);
        releases[1].recovery_shares.get_mut(&5).unwrap().value[7] ^= 0x40;
        for (index, release) in releases.into_iter().enumerate() {
            let outcome = run.aggregator.accept_release(release);
            assert_eq!(outcome.is_err(), index == 1);
        }
        let (attestation, _) = run.aggregator.finalize(&TestSigner).unwrap();
        assert_eq!(attestation.aggregate, vec![100]);
    }

    #[test]
    fn release_for_the_wrong_roster_or_secret_is_refused() {
        let mut run = run_to_roster(4, 3, &[4]);
        let releases = releases(&mut run);
        // A share of a dropout's self-mask seed must never be accepted: with
        // its recovery seed it would unmask the dropout's withheld input.
        let mut both = releases[0].clone();
        let share = both.recovery_shares[&4].clone();
        both.self_mask_shares.insert(4, share);
        assert_eq!(
            run.aggregator.accept_release(both).unwrap_err(),
            Error::RosterMismatch
        );
        let mut wrong_digest = releases[0].clone();
        wrong_digest.roster_digest[0] ^= 1;
        assert_eq!(
            run.aggregator.accept_release(wrong_digest).unwrap_err(),
            Error::RosterMismatch
        );
        let mut impostor = releases[0].clone();
        impostor.holder = 4;
        assert_eq!(
            run.aggregator.accept_release(impostor).unwrap_err(),
            Error::RosterMismatch
        );
        // A survivor relabelling another holder's share as its own is caught
        // by the abscissa check.
        let mut relabelled = releases[0].clone();
        relabelled.holder = 2;
        assert_eq!(
            run.aggregator.accept_release(relabelled).unwrap_err(),
            Error::InvalidShare
        );
        run.aggregator.accept_release(releases[0].clone()).unwrap();
        assert_eq!(
            run.aggregator
                .accept_release(releases[0].clone())
                .unwrap_err(),
            Error::DuplicateId
        );
    }

    #[test]
    fn echo_relay_accepts_only_survivor_to_survivor_tags() {
        let mut run = run_to_roster(4, 3, &[4]);
        let echoes = run.nodes[0].echo(&run.roster).unwrap();
        assert_eq!(
            run.aggregator.relay_echoes(2, &echoes).unwrap_err(),
            Error::RosterMismatch
        );
        assert_eq!(
            run.aggregator.relay_echoes(4, &[]).unwrap_err(),
            Error::RosterMismatch
        );
        run.aggregator.relay_echoes(1, &echoes).unwrap();
        assert_eq!(run.aggregator.echoes_for(2).len(), 1);
        assert!(run.aggregator.echoes_for(4).is_empty());
    }

    /// The commitment a dealer would publish for `share`, rebuilt the way
    /// `ShareDeal` builds it, so that a test can stand in for a dealer that
    /// commits to a share which is not on its polynomial.
    fn commitment_of(deal: &ShareDeal, kind: SecretKind, share: &Share) -> Digest {
        let mut context = [0u8; 13];
        context[0] = kind as u8;
        context[1..11].copy_from_slice(&deal.context.encode());
        context[11..].copy_from_slice(&deal.dealer.to_le_bytes());
        crate::shamir::share_commitment(&context, share).unwrap()
    }

    /// Finalization does not check a released share against its commitment
    /// a second time. It still refuses a dealing whose committed shares do
    /// not lie on one polynomial, wherever the odd share falls.
    #[test]
    fn an_inconsistent_dealing_fails_the_epoch_at_finalization() {
        // Holders are taken in ascending order: with a threshold of four,
        // holders 1 to 4 are the interpolation basis and every later holder
        // is surplus. `releases_used` of four leaves no surplus share, so
        // that the commitment to the secret is the only check left.
        for (odd_holder, releases_used) in [(2u16, 6usize), (5, 6), (2, 4)] {
            for (kind, lost) in [
                (SecretKind::SelfMask, vec![]),
                (SecretKind::Recovery, vec![6u16]),
            ] {
                let dealer = if kind == SecretKind::SelfMask { 1 } else { 6 };
                let mut run = run_to_roster(6, 4, &lost);
                let mut releases = releases(&mut run);
                // The dealer committed to a share for `odd_holder` that is
                // not on the polynomial of the others, and that holder
                // releases it faithfully.
                let release = &mut releases[usize::from(odd_holder) - 1];
                let share = match kind {
                    SecretKind::SelfMask => release.self_mask_shares.get_mut(&dealer),
                    SecretKind::Recovery => release.recovery_shares.get_mut(&dealer),
                }
                .unwrap();
                share.value[3] ^= 0x10;
                let share = share.clone();
                let deal = run.aggregator.deals.get_mut(&dealer).unwrap();
                let commitment = commitment_of(deal, kind, &share);
                let pair = deal.share_commitments.get_mut(&odd_holder).unwrap();
                match kind {
                    SecretKind::SelfMask => pair.self_mask = commitment,
                    SecretKind::Recovery => pair.recovery = commitment,
                }
                // Every release passes the check against the commitments.
                for release in releases.into_iter().take(releases_used) {
                    run.aggregator.accept_release(release).unwrap();
                }
                assert!(run.aggregator.share_faults().is_empty());
                assert_eq!(
                    run.aggregator.finalize(&TestSigner).unwrap_err(),
                    Error::InvalidShare,
                    "holder {odd_holder}, {releases_used} releases, {kind:?}"
                );
                assert_eq!(run.aggregator.state, AggregatorState::Failed);
            }
        }
    }

    /// A holder that could not open one dealer's share pair releases
    /// without it. That dealer's secret is then reconstructed from another
    /// set of holders than the rest, with its own coefficients, and the
    /// aggregate is exact.
    #[test]
    fn dealers_with_different_holder_sets_reconstruct_exactly() {
        let mut run = run_to_roster(6, 4, &[6]);
        let mut releases = releases(&mut run);
        // Holder 2 has no share of survivor 4's self-mask seed and holder 1
        // none of the dropout's recovery seed. Those two secrets are each
        // reconstructed from exactly four holders, and not the same four;
        // every other secret from all five.
        releases[1].self_mask_shares.remove(&4).unwrap();
        releases[0].recovery_shares.remove(&6).unwrap();
        for release in releases {
            run.aggregator.accept_release(release).unwrap();
        }
        let (attestation, _) = run.aggregator.finalize(&TestSigner).unwrap();
        assert_eq!(attestation.aggregate, vec![10 + 20 + 30 + 40 + 50]);
    }

    /// Reconstruction with shared coefficients gives the aggregate that
    /// per-secret verified reconstruction gives, at the normative profile,
    /// with every sensor present and with the most dropouts allowed.
    #[test]
    fn the_normative_profile_reconstructs_exactly_with_surplus_and_without() {
        for lost in [vec![], (23..=32).collect::<Vec<NodeId>>()] {
            let mut run = run_to_roster(32, 22, &lost);
            let releases = releases(&mut run);
            let expected: u32 = (1..=32u32)
                .filter(|id| !lost.contains(&(*id as NodeId)))
                .map(|id| id * 10)
                .sum();
            // The same secrets, reconstructed one by one with every check.
            for dealer in &run.roster.survivors {
                let shares: Vec<Share> = releases
                    .iter()
                    .map(|release| release.self_mask_shares[dealer].clone())
                    .collect();
                run.aggregator.deals[dealer]
                    .reconstruct(SecretKind::SelfMask, &shares)
                    .unwrap();
            }
            for release in releases {
                run.aggregator.accept_release(release).unwrap();
            }
            let (attestation, _) = run.aggregator.finalize(&TestSigner).unwrap();
            assert_eq!(attestation.aggregate, vec![expected]);
        }
    }

    #[test]
    fn verified_shares_finalize_and_gateway_rejects_replay() {
        let mut run = run_to_roster(3, 2, &[]);
        let releases = releases(&mut run);
        // Any two of the three holders suffice.
        run.aggregator.accept_release(releases[0].clone()).unwrap();
        run.aggregator.accept_release(releases[2].clone()).unwrap();
        let (attestation, accumulator) = run.aggregator.finalize(&TestSigner).unwrap();
        assert_eq!(attestation.aggregate, vec![60]);
        let mut gateway = GatewayPolicy::new(1..=3, 2, 1, 0, [0; 32]).unwrap();
        let witnesses: Vec<_> = run
            .submissions
            .iter()
            .map(|submission| {
                accumulator
                    .witness(submission.node, submission.commitment)
                    .unwrap()
            })
            .collect();
        gateway
            .verify_with_witnesses_and_advance(&attestation, &witnesses, &TestSigner)
            .unwrap();
        assert_eq!(
            gateway.verify_and_advance(&attestation, &TestSigner),
            Err(Error::Replay)
        );
        // The aggregator cannot reopen a finalized epoch.
        assert_eq!(run.aggregator.advertise(1).unwrap_err(), Error::Replay);
        run.aggregator.advertise(2).unwrap();
    }
}
