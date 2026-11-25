//! Sensor-side driver for one aggregation epoch over the framed link.
//!
//! [`SensorRounds`] joins the round state machine ([`SensorSecAgg`]) to the
//! link ([`LinkReceiver`], [`LinkSender`]). The firmware feeds it every
//! downlink frame. When a frame completes an object the driver runs the
//! matching round and writes the sensor's answer into a caller buffer:
//!
//! | Downlink object      | Round step                    | Uplink object     |
//! | -------------------- | ----------------------------- | ----------------- |
//! | epoch advertisement  | deal fresh epoch secrets      | share deal        |
//! | share deliveries     | store shares, mask a reading  | masked input      |
//! | signed roster        | verify signature, echo        | roster echoes     |
//! | relayed echoes       | check quorum, release shares  | share release     |
//!
//! The answer is then sent fragment by fragment with
//! [`SensorRounds::seal_fragment`]. Any error leaves the sensor silent for
//! the rest of the epoch; nothing is released on a failed check.
//!
//! The host mirror is `backend/src/rounds.rs`. `backend/tests/core_secagg.rs`
//! runs this driver against the host gateway.

use crate::{
    DOWNLINK, Entropy, EpochContext, Error, JoinSignatures, LinkKeyHandles, LinkReceiver,
    LinkSender, ML_DSA_65_SIGNATURE_BYTES, MonotonicStorage, ObjectKind, PairwiseRoots,
    ProtectedKeyStore, ROSTER_BYTES, RadioFrame, Result, SHARE_DELIVERY_BYTES, SensorSecAgg,
    UPLINK, VerifiedRoster, share_deal_len,
};

/// Bytes of the participant bitmap in front of the share deliveries.
pub const PARTICIPANT_BITMAP_BYTES: usize = 8;
/// Bytes of the complaint bitmap a masked input ends with when the sensor
/// could not accept some dealer's share pair.
pub const COMPLAINT_BITMAP_BYTES: usize = 8;

/// Encoded length of the share-delivery object a sensor receives in a
/// round with `participants` participants.
pub const fn share_deliveries_len(participants: usize) -> usize {
    PARTICIPANT_BITMAP_BYTES + participants.saturating_sub(1) * SHARE_DELIVERY_BYTES
}

/// A survivor roster with the gateway's ML-DSA-65 signature.
pub const SIGNED_ROSTER_BYTES: usize = ROSTER_BYTES + 2 + ML_DSA_65_SIGNATURE_BYTES;

/// Largest object a sensor receives in a round of `members` members: the
/// share deliveries or, in small clusters, the signed roster. This is the
/// reassembly capacity `N` a [`SensorRounds`] needs.
pub const fn max_downlink_object_len(members: usize) -> usize {
    let deliveries = share_deliveries_len(members);
    if deliveries > SIGNED_ROSTER_BYTES {
        deliveries
    } else {
        SIGNED_ROSTER_BYTES
    }
}

/// Largest object a sensor sends in a round of `members` members: its
/// share deal. This is the reply buffer [`SensorRounds::on_frame`] needs.
pub const fn max_uplink_object_len(members: usize) -> usize {
    share_deal_len(members)
}

/// The services a round step draws on. They stay outside the driver so one
/// protected store, signature service, entropy source and epoch counter can
/// serve the join, the link and the rounds.
pub struct RoundEnv<'a, K, R, S, E, C> {
    /// Holds the link keys behind opaque handles.
    pub store: &'a mut K,
    /// Holds the pairwise roots.
    pub roots: &'a mut R,
    /// Verifies the gateway's roster signature.
    pub signatures: &'a mut S,
    pub entropy: &'a mut E,
    /// Holds the epoch counter that survives a reset.
    pub monotonic: &'a mut C,
    /// The gateway verifying key from the certificate accepted at the join.
    pub gateway_key: &'a [u8],
}

/// One sensor's side of the aggregation rounds, for member identifiers up
/// to `M` and downlink objects of up to `N` bytes.
pub struct SensorRounds<const M: usize, const N: usize> {
    secagg: SensorSecAgg<M>,
    receiver: LinkReceiver<N>,
    sender: LinkSender,
    keys: LinkKeyHandles,
    roster: Option<VerifiedRoster>,
    rejected_shares: u8,
}

impl<const M: usize, const N: usize> SensorRounds<M, N> {
    /// `gateway` is the identifier the gateway puts in its frame headers,
    /// and `keys` are the link keys admitted by the join. After a reset,
    /// build `secagg` with [`SensorSecAgg::resume`] from the epoch in
    /// monotonic storage.
    pub fn new(secagg: SensorSecAgg<M>, cluster: u8, gateway: u16, keys: LinkKeyHandles) -> Self {
        let floor = secagg.last_epoch();
        let sensor = secagg.id();
        Self {
            secagg,
            receiver: LinkReceiver::new(cluster, gateway, DOWNLINK, floor),
            sender: LinkSender::new(cluster, sensor, UPLINK, floor),
            keys,
            roster: None,
            rejected_shares: 0,
        }
    }

    pub fn secagg(&self) -> &SensorSecAgg<M> {
        &self.secagg
    }

    /// Share deliveries of the current epoch that failed to open or to
    /// match the dealer's commitments. They are skipped, not fatal: one
    /// faulty dealer cannot stop this sensor from masking.
    pub fn rejected_shares(&self) -> u8 {
        self.rejected_shares
    }

    /// Installs the link keys of a completed rekey.
    pub fn set_link_keys(&mut self, keys: LinkKeyHandles) {
        self.keys = keys;
    }

    /// Processes one downlink frame. If it completes an object, runs the
    /// round step and writes the answer into `reply`, returning its kind
    /// and length. `reading` is used only when the frame completes the
    /// share deliveries.
    pub fn on_frame<K, R, S, E, C>(
        &mut self,
        env: &mut RoundEnv<'_, K, R, S, E, C>,
        frame: &[u8],
        reading: &[u32],
        reply: &mut [u8],
    ) -> Result<Option<(ObjectKind, usize)>>
    where
        K: ProtectedKeyStore,
        R: PairwiseRoots,
        S: JoinSignatures,
        E: Entropy,
        C: MonotonicStorage,
    {
        let Some(kind) = self.receiver.accept(env.store, self.keys.downlink, frame)? else {
            return Ok(None);
        };
        let epoch = self.receiver.epoch();
        let object = self.receiver.object()?;
        // Every object after the advertisement belongs to the epoch this
        // sensor dealt in. A sensor that missed an advertisement takes no
        // part in that epoch.
        if kind != ObjectKind::EpochAdvert && self.secagg.round_epoch() != Some(epoch) {
            // The link has moved past the round still held here: its
            // secrets have no further use and are erased.
            self.abort_round();
            return Err(Error::InvalidState);
        }
        match kind {
            ObjectKind::EpochAdvert => {
                let context = EpochContext::decode(object)?;
                if context.epoch != epoch {
                    return Err(Error::Malformed);
                }
                // Cluster, mask-key generation and threshold are this
                // sensor's configuration, not the gateway's to choose.
                if context != self.secagg.context(epoch) {
                    return Err(Error::InvalidConfiguration);
                }
                // The epoch is committed to storage that survives a reset
                // before a secret is drawn or a frame is sealed for it. A
                // sensor that resets after this point comes back refusing
                // the epoch, so its masks and nonces are never used twice.
                if epoch <= env.monotonic.epoch()? {
                    return Err(Error::Replay);
                }
                env.monotonic.advance_epoch(epoch)?;
                self.roster = None;
                self.rejected_shares = 0;
                self.sender.start_epoch(epoch)?;
                let len = self.secagg.deal(epoch, env.roots, env.entropy, reply)?;
                Ok(Some((ObjectKind::ShareDeal, len)))
            }
            ObjectKind::ShareDeliveries => {
                if object.len() < PARTICIPANT_BITMAP_BYTES
                    || (object.len() - PARTICIPANT_BITMAP_BYTES) % SHARE_DELIVERY_BYTES != 0
                {
                    return Err(Error::Malformed);
                }
                let (bitmap, deliveries) = object.split_at(PARTICIPANT_BITMAP_BYTES);
                let mut word = [0u8; PARTICIPANT_BITMAP_BYTES];
                word.copy_from_slice(bitmap);
                let participants = u64::from_le_bytes(word);
                for delivery in deliveries.chunks_exact(SHARE_DELIVERY_BYTES) {
                    if self.secagg.receive_share(delivery, env.roots).is_err() {
                        self.rejected_shares = self.rejected_shares.saturating_add(1);
                    }
                }
                let mut len = self.secagg.mask(participants, reading, env.roots, reply)?;
                // Participants whose share pair this sensor does not hold
                // are reported with the masked input: eight more bytes,
                // present only when there is something to report.
                let complaints = participants & !self.secagg.held_dealers();
                if complaints != 0 {
                    reply
                        .get_mut(len..len + COMPLAINT_BITMAP_BYTES)
                        .ok_or(Error::Capacity)?
                        .copy_from_slice(&complaints.to_le_bytes());
                    len += COMPLAINT_BITMAP_BYTES;
                }
                Ok(Some((ObjectKind::MaskedInput, len)))
            }
            ObjectKind::SurvivorRoster => {
                let roster = VerifiedRoster::verify(object, env.gateway_key, env.signatures)?;
                let len = self.secagg.echo(&roster, env.roots, reply)?;
                self.roster = Some(roster);
                Ok(Some((ObjectKind::RosterEchoes, len)))
            }
            ObjectKind::EchoRelay => {
                let roster = self.roster.as_ref().ok_or(Error::InvalidState)?;
                let len = self.secagg.release(roster, object, env.roots, reply)?;
                Ok(Some((ObjectKind::UnmaskRelease, len)))
            }
            // The receiver only delivers downlink kinds.
            _ => Err(Error::Malformed),
        }
    }

    /// Seals fragment `index` of an uplink object for transmission.
    pub fn seal_fragment<K: ProtectedKeyStore>(
        &mut self,
        store: &mut K,
        kind: ObjectKind,
        object: &[u8],
        index: usize,
        frame: &mut RadioFrame,
    ) -> Result<()> {
        self.sender
            .seal_fragment(store, self.keys.uplink, kind, object, index, frame)
    }

    /// Abandons the current epoch and erases its secrets.
    pub fn abort_round(&mut self) {
        self.secagg.abort_round();
        self.roster = None;
    }
}

#[cfg(test)]
// The tests index parallel arrays of nodes, root tables and buffers.
#[allow(clippy::needless_range_loop)]
mod tests {
    use super::*;
    use crate::link::test_support::TestStore;
    use crate::secagg::test_support::{
        MockSignatures, StreamEntropy, all, root_table, signed_roster,
    };
    use crate::{
        FRAGMENT_BYTES, KeyHandle, ROSTER_ECHO_BYTES, RootTable, fragment_count, masked_input_len,
        unmask_release_len,
    };

    const N: usize = 3;
    const GATEWAY: u16 = 100;
    const DOWN: KeyHandle = 1;
    const UP: KeyHandle = 2;

    /// Epoch counter that survives a reset. It can be made to fail.
    struct Counter {
        epoch: u32,
        broken: bool,
    }

    impl MonotonicStorage for Counter {
        fn epoch(&self) -> Result<u32> {
            Ok(self.epoch)
        }

        fn advance_epoch(&mut self, epoch: u32) -> Result<()> {
            if self.broken {
                return Err(Error::Storage);
            }
            if epoch <= self.epoch {
                return Err(Error::Replay);
            }
            self.epoch = epoch;
            Ok(())
        }

        fn firmware_floor(&self) -> Result<u32> {
            Ok(0)
        }

        fn configuration_floor(&self) -> Result<u32> {
            Ok(0)
        }
    }

    struct Sensor {
        rounds: SensorRounds<4, 512>,
        roots: RootTable<4>,
        entropy: StreamEntropy,
        counter: Counter,
        reply: [u8; 512],
    }

    fn sensors() -> [Sensor; N] {
        core::array::from_fn(|i| {
            let roots: RootTable<4> = root_table(N as u16, i as u16 + 1, 1);
            Sensor {
                rounds: SensorRounds::new(
                    SensorSecAgg::new(&roots, 2).unwrap(),
                    1,
                    GATEWAY,
                    LinkKeyHandles {
                        uplink: UP,
                        downlink: DOWN,
                    },
                ),
                roots,
                entropy: StreamEntropy::new(i as u8 + 1),
                counter: Counter {
                    epoch: 0,
                    broken: false,
                },
                reply: [0; 512],
            }
        })
    }

    /// Sends one downlink object to a sensor and returns its answer.
    fn deliver(
        store: &mut TestStore,
        gateway: &mut LinkSender,
        sensor: &mut Sensor,
        kind: ObjectKind,
        object: &[u8],
    ) -> Result<Option<(ObjectKind, usize)>> {
        let mut answer = None;
        for index in 0..fragment_count(object.len()) {
            let mut frame = RadioFrame::default();
            gateway.seal_fragment(store, DOWN, kind, object, index, &mut frame)?;
            let mut env = RoundEnv {
                store: &mut *store,
                roots: &mut sensor.roots,
                signatures: &mut MockSignatures,
                entropy: &mut sensor.entropy,
                monotonic: &mut sensor.counter,
                gateway_key: &[],
            };
            if let Some(reply) =
                sensor
                    .rounds
                    .on_frame(&mut env, frame.as_slice(), &[10, 20], &mut sensor.reply)?
            {
                answer = Some(reply);
            }
        }
        Ok(answer)
    }

    /// The gateway side of an uplink object: every fragment is sealed by
    /// the sensor and opened under the uplink key.
    fn collect(store: &mut TestStore, sensor: &mut Sensor, kind: ObjectKind, len: usize) {
        let mut receiver = LinkReceiver::<512>::new(1, sensor.rounds.secagg().id(), UPLINK, 0);
        let object = sensor.reply;
        let mut done = None;
        for index in 0..fragment_count(len) {
            let mut frame = RadioFrame::default();
            sensor
                .rounds
                .seal_fragment(store, kind, &object[..len], index, &mut frame)
                .unwrap();
            assert!(frame.as_slice().len() <= crate::MAX_LINK_FRAME_BYTES);
            // Sequence numbers within the epoch are not restarted between
            // objects, so a fresh receiver may see a later one first.
            done = receiver
                .accept(store, UP, frame.as_slice())
                .unwrap()
                .or(done);
        }
        assert_eq!(done, Some(kind));
        assert_eq!(receiver.object().unwrap(), &object[..len]);
    }

    #[test]
    fn an_epoch_runs_over_frames_from_advert_to_release() {
        let mut store = TestStore::new();
        let mut gateway = LinkSender::new(1, GATEWAY, DOWNLINK, 0);
        let mut sensors = sensors();
        let context = sensors[0].rounds.secagg().context(1).encode();
        gateway.start_epoch(1).unwrap();

        // Round 1: advertisement down, deals up.
        let mut deals = [[0u8; 512]; N];
        for (sensor, deal) in sensors.iter_mut().zip(deals.iter_mut()) {
            let answer = deliver(
                &mut store,
                &mut gateway,
                sensor,
                ObjectKind::EpochAdvert,
                &context,
            );
            assert_eq!(answer, Ok(Some((ObjectKind::ShareDeal, share_deal_len(N)))));
            collect(&mut store, sensor, ObjectKind::ShareDeal, share_deal_len(N));
            *deal = sensor.reply;
        }

        // Round 2: every sensor gets the shares addressed to it.
        for holder in 0..N {
            let mut object = [0u8; share_deliveries_len(N)];
            object[..8].copy_from_slice(&all(N as u16).to_le_bytes());
            let mut at = 8;
            for (dealer, deal) in deals.iter().enumerate() {
                if dealer == holder {
                    continue;
                }
                let delivery = &mut object[at..at + SHARE_DELIVERY_BYTES];
                delivery[..12].copy_from_slice(&deal[..12]);
                delivery[12..76]
                    .copy_from_slice(&deal[77 + holder * 66 + 2..77 + holder * 66 + 66]);
                let peer_index = if holder > dealer { holder - 1 } else { holder };
                let slot = 77 + N * 66 + peer_index * 114;
                delivery[76..].copy_from_slice(&deal[slot + 2..slot + 82]);
                at += SHARE_DELIVERY_BYTES;
            }
            let sensor = &mut sensors[holder];
            let answer = deliver(
                &mut store,
                &mut gateway,
                sensor,
                ObjectKind::ShareDeliveries,
                &object,
            );
            assert_eq!(
                answer,
                Ok(Some((ObjectKind::MaskedInput, masked_input_len(2))))
            );
            assert_eq!(sensor.rounds.rejected_shares(), 0);
            collect(
                &mut store,
                sensor,
                ObjectKind::MaskedInput,
                masked_input_len(2),
            );
        }

        // Round 3: the signed roster down, echoes up.
        let context = sensors[0].rounds.secagg().context(1);
        let roster = signed_roster(&context, all(3), all(3));
        let mut echoes = [[0u8; 2 * ROSTER_ECHO_BYTES]; N];
        for (sensor, echo) in sensors.iter_mut().zip(echoes.iter_mut()) {
            let answer = deliver(
                &mut store,
                &mut gateway,
                sensor,
                ObjectKind::SurvivorRoster,
                &roster,
            );
            assert_eq!(answer, Ok(Some((ObjectKind::RosterEchoes, 40))));
            echo.copy_from_slice(&sensor.reply[..40]);
            collect(&mut store, sensor, ObjectKind::RosterEchoes, 40);
        }

        // Round 4: each sensor gets the echoes addressed to it and releases.
        for holder in 0..N {
            let mut relay = [0u8; 2 * ROSTER_ECHO_BYTES];
            let mut at = 0;
            for echo in echoes
                .iter()
                .flat_map(|e| e.chunks_exact(ROSTER_ECHO_BYTES))
            {
                if u16::from_le_bytes([echo[2], echo[3]]) == holder as u16 + 1 {
                    relay[at..at + ROSTER_ECHO_BYTES].copy_from_slice(echo);
                    at += ROSTER_ECHO_BYTES;
                }
            }
            assert_eq!(at, relay.len());
            let sensor = &mut sensors[holder];
            let answer = deliver(
                &mut store,
                &mut gateway,
                sensor,
                ObjectKind::EchoRelay,
                &relay,
            );
            assert_eq!(
                answer,
                Ok(Some((ObjectKind::UnmaskRelease, unmask_release_len(N))))
            );
            collect(
                &mut store,
                sensor,
                ObjectKind::UnmaskRelease,
                unmask_release_len(N),
            );
        }
        assert!(share_deal_len(N) > FRAGMENT_BYTES);
    }

    #[test]
    fn a_foreign_context_an_unsigned_roster_and_a_replayed_epoch_are_refused() {
        let mut store = TestStore::new();
        let mut gateway = LinkSender::new(1, GATEWAY, DOWNLINK, 0);
        let mut sensors = sensors();
        let sensor = &mut sensors[0];
        gateway.start_epoch(1).unwrap();

        // The gateway may not pick the threshold or the generation.
        let mut context = sensor.rounds.secagg().context(1);
        context.threshold = 3;
        assert_eq!(
            deliver(
                &mut store,
                &mut gateway,
                sensor,
                ObjectKind::EpochAdvert,
                &context.encode()
            ),
            Err(Error::InvalidConfiguration)
        );
        // The context must name the epoch of the frame that carried it.
        gateway.start_epoch(2).unwrap();
        let context = sensor.rounds.secagg().context(3);
        assert_eq!(
            deliver(
                &mut store,
                &mut gateway,
                sensor,
                ObjectKind::EpochAdvert,
                &context.encode()
            ),
            Err(Error::Malformed)
        );
        assert_eq!(sensor.rounds.secagg().last_epoch(), 0);

        gateway.start_epoch(3).unwrap();
        assert_eq!(
            deliver(
                &mut store,
                &mut gateway,
                sensor,
                ObjectKind::EpochAdvert,
                &context.encode()
            ),
            Ok(Some((ObjectKind::ShareDeal, share_deal_len(N))))
        );
        // A correctly signed roster before the sensor has masked produces
        // no echo.
        let early = signed_roster(&context, all(3), all(3));
        assert_eq!(
            deliver(
                &mut store,
                &mut gateway,
                sensor,
                ObjectKind::SurvivorRoster,
                &early
            ),
            Err(Error::Roster)
        );
        // Echoes relayed to a sensor that accepted no roster release nothing.
        let mut restarted = LinkSender::new(1, GATEWAY, DOWNLINK, 3);
        restarted.start_epoch(4).unwrap();
        let later = sensor.rounds.secagg().context(4);
        deliver(
            &mut store,
            &mut restarted,
            sensor,
            ObjectKind::EpochAdvert,
            &later.encode(),
        )
        .unwrap();
        // Neither does a roster whose signature does not verify.
        let mut unsigned = signed_roster(&later, all(3), all(3));
        unsigned[29] ^= 1;
        assert_eq!(
            deliver(
                &mut store,
                &mut restarted,
                sensor,
                ObjectKind::SurvivorRoster,
                &unsigned
            ),
            Err(Error::Authentication)
        );
        assert_eq!(
            deliver(
                &mut store,
                &mut restarted,
                sensor,
                ObjectKind::EchoRelay,
                &[0; 40]
            ),
            Err(Error::InvalidState)
        );
        sensor.rounds.abort_round();
        assert_eq!(sensor.rounds.secagg().last_epoch(), 4);
        assert_eq!(sensor.counter.epoch, 4);
    }

    #[test]
    fn the_epoch_is_committed_to_storage_before_the_deal() {
        let mut store = TestStore::new();
        let mut gateway = LinkSender::new(1, GATEWAY, DOWNLINK, 0);
        let mut sensors = sensors();
        let sensor = &mut sensors[0];

        // Storage fails: no deal, no frame, and the epoch is not spent.
        sensor.counter.broken = true;
        gateway.start_epoch(1).unwrap();
        let context = sensor.rounds.secagg().context(1).encode();
        assert_eq!(
            deliver(
                &mut store,
                &mut gateway,
                sensor,
                ObjectKind::EpochAdvert,
                &context
            ),
            Err(Error::Storage)
        );
        assert_eq!(sensor.rounds.secagg().last_epoch(), 0);
        let mut frame = RadioFrame::default();
        assert_eq!(
            sensor
                .rounds
                .seal_fragment(&mut store, ObjectKind::ShareDeal, &[1; 8], 0, &mut frame),
            Err(Error::InvalidState)
        );

        // Storage works: the counter holds the epoch once the deal exists.
        sensor.counter.broken = false;
        gateway.start_epoch(2).unwrap();
        let context = sensor.rounds.secagg().context(2).encode();
        assert_eq!(
            deliver(
                &mut store,
                &mut gateway,
                sensor,
                ObjectKind::EpochAdvert,
                &context
            ),
            Ok(Some((ObjectKind::ShareDeal, share_deal_len(N))))
        );
        assert_eq!(sensor.counter.epoch, 2);

        // Storage is ahead of the state machine, as after a reset that lost
        // the round: an advertisement at or below the stored epoch is
        // refused even though the state machine would accept it.
        sensor.counter.epoch = 7;
        gateway.start_epoch(5).unwrap();
        let context = sensor.rounds.secagg().context(5).encode();
        assert_eq!(
            deliver(
                &mut store,
                &mut gateway,
                sensor,
                ObjectKind::EpochAdvert,
                &context
            ),
            Err(Error::Replay)
        );
        assert_eq!(sensor.rounds.secagg().last_epoch(), 2);
    }

    #[test]
    fn objects_of_an_epoch_the_sensor_did_not_deal_in_are_refused() {
        let mut store = TestStore::new();
        let mut gateway = LinkSender::new(1, GATEWAY, DOWNLINK, 0);
        let mut sensors = sensors();
        let sensor = &mut sensors[0];
        gateway.start_epoch(1).unwrap();
        let context = sensor.rounds.secagg().context(1).encode();
        deliver(
            &mut store,
            &mut gateway,
            sensor,
            ObjectKind::EpochAdvert,
            &context,
        )
        .unwrap()
        .unwrap();

        // The gateway moves to epoch 2 and the sensor misses the
        // advertisement. Deliveries of epoch 2 must not make it mask with
        // the secrets it dealt for epoch 1.
        gateway.start_epoch(2).unwrap();
        let mut deliveries = [0u8; share_deliveries_len(N)];
        deliveries[..8].copy_from_slice(&all(N as u16).to_le_bytes());
        assert_eq!(
            deliver(
                &mut store,
                &mut gateway,
                sensor,
                ObjectKind::ShareDeliveries,
                &deliveries
            ),
            Err(Error::InvalidState)
        );
        let roster = signed_roster(&sensor.rounds.secagg().context(1), all(3), all(3));
        assert_eq!(
            deliver(
                &mut store,
                &mut gateway,
                sensor,
                ObjectKind::SurvivorRoster,
                &roster
            ),
            Err(Error::InvalidState)
        );
        // The round of epoch 1 can no longer complete; its secrets are gone.
        assert_eq!(sensor.rounds.secagg().round_epoch(), None);
    }
}
