//! Pairwise roots agreed with the classical suite drive GarudaNet's own
//! aggregation rounds unchanged. An epoch therefore costs the same whichever
//! suite agreed the roots, and the post-quantum premium of the design is
//! confined to the join and to key establishment.

use std::collections::{BTreeMap, BTreeSet};

use garudanet::{
    NodeId,
    aggregation::{OsEntropy, SecAggNode},
    crypto::hash,
    protocol::{Aggregator, AttestationSigner},
};
use garudanet_baseline::{
    roots::{ClassicalDirectory, establish_classical_roots},
    suite::Ed25519Identity,
};

struct HashSigner;
impl AttestationSigner for HashSigner {
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        hash(&[b"test-signer", message]).to_vec()
    }
}

fn nodes(members: NodeId, threshold: usize) -> Vec<SecAggNode> {
    let identities: BTreeMap<NodeId, Ed25519Identity> = (1..=members)
        .map(|id| (id, Ed25519Identity::generate().unwrap()))
        .collect();
    let directory = ClassicalDirectory::new(
        identities
            .iter()
            .map(|(id, identity)| (*id, identity.verifier()))
            .collect(),
    )
    .unwrap();
    let (roots, _) = establish_classical_roots(1, 1, &directory, &identities).unwrap();
    roots
        .into_values()
        .map(|roots| SecAggNode::new(roots, threshold).unwrap())
        .collect()
}

fn epoch(
    nodes: &mut [SecAggNode],
    aggregator: &mut Aggregator,
    epoch: u32,
    lost: &BTreeSet<NodeId>,
) -> (Vec<u32>, Vec<u32>) {
    let mut rng = OsEntropy;
    aggregator.advertise(epoch).unwrap();
    for node in nodes.iter_mut() {
        aggregator
            .accept_deal(node.deal(epoch, &mut rng).unwrap())
            .unwrap();
    }
    let participants = aggregator.close_dealing().unwrap();
    let mut expected = vec![0u32; 2];
    for node in nodes.iter_mut() {
        for delivery in aggregator.deliveries_for(node.id()).unwrap() {
            node.receive_share(&delivery).unwrap();
        }
        let reading = [u32::from(node.id()) * 10, 7];
        let submission = node.mask(&participants, &reading).unwrap();
        if !lost.contains(&node.id()) {
            aggregator.submit(submission).unwrap();
            expected[0] += reading[0];
            expected[1] += reading[1];
        }
    }
    let roster = aggregator
        .freeze_roster(&HashSigner)
        .unwrap()
        .roster
        .clone();
    for node in nodes.iter_mut().filter(|node| !lost.contains(&node.id())) {
        let echoes = node.echo(&roster).unwrap();
        aggregator.relay_echoes(node.id(), &echoes).unwrap();
    }
    for node in nodes.iter_mut().filter(|node| !lost.contains(&node.id())) {
        let echoes = aggregator.echoes_for(node.id());
        let release = node.release(&roster, &echoes).unwrap();
        aggregator.accept_release(release).unwrap();
    }
    let (attestation, _) = aggregator.finalize(&HashSigner).unwrap();
    (attestation.aggregate, expected)
}

#[test]
fn garudanet_rounds_run_on_classically_agreed_roots() {
    let mut nodes = nodes(6, 4);
    let mut aggregator = Aggregator::new(1, 1, 1..=6, 4, 2, [0; 32]).unwrap();
    // All present, then two dropouts, then the dropouts returned.
    for (number, lost) in [(1, vec![]), (2, vec![2, 6]), (3, vec![])] {
        let lost: BTreeSet<NodeId> = lost.into_iter().collect();
        let (aggregate, expected) = epoch(&mut nodes, &mut aggregator, number, &lost);
        assert_eq!(aggregate, expected, "epoch {number}");
        assert!(aggregator.share_faults().is_empty());
    }
}

/// Two sensors of a pair must hold the same root, or their masks would not
/// cancel. The sum above shows it for every pair at once; this shows it does
/// not hold by accident, because roots differ between generations.
#[test]
fn roots_of_two_generations_do_not_mix() {
    let identities: BTreeMap<NodeId, Ed25519Identity> = (1..=4)
        .map(|id| (id, Ed25519Identity::generate().unwrap()))
        .collect();
    let directory = ClassicalDirectory::new(
        identities
            .iter()
            .map(|(id, identity)| (*id, identity.verifier()))
            .collect(),
    )
    .unwrap();
    let (first, _) = establish_classical_roots(1, 1, &directory, &identities).unwrap();
    let (mut second, _) = establish_classical_roots(1, 1, &directory, &identities).unwrap();
    // Sensor 4 keeps roots from another run of the establishment.
    let mut mixed: BTreeMap<NodeId, _> = first.into_iter().collect();
    mixed.insert(4, second.remove(&4).unwrap());
    let mut nodes: Vec<SecAggNode> = mixed
        .into_values()
        .map(|roots| SecAggNode::new(roots, 3).unwrap())
        .collect();
    let mut aggregator = Aggregator::new(1, 1, 1..=4, 3, 2, [0; 32]).unwrap();
    let mut rng = OsEntropy;
    aggregator.advertise(1).unwrap();
    for node in nodes.iter_mut() {
        aggregator
            .accept_deal(node.deal(1, &mut rng).unwrap())
            .unwrap();
    }
    aggregator.close_dealing().unwrap();
    // Sensor 1 cannot open the shares sensor 4 sealed under a different root.
    let deliveries = aggregator.deliveries_for(1).unwrap();
    let from_four = deliveries.iter().find(|d| d.dealer == 4).unwrap();
    assert!(nodes[0].receive_share(from_four).is_err());
}
