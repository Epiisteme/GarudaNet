#[cfg(feature = "pqc")]
use garudanet::Seed;

#[cfg(feature = "pqc")]
fn seed(value: u8) -> Seed {
    [value; 32]
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "pqc")]
    {
        use std::collections::BTreeMap;

        use garudanet::pqc::{MlDsa44Identity, MlDsa65Identity, ml_kem_512_roundtrip};
        use garudanet::{
            aggregation::MaskingNode,
            protocol::{Aggregator, GatewayPolicy},
        };
        assert!(ml_kem_512_roundtrip());
        let _pa_signer = MlDsa65Identity::generate();
        let signer = MlDsa44Identity::generate();
        let verifier = signer.verifier();

        let mut n1 = MaskingNode {
            id: 1,
            self_seed: seed(1),
            pairwise: BTreeMap::new(),
        };
        let mut n2 = MaskingNode {
            id: 2,
            self_seed: seed(2),
            pairwise: BTreeMap::new(),
        };
        let mut n3 = MaskingNode {
            id: 3,
            self_seed: seed(3),
            pairwise: BTreeMap::new(),
        };
        for (left, right, shared) in [(1, 2, seed(12)), (1, 3, seed(13)), (2, 3, seed(23))] {
            match left {
                1 => {
                    n1.pairwise.insert(right, shared);
                }
                2 => {
                    n2.pairwise.insert(right, shared);
                }
                _ => unreachable!(),
            }
            match right {
                2 => {
                    n2.pairwise.insert(left, shared);
                }
                3 => {
                    n3.pairwise.insert(left, shared);
                }
                _ => unreachable!(),
            }
        }

        let mut aggregator = Aggregator::new(1..=3, 2, 2, [0; 32])?;
        aggregator.advertise(1)?;
        aggregator.submit(n1.mask(1, &[10, 20]))?;
        aggregator.submit(n2.mask(1, &[30, 40]))?;
        aggregator.submit(n3.mask(1, &[50, 60]))?;
        aggregator.freeze_roster(&signer)?;
        let self_seeds = BTreeMap::from([(1, seed(1)), (2, seed(2)), (3, seed(3))]);
        let (attestation, _) = aggregator.finalize(&self_seeds, &BTreeMap::new(), &signer)?;
        let mut gateway = GatewayPolicy::new(1..=3, 2, 2, 0, [0; 32])?;
        gateway.verify_and_advance(&attestation, &verifier)?;
        println!(
            "epoch={} aggregate={:?} survivors={:#x}",
            attestation.epoch, attestation.aggregate, attestation.survivor_bitmap
        );
    }
    Ok(())
}
