//! Prints measured wire costs of mask-key establishment and of one
//! aggregation epoch for several roster sizes.
//!
//! ```sh
//! cargo run -p garudanet --release --example secagg_costs
//! ```
//!
//! Every number is the length of an object produced by the protocol code,
//! before link framing and fragmentation. Host run; not a radio measurement.

#[cfg(feature = "pqc")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Instant;

    use garudanet::{
        aggregation::{
            RosterEcho, ShareDeal, ShareDelivery, SurvivorRoster, UnmaskRelease, collusion_bound,
        },
        join::DeviceRole,
        mask_keys::{PeerDirectory, establish_pairwise_roots},
        pqc::{MlDsa44Identity, MlDsa65Identity},
        pqc_join::issue_ml_dsa_certificate,
    };

    println!(
        "{:>3} {:>3} {:>3} | {:>10} {:>10} {:>9} | {:>7} {:>8} {:>6} {:>8} | {:>8}",
        "n",
        "t",
        "c",
        "setup-up",
        "setup-down",
        "setup-ms",
        "deal",
        "delivery",
        "echo",
        "release",
        "epoch-up"
    );
    for members in [5usize, 8, 16, 32, 64] {
        let threshold = members * 2 / 3 + 1;
        let authority = MlDsa65Identity::generate();
        let identities: BTreeMap<u16, MlDsa44Identity> = (1..=members as u16)
            .map(|id| (id, MlDsa44Identity::generate()))
            .collect();
        let certificates: Vec<_> = identities
            .iter()
            .map(|(id, identity)| {
                issue_ml_dsa_certificate(*id, DeviceRole::Sensor, 0, 10_000, identity, &authority)
            })
            .collect();
        let directory =
            PeerDirectory::verified(certificates, 1, &BTreeSet::new(), &authority.verifier())?;
        let started = Instant::now();
        let (roots, bytes) = establish_pairwise_roots(1, 1, &directory, &identities)?;
        let setup_ms = started.elapsed().as_millis();
        assert_eq!(roots.len(), members);

        // Per sensor, per epoch.
        let deal = ShareDeal::encoded_len(members);
        let delivery = (members - 1) * ShareDelivery::ENCODED_BYTES;
        let echo = (members - 1) * RosterEcho::ENCODED_BYTES;
        let release = UnmaskRelease::encoded_len(members);
        println!(
            "{:>3} {:>3} {:>3} | {:>10} {:>10} {:>9} | {:>7} {:>8} {:>6} {:>8} | {:>8}",
            members,
            threshold,
            collusion_bound(members, threshold),
            bytes.uplink() / members,
            bytes.downlink(members) / members,
            setup_ms,
            deal,
            delivery,
            echo,
            release,
            deal + echo + release
        );
    }
    println!();
    println!("setup-up, setup-down: mean bytes per sensor for one mask-key generation");
    println!("deal, delivery, echo, release, epoch-up: bytes per sensor per epoch");
    println!("survivor roster: {} bytes", SurvivorRoster::ENCODED_BYTES);
    Ok(())
}

#[cfg(not(feature = "pqc"))]
fn main() {
    eprintln!("this example requires the default `pqc` feature");
}
