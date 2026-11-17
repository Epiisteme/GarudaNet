//! Prints measured wire costs of mask-key establishment and of one
//! aggregation epoch for several roster sizes.
//!
//! ```sh
//! cargo run -p garudanet --release --example secagg_costs
//! ```
//!
//! The first table gives lengths of objects produced by the protocol code.
//! The second gives what those objects cost on the framed link: frames and
//! bytes on the air, with 33 bytes of header, fragment header and tag per
//! 64-byte fragment. The third gives the static memory of a sensor's
//! rounds in the allocation-free core. Host run; not a radio or
//! microcontroller measurement.

#[cfg(feature = "pqc")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Instant;

    use garudanet::{
        aggregation::{
            RosterEcho, ShareDeal, Submission, SurvivorRoster, UnmaskRelease, collusion_bound,
        },
        join::DeviceRole,
        mask_keys::{PeerDirectory, establish_pairwise_roots},
        pqc::{MlDsa44Identity, MlDsa65Identity},
        pqc_join::issue_ml_dsa_certificate,
        research::run_research_benchmark,
        rounds::share_deliveries_len,
        transport::{fragment_count, framed_len},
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
        let delivery = share_deliveries_len(members);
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

    println!();
    println!(
        "{:>3} | {:>9} {:>8} {:>9} | {:>11} {:>10} {:>11}",
        "n", "up-frames", "up-bytes", "up-air", "down-frames", "down-bytes", "down-air"
    );
    for members in [5usize, 8, 16, 32, 64] {
        let echoes = (members - 1) * RosterEcho::ENCODED_BYTES;
        let up = [
            ShareDeal::encoded_len(members),
            Submission::encoded_len(4),
            echoes,
            UnmaskRelease::encoded_len(members),
        ];
        let down = [
            10,
            share_deliveries_len(members),
            SurvivorRoster::ENCODED_BYTES + 2 + 3_309,
            echoes,
        ];
        println!(
            "{:>3} | {:>9} {:>8} {:>9} | {:>11} {:>10} {:>11}",
            members,
            up.iter().copied().map(fragment_count).sum::<usize>(),
            up.iter().sum::<usize>(),
            up.iter().copied().map(framed_len).sum::<usize>(),
            down.iter().copied().map(fragment_count).sum::<usize>(),
            down.iter().sum::<usize>(),
            down.iter().copied().map(framed_len).sum::<usize>(),
        );
    }
    println!("per sensor per epoch, every sensor present, four dimensions;");
    println!("up: deal, masked input, echoes, release; down: advertisement,");
    println!("share deliveries, signed roster, relayed echoes");

    println!();
    println!(
        "{:>3} | {:>7} {:>6} {:>6} {:>7} | {:>6}",
        "n", "driver", "roots", "reply", "frames", "total"
    );
    for memory in run_research_benchmark()?.core_memory {
        println!(
            "{:>3} | {:>7} {:>6} {:>6} {:>7} | {:>6}",
            memory.members,
            memory.driver_bytes,
            memory.root_table_bytes,
            memory.reply_buffer_bytes,
            memory.radio_frame_bytes,
            memory.total_bytes
        );
    }
    println!("static bytes of one sensor's aggregation rounds in garudanet-core,");
    println!("from size_of on this host");
    Ok(())
}

#[cfg(not(feature = "pqc"))]
fn main() {
    eprintln!("this example requires the default `pqc` feature");
}
