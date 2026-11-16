//! Writes well-formed seed inputs for the cargo-fuzz targets that parse
//! secure-aggregation, mask-key and join objects.
//!
//! ```sh
//! cargo run -p garudanet --release --example fuzz_seeds -- fuzz/corpus
//! ```
//!
//! Every seed is produced by the real protocol code with fresh keys, so the
//! fuzzer starts from inputs that reach the accepting paths.

#[cfg(feature = "pqc")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::collections::{BTreeMap, BTreeSet};
    use std::{fs, path::PathBuf};

    use garudanet::{
        aggregation::{OsEntropy, SecAggNode, SurvivorRoster},
        config::ClusterConfig,
        join::{DeviceRole, JoinParameters},
        mask_keys::{MaskKeySetup, PeerDirectory},
        pqc::{MlDsa44Identity, MlDsa65Identity},
        pqc_join::{SensorJoin, gateway_accept_request, issue_ml_dsa_certificate},
    };

    let root = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "fuzz/corpus".into()),
    );
    let write = |target: &str, name: &str, bytes: &[u8]| -> std::io::Result<()> {
        let dir = root.join(target);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join(name), bytes)
    };

    // Identities and certificates for three sensors and one gateway.
    let authority = MlDsa65Identity::generate();
    let gateway = MlDsa65Identity::generate();
    let gateway_certificate =
        issue_ml_dsa_certificate(100, DeviceRole::Gateway, 0, 10_000, &gateway, &authority);
    let identities: BTreeMap<u16, MlDsa44Identity> = (1..=3u16)
        .map(|id| (id, MlDsa44Identity::generate()))
        .collect();
    let certificates: Vec<_> = identities
        .iter()
        .map(|(id, identity)| {
            issue_ml_dsa_certificate(*id, DeviceRole::Sensor, 0, 10_000, identity, &authority)
        })
        .collect();
    let revoked = BTreeSet::new();

    // Join objects M1 to M4.
    let parameters = JoinParameters {
        cluster: ClusterConfig::default(),
        suite_id: 0x01,
    };
    let (sensor_join, request) = SensorJoin::begin(certificates[0].clone(), 0x01, [7; 32])?;
    let (pending, response) = gateway_accept_request(
        &request,
        1,
        &revoked,
        &authority.verifier(),
        &gateway_certificate,
        &gateway,
        parameters,
    )?;
    let (sensor_pending, confirmation) = sensor_join.handle_response(
        &response,
        1,
        &revoked,
        &authority.verifier(),
        &identities[&1],
    )?;
    let (_, roster_ack) = pending.handle_confirmation(&confirmation)?;
    sensor_pending.handle_roster_ack(&roster_ack)?;
    for (name, bytes) in [
        ("m1-request", &request),
        ("m2-response", &response),
        ("m3-confirmation", &confirmation),
        ("certificate-sensor", &certificates[0].encode()?),
        ("certificate-gateway", &gateway_certificate.encode()?),
    ] {
        write("fuzz_join_decode", name, bytes)?;
        write("fuzz_core_join", name, bytes)?;
    }
    write(
        "fuzz_core_join",
        "parameters",
        &response[response.len() - 3_324..][..13],
    )?;

    // Differential reassembly inputs: total, mode, object, fragment script.
    for (name, total, mode, script) in [
        ("reassembly-complete", 300u16, 1u8, &[][..]),
        (
            "reassembly-scripted",
            200,
            0,
            &[3, 0, 0, 0, 0, 0, 2, 0, 0, 1, 0, 0][..],
        ),
        ("reassembly-corrupt", 130, 1, &[1, 0x85, 0, 0, 0, 9][..]),
    ] {
        let mut seed = total.to_le_bytes().to_vec();
        seed.push(mode);
        seed.extend((0..total).map(|index| (index % 251) as u8));
        seed.extend_from_slice(script);
        write("fuzz_core_join", name, &seed)?;
    }

    // Mask-key establishment objects.
    let directory =
        PeerDirectory::verified(certificates.clone(), 1, &revoked, &authority.verifier())?;
    let mut setups = BTreeMap::new();
    let mut adverts = Vec::new();
    for (id, identity) in &identities {
        let (setup, advert) = MaskKeySetup::begin(*id, 1, 1, &directory, identity)?;
        setups.insert(*id, setup);
        adverts.push(advert);
    }
    write(
        "fuzz_secagg_decode",
        "mask-key-advert",
        &adverts[0].encode()?,
    )?;
    let mut deliveries = Vec::new();
    for (id, identity) in &identities {
        let setup = setups.get_mut(id).expect("setup exists");
        setup.accept_adverts(&adverts, &directory)?;
        let bundle = setup.encapsulate(&directory, identity)?;
        if *id == 1 {
            write("fuzz_secagg_decode", "mask-key-bundle", &bundle.encode()?)?;
        }
        deliveries.extend(bundle.deliveries());
    }
    write(
        "fuzz_secagg_decode",
        "mask-key-delivery",
        &deliveries[0].encode()?,
    )?;
    let mut confirmations = Vec::new();
    for delivery in &deliveries {
        confirmations.push(
            setups
                .get_mut(&delivery.recipient)
                .expect("recipient exists")
                .accept_delivery(delivery, &directory)?,
        );
    }
    write(
        "fuzz_secagg_decode",
        "mask-key-confirm",
        &confirmations[0].encode(),
    )?;
    for confirm in &confirmations {
        setups
            .get_mut(&confirm.recipient)
            .expect("recipient exists")
            .accept_confirm(confirm)?;
    }

    // One aggregation epoch with a dropout: deal, delivery, roster, echo,
    // and a release that carries both kinds of share.
    let mut nodes = Vec::new();
    for (_, setup) in setups {
        nodes.push(SecAggNode::new(setup.finish()?, 2)?);
    }
    let mut rng = OsEntropy;
    let mut deals = Vec::new();
    for node in nodes.iter_mut() {
        deals.push(node.deal(1, &mut rng)?);
    }
    write("fuzz_secagg_decode", "share-deal", &deals[0].encode()?)?;
    let participants: BTreeSet<u16> = (1..=3).collect();
    for node in nodes.iter_mut() {
        for deal in &deals {
            if deal.dealer != node.id() {
                let delivery = deal.delivery_for(node.id())?;
                write("fuzz_secagg_decode", "share-delivery", &delivery.encode()?)?;
                node.receive_share(&delivery)?;
            }
        }
        node.mask(&participants, &[1, 2])?;
    }
    let roster = SurvivorRoster {
        context: deals[0].context,
        participants,
        survivors: [1, 2].into(),
    };
    write("fuzz_secagg_decode", "survivor-roster", &roster.encode()?)?;
    let mut echoes = Vec::new();
    for node in nodes.iter_mut().take(2) {
        echoes.extend(node.echo(&roster)?);
    }
    write("fuzz_secagg_decode", "roster-echo", &echoes[0].encode())?;
    let release = nodes[0].release(&roster, &echoes)?;
    write("fuzz_secagg_decode", "unmask-release", &release.encode()?)?;

    println!("fuzz seeds written under {}", root.display());
    Ok(())
}

#[cfg(not(feature = "pqc"))]
fn main() {
    eprintln!("this example requires the default `pqc` feature");
}
