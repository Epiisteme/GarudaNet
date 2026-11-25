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

    // A complete, valid input for the differential target of the embedded
    // core's rounds. The fixture is that of `fuzz_core_secagg`: four
    // members, threshold three, roots and entropy derived from constants.
    {
        use garudanet::{
            aggregation::{Entropy, PairwiseRoots},
            crypto::{hash, xof},
            rounds::encode_echoes,
        };
        struct Fixed {
            seed: [u8; 32],
            counter: u64,
        }
        impl Entropy for Fixed {
            fn fill(&mut self, output: &mut [u8]) -> garudanet::error::Result<()> {
                xof(&[&self.seed, &self.counter.to_le_bytes()], output);
                self.counter += 1;
                Ok(())
            }
        }
        let mut cluster = Vec::new();
        for id in 1..=4u16 {
            let roots = (1..=4u16)
                .filter(|peer| *peer != id)
                .map(|peer| {
                    let (low, high) = (peer.min(id), peer.max(id));
                    (
                        peer,
                        hash(&[b"fuzz-root", &low.to_le_bytes(), &high.to_le_bytes()]),
                    )
                })
                .collect();
            cluster.push(SecAggNode::new(PairwiseRoots::new(1, 1, id, roots)?, 3)?);
        }
        let mut deals = Vec::new();
        for node in cluster.iter_mut() {
            let label = if node.id() == 2 {
                0x51
            } else {
                node.id() as u8
            };
            deals.push(node.deal(
                1,
                &mut Fixed {
                    seed: [label; 32],
                    counter: 1 << 32,
                },
            )?);
        }
        let participants: BTreeSet<u16> = (1..=4).collect();
        let mut seed = vec![0u8, 3];
        for node in cluster.iter_mut() {
            for deal in &deals {
                if deal.dealer != node.id() {
                    let delivery = deal.delivery_for(node.id())?;
                    if node.id() == 2 {
                        seed.extend_from_slice(&delivery.encode()?);
                    }
                    node.receive_share(&delivery)?;
                }
            }
            node.mask(&participants, &[7, 9])?;
        }
        let roster = SurvivorRoster {
            context: deals[0].context,
            participants,
            survivors: [1, 2, 3].into(),
        };
        seed.extend_from_slice(&0b1111u64.to_le_bytes());
        seed.extend_from_slice(&roster.encode()?);
        // The second roster drops sensor 3 instead of sensor 4.
        let other = SurvivorRoster {
            survivors: [1, 2, 4].into(),
            ..roster.clone()
        };
        seed.extend_from_slice(&other.encode()?);
        let mut relayed = Vec::new();
        for node in cluster.iter_mut().take(3) {
            relayed.extend(
                node.echo(&roster)?
                    .into_iter()
                    .filter(|echo| echo.recipient == 2),
            );
        }
        seed.extend_from_slice(&encode_echoes(&relayed));
        write("fuzz_core_secagg", "full-round", &seed)?;
        // The same round with each out-of-order or repeated step switched on.
        for flag in [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x14] {
            let mut variant = seed.clone();
            variant[0] = flag;
            write(
                "fuzz_core_secagg",
                &format!("full-round-{flag:02x}"),
                &variant,
            )?;
        }
        // The same round cut short after the deliveries and after the roster.
        write("fuzz_core_secagg", "deliveries-only", &seed[..2 + 3 * 156])?;
        write(
            "fuzz_core_secagg",
            "no-echoes",
            &seed[..seed.len() - relayed.len() * 20],
        )?;
    }
    // Scripts for the link target: in-order delivery, both directions and
    // both senders, with a later kind and a later epoch.
    for selector in 0..4u8 {
        let mut script = vec![selector | 0x40];
        for index in 0..16u8 {
            script.extend_from_slice(&[0, index, 0, 0]);
        }
        script.extend_from_slice(&[3, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]);
        write("fuzz_link", &format!("script-{selector}"), &script)?;
    }

    // Scripts for the key-establishment target. The first byte is the
    // number of advertisement operations; four bytes each follow, then four
    // for the ciphertext step and four for the confirmation step, then raw
    // bytes for the parsers. Operation byte: source in the low three bits
    // (0 sensor 1, 1 sensor 3, 2 the sensor's own, 3 and 4 a second key of
    // sensor 1 or 3), change in bits 3 and 4 (1 one byte, 2 length, 3
    // relabel or raw).
    let op = |source: u8, change: u8, a: u8, b: u8, c: u8| [source | change << 3, a, b, c];
    let plain = |source: u8| op(source, 0, 0, 0, 0);
    type Op = [u8; 4];
    let seeds: [(&str, Vec<Op>, Op, Op); 13] = [
        ("complete", vec![plain(0), plain(1)], plain(0), plain(0)),
        ("reversed", vec![plain(1), plain(0)], plain(0), plain(0)),
        (
            "reflected-own",
            vec![plain(2), plain(0), plain(2), plain(1)],
            plain(0),
            plain(0),
        ),
        (
            "repeat",
            vec![plain(0), plain(0), plain(1)],
            plain(0),
            plain(0),
        ),
        (
            "second-key-after",
            vec![plain(0), plain(3), plain(1)],
            plain(0),
            plain(0),
        ),
        ("split-view", vec![plain(3), plain(1)], plain(0), plain(0)),
        (
            "split-view-high",
            vec![plain(0), plain(4)],
            plain(0),
            plain(0),
        ),
        (
            "changed-advert",
            vec![plain(0), op(1, 1, 1, 44, 7), plain(1)],
            plain(0),
            plain(0),
        ),
        (
            "relabelled-advert",
            vec![plain(0), op(1, 3, 1, 0, 0), plain(1)],
            plain(0),
            plain(0),
        ),
        // The advertisement is 3,229 bytes; these cut it to 1,024 and
        // extend it to 4,096.
        (
            "truncated-advert",
            vec![plain(0), op(1, 2, 4, 0, 0), plain(1)],
            plain(0),
            plain(0),
        ),
        (
            "extended-advert",
            vec![plain(0), op(1, 2, 16, 0, 0x41), plain(1)],
            plain(0),
            plain(0),
        ),
        (
            "changed-ciphertext",
            vec![plain(0), plain(1)],
            op(0, 1, 0, 40, 1),
            plain(0),
        ),
        (
            "changed-confirmation",
            vec![plain(0), plain(1)],
            plain(0),
            op(0, 1, 0, 20, 1),
        ),
    ];
    for (name, adverts, ciphertext, confirmation) in seeds {
        let mut seed = vec![adverts.len() as u8];
        seed.extend(adverts.iter().flatten());
        seed.extend_from_slice(&ciphertext);
        seed.extend_from_slice(&confirmation);
        seed.extend_from_slice(&[0x5a; 41]);
        write("fuzz_core_mask_keys", name, &seed)?;
    }

    println!("fuzz seeds written under {}", root.display());
    Ok(())
}

#[cfg(not(feature = "pqc"))]
fn main() {
    eprintln!("this example requires the default `pqc` feature");
}
