#[cfg(feature = "pqc")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let report = garudanet::demo::run_two_node_gateway_demo()?;
    println!("GarudaNet secure WSN transaction");
    println!("  topology: sensor-1 + sensor-2 -> gateway (AGN/ACC co-located)");
    println!("  node-1 reading: {:?}", report.node_readings[0]);
    println!("  node-2 reading: {:?}", report.node_readings[1]);
    println!(
        "  ML-KEM-512 ciphertexts: {:?} bytes",
        report.kem_ciphertext_bytes
    );
    println!(
        "  authenticated M1-M4 joins: {}",
        report.authenticated_joins
    );
    println!("  node-1 rekey generation: {}", report.rekey_generation);
    println!(
        "  Ascon protected frames: {:?} bytes",
        report.encrypted_frame_bytes
    );
    println!("  tampered frame rejected: {}", report.tamper_rejected);
    println!("  replay rejected: {}", report.replay_rejected);
    println!("  verified witnesses: {}", report.witness_count);
    println!("  gateway released aggregate: {:?}", report.aggregate);
    Ok(())
}

#[cfg(not(feature = "pqc"))]
fn main() {
    eprintln!("this example requires the default `pqc` feature");
}
