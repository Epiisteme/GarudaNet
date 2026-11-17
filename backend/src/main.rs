fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "pqc")]
    {
        // Three sensors join the gateway, establish pairwise mask roots with
        // each other over ML-KEM-512, and run three aggregation epochs: all
        // present, one dropout, and the dropout returned.
        let report = garudanet::demo::run_gateway_demo_with_readings(vec![
            vec![10, 20],
            vec![30, 40],
            vec![50, 60],
        ])?;
        println!(
            "epoch=1 aggregate={:?} survivors={:#x}",
            report.aggregate, report.survivor_bitmap
        );
        println!(
            "pairwise_roots={} mask_key_uplink_bytes={} share_deal_bytes={}",
            report.pairwise_roots, report.mask_key_uplink_bytes, report.share_deal_bytes
        );
        println!(
            "epoch_frames={} epoch_air_bytes={}",
            report.epoch_frames, report.epoch_air_bytes
        );
        println!(
            "forged_share_rejected={} dropout_epoch_aggregate={:?} rejoined_epoch_aggregate={:?}",
            report.forged_share_rejected,
            report.dropout_epoch_aggregate,
            report.rejoined_epoch_aggregate
        );
    }
    #[cfg(not(feature = "pqc"))]
    eprintln!("the demonstration binary requires the default `pqc` feature");
    Ok(())
}
