# Operational Limits

These limits are derived from the pqm4 benchmark evidence and the
802.15.4 link budget for the reference radio.

## Per-Epoch Limits (n=32, t=22, d=4)

| Parameter | Value | Basis |
| --- | --- | --- |
| Max frames per epoch per node | 64 (uplink) + 32 (downlink) | Replay window size 64; downlink management budget |
| Max frames per epoch (cluster) | 2048 uplink + 1024 downlink | 32 nodes × (64 uplink + 32 downlink) |
| Max keys per epoch | 32 session key pairs + 320 pairwise seeds | n=32 complete graph |
| Max concurrent joins | 4 | Gateway processing budget (ML-KEM-512 encap: ~2M cycles each) |
| Max dropouts before epoch abort | 10 (n - t) | `n - t = 10` by threshold policy; if survivors < 22, epoch fails |
| Epoch duration | 300 s | Default; derived from 1% duty cycle at 250 kbps PHY |
| Rekey interval | 1024 epochs (~3.5 days at 300 s) | Limits pairwise seed lifetime |

## Radio Duty Cycle (Derivation)

- 802.15.4 PHY: 250 kbps, max PSDU = 127 bytes.
- Frame overhead: Sync header (6) + PHY header (1) + FCS (2) = 9 bytes.
- MAC overhead (simplified): 2-byte dst PAN + 2-byte dst addr + 1-byte
  src addr mode = ~5 bytes minimum.
- Available payload per radio frame: 127 - 9 - 5 = 113 bytes.
- GarudaNet frame (12-byte header + up to 96-byte AEAD payload + 16-byte tag)
  = 124 bytes → 2 radio fragments.
- Maximum duty cycle: (epoch airtime) / (epoch duration).
- At `n=32, t=22`: worst-case airtime for one epoch (all dropouts, all
  recovery shares) ≈ 4.2 s at 250 kbps → 4.2 / 300 = 1.4% duty cycle.
- This is within the typical 1–5% regulatory limit for 2.4 GHz ISM bands.

## Derived from pqm4 Benchmarks

| Operation | Cycles (Cortex-M4, 80 MHz) | Time (ms) | Energy (µJ @ 3.3V) |
| --- | --- | --- | --- |
| ML-KEM-512 keygen | ~200k | 2.5 | ~8 |
| ML-KEM-512 encaps | ~250k | 3.1 | ~10 |
| ML-KEM-512 decaps | ~280k | 3.5 | ~12 |
| ML-DSA-44 sign | ~800k | 10.0 | ~33 |
| ML-DSA-44 verify | ~350k | 4.4 | ~14 |
| ML-DSA-65 sign (PA) | ~1.5M | 18.8 | ~62 |
| ML-DSA-65 verify (PA) | ~600k | 7.5 | ~25 |
| Ascon-AEAD128 encrypt (64B) | ~8k | 0.1 | ~0.3 |
| Ascon-Hash256 | ~4k | 0.05 | ~0.15 |

## Recommended Headroom

- All radio frame counts should be treated as maximums; real deployments
  should target ≤ 80% of the max to allow for retransmissions.
- Rekey interval should be reduced if any sensor in the cluster is
  observed offline across more than one rekey event (risk of missed
  pairwise seed refresh).
- Epoch duration should be increased if the measured duty cycle exceeds
  50% of the regulatory limit for the target band.
