# GarudaNet doctoral evaluation protocol

## Falsifiable hypotheses

1. Authenticated bounds and full-vector manifests reject malformed, replayed,
   out-of-range and fragment-inconsistent contributions before aggregation.
2. A fresh ML-KEM-derived group ratchet restores future key secrecy after an
   old epoch key is exposed, subject to fresh entropy and honest approval.
3. Every injected crash point recovers either the prior committed state or the
   complete successor. The hardware counter decides, as in the lifecycle
   model: before the advance the old state boots, from the advance on
   recovery rolls forward and reports whether erasure of the old generation
   or the commit is still owed. The counter alone chooses the state,
   because counter and journal are separate writes, so no crash point
   strands the node. A counter that names neither epoch, and a journal that
   records the old keys as erased under the old counter, are refused.
4. Adaptive operation lowers the modeled energy proxy without crossing suite,
   threshold, redundancy, fragment or rekey security floors.
5. Canonical CBOR + CoAP objects reduce wire bytes relative to the JSON gateway
   while retaining authenticated object semantics.
6. An aggregator that controls the network and colludes with `c` sensors
   learns only the sum of the honest survivors' readings whenever
   `2t > n + c`. The definition, proof and model are in
   `security/secagg-privacy.md` and `security/tla/GarudaNetSecAgg.tla`.
7. The allocation-free sensor core completes an M1-M4 join with the host
   gateway using fixed buffers (`backend/tests/core_join.rs`).
8. The allocation-free sensor core runs the sensor side of the aggregation
   rounds in fixed memory, produces the objects of the host sensor byte for
   byte, and aggregates with host sensors against the host gateway
   (`backend/tests/core_secagg.rs`).
9. Every object of an aggregation epoch crosses the sensor link in
   authenticated, replay-protected fragments, and the gateway accepts an
   object only from the sensor whose link key authenticated it
   (`backend/src/transport.rs`, `backend/src/rounds.rs`). Sensor and
   gateway commit each epoch to a counter that survives a restart before
   they seal a frame for it, so a restart reuses no nonce.
10. The allocation-free sensor core runs the sensor side of mask-key
   establishment over a protected KEM store and derives the same roots as
   the host sensor (`backend/tests/core_mask_keys.rs`).
11. The locked versions of the ML-KEM, ML-DSA and Ascon crates reproduce
   NIST's published ACVP vectors (`backend/tests/acvp_kat.rs`).

## Experiment matrix

The executable host benchmark runs 5, 16, 32 and 64 aggregation members and
reports median, p95 and worst elapsed time, pairwise state cost and aggregate
correctness. It runs packet-loss cases at 0%, 5%, 15% and 30%, an authenticated
adaptive-policy case, seventeen security cases, and the real
five-witness ML-KEM/ML-DSA/Ascon transaction. Seven of the cases exercise the
aggregation layer: a forged recovery share, an equivocating aggregator, a
sensor that drops out and returns, an epoch carried entirely in frames with
a corrupted and a repeated fragment, a deal presented in another sensor's
name, sensors of the embedded core aggregating next to host sensors, and a
dealer whose shares cannot be opened, which is named by its holders and
quarantined. The scale rows also report the per-epoch wire cost of dealing,
share delivery, roster echo and release, and the frames and bytes on the air
for one sensor. A separate table reports the static memory of the rounds
and of key establishment in the embedded core.

Physical experiments use the same profile on Cortex-M4 and Cortex-M33 boards:
cycles, peak stack, flash, calibrated energy, radio delivery/latency and TVLA.
Those fields must remain null until evidence is captured from named hardware.

## Baselines and ablations

- fixed policy versus authenticated adaptive policy;
- JSON/TCP gateway envelope versus canonical CBOR/CoAP object;
- mean versus trimmed mean across private shard aggregates;
- ratchet with and without a fresh PQ secret;
- authenticated range/manifest checks enabled versus deliberately corrupted
  negative inputs;
- loss recovery at each retransmission budget.

## Reproducibility and claim gate

Run `cargo run --release -p garudanet --bin garudanet-bench -- --output
artifacts/research/host-benchmark.json`. Archive OS/CPU, Rust version, git commit,
the JSON output and repeated-run distribution. Run `scripts/run-formal-analysis.sh`,
`scripts/run-tla-analysis.sh`, `scripts/run-secagg-model.sh`, `scripts/run-fuzz.sh`
and `scripts/run-pqm4.sh` separately. Publication claims require pinned tool and
cryptographic-vector revisions, raw physical traces, calibration metadata,
external review of the formal model and confidence intervals across independent
runs. Host evidence must never be relabeled as MCU, RF or energy evidence.
