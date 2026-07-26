# Side-Channel Baseline

## Objective
Establish a reproducible TVLA (Test Vector Leakage Assessment) baseline
for Ascon-AEAD128 and ML-KEM-512 decapsulation on the target MCU before
any "tamper-resistant" language is used in documentation or marketing.

## Scope

| Primitive | Operation | Test Type |
| --- | --- | --- |
| Ascon-AEAD128 | Encrypt (fixed vs. random key) | Non-specific TVLA (t-test) |
| Ascon-AEAD128 | Decrypt (fixed vs. random key) | Non-specific TVLA (t-test) |
| ML-KEM-512 | Decapsulate (fixed vs. random ciphertext) | Non-specific TVLA (t-test) |
| ML-KEM-512 | Decapsulate (fixed vs. random secret key) | Non-specific TVLA (t-test) |

## Methodology
1. Collect ≥ 10,000 power traces per test at ≥ 100 MS/s.
2. Use ChipWhisperer or等同 CW308T + target board, or a Joulescope
   with synchronized GPIO trigger.
3. Compute Welch's t-statistic for each sample point.
4. A trace set fails if |t| > 4.5 for any sample point.
5. Apply random interleaving and frequency filtering as countermeasures;
   retest if TVLA fails.

## Deliverable
- Raw trace archive: `artifacts/side-channel/traces/`
- Test script: `scripts/tvla/`
- Result CSV: passes/fails per test, with |t|_max per sample point.
- One-page summary: `artifacts/side-channel/tvla-summary.pdf`

## Known Limitations
- TVLA is a necessary but not sufficient condition for side-channel
  resistance. Successful TVLA does not guarantee DPA/CPA resistance.
- These tests cover only the MCU digital logic, not the power supply,
  clock, or EM side channels.
