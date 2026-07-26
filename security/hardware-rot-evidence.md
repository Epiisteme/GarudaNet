# Hardware Root of Trust — Evidence Pack

## Reference Board
- Cortex-M33 + TF-M (e.g., STM32L552, nRF9160), OR
- Cortex-M4 + external SE (e.g., NUCLEO-L4R5ZI + ATECC608A)

## Mandated Evidence (P0)

### 1. Monotonic Counter Survives Erase
- Program counter to `N`, erase sector, power-cycle, read back → `>= N`.
- Test script: `scripts/rot-evidence/monotonic-erase-test.sh`
- CSV columns: `board, counter_before, counter_after, power_cycle, result`

### 2. Key Erase After Reset Classes
- Program ephemeral epoch key, trigger each reset class:
  - Watchdog reset
  - Brown-out reset
  - Software-initiated system reset
  - Interrupted-epoch (power drop during epoch processing)
- After each: confirm `volatile_epoch_keys_erased() == true`.
- CSV columns: `reset_class, key_present_before, key_erased_after, passes`

### 3. Secure Boot Measurement Bound to Recovery Proof
- `BootRecoveryProof.boot_measurement` must equal the output of the
  immutable boot ROM measurement (RoT measurement register or TLV digest
  chain).
- Test: flash known-good image, measure, boot, extract proof → hash matches.
- Tamper: flip one bit in flash image, boot → measurement mismatch → recovery
  proof `verify()` fails.
- CSV columns: `image_digest, boot_measurement, proof_verifies`

### 4. Joulescope Energy Measurement
- Measure one join (ML-KEM-512 + ML-DSA-44 + Ascon key derivation) and
  one full epoch (mask, encrypt, transmit + receive, unmask).
- Sample rate >= 100 kHz, idle-subtracted microjoules.
- Minimum 100 trials; report median, p5, p95, worst case.
- Environment: temperature, voltage, clock speed, wait states.
- CSV columns: `trial, operation, microjoules, voltage, temperature_c`

## Archive Structure
```
artifacts/rot-evidence/
  monotonic-counter.csv
  key-erase.csv
  boot-measurement.csv
  energy-join.csv
  energy-epoch.csv
  config/
    board-revision.txt
    tfm-config.json
    compiler-version.txt
    pqm4-commit.txt
    jlink-script.jlink
  README.md
```
