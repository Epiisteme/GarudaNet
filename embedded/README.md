# GarudaNet embedded integration

`crates/garudanet-core` is an allocation-free `#![no_std]` crate. Its limits
are compile-time constants: 64 members, 8 dimensions, 32 fragments, 64 bytes
per fragment, and 128 bytes per radio frame. The crate contains no allocator,
filesystem, `Vec`, or map dependency.

The application supplies implementations of `Radio`, `RawEntropy`,
`AtomicSlots`, `MonotonicStorage`, `ProtectedKeyStore`,
`ProtectedKemStore`,
`SecureDebugLifecycle`, `FaultMonitor`, `RemoteAttestor`, and `TraceTrigger`.
Key operations use
opaque handles so an MPU/TrustZone service or secure element never returns root
or epoch keys to unprivileged protocol memory. `HealthTestedTrng` applies
continuous repetition and adaptive bit-count tests before entropy is consumed.

`ProtectedKemStore` generates ML-KEM-512 keys inside the protected boundary,
exports only the 800-byte public key, and returns opaque uplink/downlink key
handles after decapsulation and transcript-bound derivation. Embedded join code
must call `decapsulate_derive_and_erase`; it erases and verifies the ephemeral
handle on both success and failure before M3 may be transmitted.

## Zephyr

Build `garudanet-core` with `--features zephyr`. A Zephyr application owns the
small unsafe C-ABI shim and implements the safe Rust traits using:

- `ieee802154_radio_api` or OpenThread for frames;
- `sys_csrand_get` plus the SoC TRNG driver for `RawEntropy`;
- PSA Protected Storage or an MCUboot-managed flash partition for A/B slots;
- TF-M Protected Storage/Crypto for opaque key handles on Cortex-M33;
- MCUboot image confirmation and security counters for update rollback floors.

## RIOT

Build with `--features riot`. The RIOT application implements the same traits
using GNRC/IEEE 802.15.4, `random_bytes`, periph flash, and a board-specific
secure-element or TrustZone service. The Rust core remains RTOS-independent.

No host adapter is accepted as hardware evidence. Hardware implementations must
demonstrate that monotonic values survive erase/reset and that key-erasure
status is sampled after watchdog, brownout, and interrupted-epoch resets.

## Cortex-M4/M33 evidence

Run `scripts/run-pqm4.sh` against a pinned pqm4 checkout. It executes functional
tests, deterministic host/board test-vector comparison, cycle and stack runs,
and code-size extraction for ML-KEM-512 and ML-DSA-44. Archive the pqm4 commit,
compiler version, board, clock, wait-state configuration, and raw CSV.

Energy is measured separately because pqm4 does not provide a calibrated power
rail. Use a Joulescope/Otii/PPK2 or a shunt plus synchronized GPIO trigger;
report idle-subtracted microjoules, voltage, sample rate, temperature, and at
least 100 keygen/encap/decap/sign/verify trials. Map results into
`ResourceMeasurement` and report median, p5, p95, and worst case.

`SecureDebugLifecycle` must be checked before secrets are provisioned.
`FaultMonitor` consumes clock/voltage/brownout and redundant-control alarms;
`RemoteAttestor` signs a boot/configuration/protocol-state digest; and
`TraceTrigger` synchronizes TVLA and energy acquisition. These are executable
port contracts, not evidence that a particular board implements them correctly.
