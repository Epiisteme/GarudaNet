# GarudaNet embedded integration

`crates/garudanet-core` is an allocation-free `#![no_std]` crate. Its limits
are compile-time constants: 64 members, 8 dimensions, 32 fragments, 64 bytes
per fragment, and 128 bytes per radio frame. The crate contains no allocator,
filesystem, `Vec`, or map dependency. Its only dependency is `ascon-hash`
without default features, for the transcript and object digests.

## Sensor-side join

`src/join.rs` runs the sensor side of the M1-M4 join with fixed buffers.

| Object | Bytes | Where it lives |
| --- | ---: | --- |
| M1 join request | 5,475 | written straight into the transmit buffer |
| M2 join response | 9,374 | `JoinObjectBuffer`, 147 fragments of 64 bytes |
| M3 join confirmation | 2,459 | caller-supplied output buffer |
| M4 roster acknowledgement | 43 | one fragment |

`ObjectBuffer` reassembles fragments in any order, tolerates exact
duplicates, rejects conflicting ones, and releases the object only after its
Ascon-Hash256 digest matches. `JoinResponseView` and `CertificateView` parse
M2 in place. `SensorJoin` verifies the gateway certificate and the transcript
signature before it uses the ML-KEM key, erases that key through
`decapsulate_derive_and_erase` before it produces any byte of M3, and erases
every key it created on any failure. Static RAM for one join is under 16 kB:
the M2 buffer, the M3 buffer and about 1 kB of state. The ML-DSA and ML-KEM
working memory of the cryptographic library is additional.

The application implements `JoinSignatures` for ML-DSA verification and
signing. A message is passed as ordered parts, so a port can stream it into
the hash without assembling it.

`backend/tests/core_join.rs` runs this state machine against the unmodified
host gateway, with host adapters standing in for the key store and the
signature service. It is evidence that the logic, the wire formats and the
buffer sizes are right. It is not a measurement on a microcontroller: the
crate has been checked for a target without `std` but not built or run on
Cortex-M hardware.

```sh
cargo test -p garudanet --test core_join
cargo check -p garudanet-core --target thumbv7em-none-eabihf
```

The secure-aggregation rounds are host-side only. Their state uses heap
collections and has not been ported to the core.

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
