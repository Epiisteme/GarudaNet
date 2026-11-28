# GarudaNet symbolic models

The formal suite contains four executable Tamarin theories:

| Theory | Scope | Verified lemmas |
| --- | --- | ---: |
| `garudanet.spthy` | Serialized M1-M4 authenticated join, secrecy, authentication and ML-KEM key erasure | 11 |
| `garudanet_adversarial.spthy` | Bounded policy refinement for request/response downgrade, exact M3/M4 replay and time-ordered revocation | 13 |
| `garudanet_rekey.spthy` | Bounded post-compromise rekey after full disclosure of the old traffic keys | 9 |
| `garudanet_merkle.spthy` | The M1-M4 join when certificates are certified in a batch and judged against its Merkle anchor, with an attacker that owns a certificate of the same batch | 11 |

Every wire message crosses an `Out`/`In` boundary and is therefore controlled
by a Dolev-Yao active network attacker. Internal refinement facts are called
out explicitly and are not attacker-visible.

The symbolic correspondence is:

| Model step | Rust operation | Required checks before the next state |
| --- | --- | --- |
| `SensorSendM1` | `SensorJoin::begin` | Sensor role, PA credential, ephemeral ML-KEM key, nonce, requested suite |
| `GatewayReceiveM1SendM2` | `gateway_accept_request` | PA sensor signature, role, suite, ML-KEM encapsulation, full transcript signature |
| `SensorReceiveM2SendM3` | `SensorJoin::handle_response` | PA gateway signature, role, suite/parameters, gateway transcript signature, KEM decapsulation, uplink Finished |
| `GatewayReceiveM3SendM4` | `GatewayPendingJoin::handle_confirmation` | Sensor transcript signature and Ascon uplink key confirmation |
| `SensorReceiveM4Commit` | `SensorPendingJoin::handle_roster_ack` | Ascon downlink roster confirmation |

The encoded proof obligations are:

- an honest M1-M4 execution exists (non-vacuity);
- a valid downgrade attempt reaches an explicit rejection trace;
- gateway and sensor authentication with pre-compromise exceptions;
- injective commits, excluding accepted transcript replay;
- acceptance of only suite `0x01` / symbolic `suite-0001`;
- verified consumption and erasure of the ephemeral ML-KEM private key before
  M3 is emitted, with no possible reveal during M3-M4;
- secrecy of uplink and downlink keys unless a relevant signing credential or
  the ephemeral KEM secret is compromised.

The adversarial policy theory additionally proves:

- request and response suite-tampering attempts have executable rejection
  traces, while both endpoints accept only `suite-0001`;
- accepted gateway and sensor commits remain injective and exact replayed M3
  and M4 objects reach explicit rejection events;
- sensor and gateway credentials can be accepted before revocation but never
  in a new validation transition afterward;
- both post-revocation rejection paths are executable.

The rekey theory begins with a fully compromised old uplink/downlink pair. It
proves mutual rekey authentication, injectivity, fresh directional keys,
ephemeral-key erasure, and secrecy of the new keys. Old traffic-key disclosure
is a theorem premise, not a secrecy exception. Long-term signing-key or fresh
rekey-ephemeral compromise remains an explicit exception.

Run the pinned proof tool and preserve both its version and output:

```sh
tamarin-prover --version
scripts/run-formal-analysis.sh
cat artifacts/formal/tamarin-summary.txt
cat artifacts/formal/tamarin-adversarial-summary.txt
cat artifacts/formal/tamarin-rekey-summary.txt
```

The runner verifies all 33 expected lemmas, uses `--quit-on-warning`, fails on
`falsified` or `analysis incomplete`, records the exact Tamarin/Maude version,
and stores a separate SHA-256 digest binding each proof log to its model.

### Symbolic abstractions

- ML-KEM is represented by asymmetric encapsulation to an ephemeral public
  key. M2 processing emits `EphemeralKeyErased` before M3, and a trace
  restriction forbids any later `EphemeralKeyReveal`; FIPS 203 arithmetic and
  implementation correctness are not modeled.
- ML-DSA is represented by the perfect-signature theory.
- Ascon-AEAD128 confirmation is represented by perfect symmetric encryption.
- The adversarial model represents credential admission as a linear fact:
  revocation consumes it permanently. This proves trace ordering, not CRL/OCSP
  distribution latency, clock synchronization or multi-authority policy.
- The adversarial model abstracts the already-proved KEM/KDF result as the
  internal `DerivedKeysForSensor` fact; it must be read together with the main
  join model, not as a standalone secrecy proof.
- The rekey model covers one bounded make-before-break transition. Repeated
  ratchets, concurrent rekeys, crash recovery and persistence refinement are
  separate obligations.
- Serialization, allocation bounds, side channels, randomness quality and
  secure-hardware behavior remain outside the symbolic proof.

The model is an abstraction, not a proof of the Rust implementation. A release
claim requires all lemmas to verify on the pinned Tamarin version, an external
model review, and a documented correspondence between model actions and Rust
state transitions. The repository's benchmark records formal-tool evidence as
pending when Tamarin is unavailable.

## The join under a Merkle anchor

`garudanet_merkle.spthy` is `garudanet.spthy` with the authority's signature
replaced by an inclusion proof. The authority has no key: at setup it hashes
three certificates and a void leaf into a tree of height two and the root is
given to every device. There is one verifying rule per position of the leaf,
eight in all, each stating as a pattern on the anchor the root that the
offered certificate and siblings must hash to, so the hashing is modelled and
not replaced by a list of certified devices. The third certificate belongs to
a sensor whose signing key the attacker holds from the start; the attacker
therefore knows every leaf and node and owns a valid certificate of the batch.

It proves the properties of the base model with no exception for a
compromised authority, and three more: the attacker's device can join as
itself (non-vacuity), no device outside the batch is accepted, and the
key commitment a gateway reads from the sensor's certificate is the one that
was certified.

Two mutants were run to check that the lemmas can fail. With the inclusion
pattern removed from the gateway's rules, `only_devices_of_the_batch_are_accepted`,
`accepted_commitment_is_the_certified_one` and `gateway_authenticates_sensor`
are falsified. With it removed from the sensor's rules,
`sensor_authenticates_gateway` and `sensor_session_keys_are_secret` are
falsified.

What it does not cover: the hash is a free function, so collision and
preimage resistance of Ascon-Hash256 are assumed; the tree has height two;
anchors of later batches (`SignedAnchor`) are not modelled; and pairwise
mask-key establishment, with signed or with committed generation keys, is
not in any of the symbolic models. The checks that authenticate a committed
key are covered by tests and by the argument in
`security/merkle-certificates.md`.

Run it with `scripts/run-formal-analysis.sh security/model/garudanet_merkle.spthy`.
