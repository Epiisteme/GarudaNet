# GarudaNet symbolic model

`garudanet.spthy` is an executable Tamarin model for authenticated join,
downgrade rejection, one-time sequence acceptance, atomic rekey recovery and
post-compromise fresh-secret recovery.

Run the pinned proof tool and preserve both its version and output:

```sh
tamarin-prover --version
tamarin-prover security/model/garudanet.spthy --prove
```

The model is an abstraction, not a proof of the Rust implementation. A release
claim requires all lemmas to verify on the pinned Tamarin version, an external
model review, and a documented correspondence between model actions and Rust
state transitions. The repository's benchmark records formal-tool evidence as
pending when Tamarin is unavailable.
