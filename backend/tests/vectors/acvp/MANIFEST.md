# NIST ACVP known-answer vectors (vendored)

These files are sample vector sets published by NIST in the public ACVP-Server
repository. They are consumed by `backend/tests/acvp_kat.rs`.

What this is: a run of NIST's published known-answer vectors through the exact
crate versions in `Cargo.lock`, on the host. What this is not: an ACVP
validation. No ACVP server session, no CAVP certificate, and no coverage of the
embedded pqm4/PQClean binding is implied.

## Source

| | |
|---|---|
| Repository | https://github.com/usnistgov/ACVP-Server |
| Pinned commit | `975de31eb83d87039ec88934fdc47d8c312b892d` (committed 2026-08-12, "RELEASE/v1.1.0.43 including hotfix patches") |
| Upstream directory | `gen-val/json-files/<set>/` |
| Retrieved | 2026-11-25 from `raw.githubusercontent.com` at the pinned commit |
| Source acknowledgement | National Institute of Standards and Technology (NIST) |
| License notice | `NIST-LICENSE.md`, the `License` section of the upstream `README.md` (SHA-256 `d5a569884ee83bd1c4737042d0a2cc7d68c6950690f75a73ef14f505a9aa3555`), copied verbatim |

Reproduce or verify:

```sh
scripts/fetch-acvp-vectors.sh           # rewrite this directory from the pinned commit
scripts/fetch-acvp-vectors.sh --check   # compare without writing; also checks security/crypto-provenance.toml
```

The script refuses to continue if any upstream file no longer has the SHA-256
listed below.

## Change notice

Changed on 2026-11-25 for GarudaNet. The only change is the removal of whole
test groups whose `parameterSet` GarudaNet does not use: `ML-KEM-768`,
`ML-KEM-1024` and `ML-DSA-87`. The groups to remove are identified by
`parameterSet` in `prompt.json`, and the groups with the same `tgId` are
removed from `expectedResults.json`. Every kept group keeps all of its test
cases and every field unchanged. The JSON is re-serialised with the upstream
formatting (two-space indent, no final newline); the script first asserts that
re-serialising the untouched upstream document reproduces the upstream bytes,
so a pruned file differs from upstream only by the removed groups. The three
Ascon sets have no parameter sets to remove and are byte-identical to upstream.

## Files

`prompt.json` holds the inputs, `expectedResults.json` the expected outputs.
Paths are relative to `gen-val/json-files/` upstream and to this directory
locally; the names are identical.

| File | Upstream SHA-256 | Upstream bytes | Groups kept | Cases kept | Vendored SHA-256 | Vendored bytes |
|---|---|---|---|---|---|---|
| `ML-KEM-keyGen-FIPS203/prompt.json` | `3f9ce34f6c836c77958bad2729e837c3b213f44ac36c3065976e7acca6389523` | 16066 | 1 of 3 | 25 of 75 | `69457d67a0556a55ec4429f72eb6ac49b6e2e9cc026f7e81bd783c80b85c99bc` | 5435 |
| `ML-KEM-keyGen-FIPS203/expectedResults.json` | `a253d0ad91c95ebea5b409673defef0aa49d65d4ed72286399e2e798ddf073a4` | 544032 | 1 of 3 | 25 of 75 | `31529f15d28babeec982b879f3c3573b9c6b5658090aeaf9b0658ac11c322055` | 123824 |
| `ML-KEM-encapDecap-FIPS203/prompt.json` | `998e22dfb12efb14ce9fdff911ca634b13612819a1806f25da69adba7e16db91` | 624189 | 4 of 12 | 55 of 165 | `baa689859ba41a8ae081d15d8a80c50a4b21e203de4644c95dd6044ab28c683e` | 143074 |
| `ML-KEM-encapDecap-FIPS203/expectedResults.json` | `9089ec6ff2424da9f2782b89b2f831a329a3e28d6e5e24b802b78ff36ac61cdf` | 190940 | 4 of 12 | 55 of 165 | `5cb5fb55a8ea9df8b6d3c4b2d7902414dba38feb33608ae5b57683de6083555f` | 45059 |
| `ML-KEM-encapDecap-FIPS203-tr1/prompt.json` | `a25430d886a8212a21ed0d4015eb91aa30d555588465d47da04ffb45236d27fd` | 700234 | 5 of 15 | 65 of 195 | `05946c055f031cf35b29b0c16e9dc2622e17e402626a38e770ff2a4fa853fe8a` | 160949 |
| `ML-KEM-encapDecap-FIPS203-tr1/expectedResults.json` | `aa846067d30bebcfe4e839b076b1df5cdeb14332912b3e02dfe8d00c614098b4` | 194889 | 5 of 15 | 65 of 195 | `df8ae499e91da9f2b34aa60644270f94001868d50a7d5a0917ac8d4fd6fb8bbf` | 46369 |
| `ML-DSA-keyGen-FIPS204/prompt.json` | `43e81ad820e495dbcad086fe27c1008393a8c32100bbbff77c558c3f06dcefef` | 10062 | 2 of 3 | 50 of 75 | `4279c72bbe292fbc274c1cc3d3c33aea74e7e5c24261d9767bf75552056fc57c` | 6748 |
| `ML-DSA-keyGen-FIPS204/expectedResults.json` | `361f47ca19d592adcc66ff2cb591686ad785fea157b295648738bed6921a68df` | 873632 | 2 of 3 | 50 of 75 | `8b48ee96cdacd288ffde2a03ed588d48b3e491fd7c5e5803e042a1df13fa061e` | 497128 |
| `ML-DSA-sigGen-FIPS204/prompt.json` | `447749d72817b211160d243311ce32302f3023e59c355b0f70be2bd3e9e7830d` | 5044293 | 16 of 24 | 240 of 360 | `aa8cdf88d2a3720ae57a13abafba0c4c835c0b88aaa0f8fdec79ae8f8869705a` | 3076798 |
| `ML-DSA-sigGen-FIPS204/expectedResults.json` | `228d011bbe274aeb93e22eea1e0d57b78f43795cf6a64fb5ef1e626485a0bedb` | 2511972 | 16 of 24 | 240 of 360 | `26638de145b17e98c47bee9671449c7d7d4eaf2a87634baaeb7ec1eeb309b047` | 1392684 |
| `ML-DSA-sigVer-FIPS204/prompt.json` | `e2cba4589389756fa0bea1a7e6837138bf0a81f9d14234c9ee8f6d33caa1654e` | 3125947 | 8 of 12 | 120 of 180 | `60b87aa91ba2d168ff813a6f2494e8f297aad183cd3d52d536420e7927b500be` | 1844333 |
| `ML-DSA-sigVer-FIPS204/expectedResults.json` | `e1d84ef1b2f35196278ab0b0ed6a46ec62cc03d2dfa92c564199e1999bfb8ea6` | 13956 | 8 of 12 | 120 of 180 | `c8b6ed3f92528a39858ef51fd005b44d862c5e41d516992771b4b43f8b90e244` | 9340 |
| `Ascon-AEAD128-SP800-232/prompt.json` | `717d20c79abdb55cf3afafac6322172eb4e2b8288148d6b8c0b5ca73b75dd357` | 3026415 | 4 of 4 | 240 of 240 | `717d20c79abdb55cf3afafac6322172eb4e2b8288148d6b8c0b5ca73b75dd357` | 3026415 |
| `Ascon-AEAD128-SP800-232/expectedResults.json` | `413d9e1524cdb1f3de5ecdd2592474eb2026904c5d1ef6099355f944cfb33235` | 1157256 | 4 of 4 | 240 of 240 | `413d9e1524cdb1f3de5ecdd2592474eb2026904c5d1ef6099355f944cfb33235` | 1157256 |
| `Ascon-Hash256-SP800-232/prompt.json` | `d11192134479158cc83a51fed197153e15bee0f966e050084fdbe24fd3292948` | 376455 | 1 of 1 | 60 of 60 | `d11192134479158cc83a51fed197153e15bee0f966e050084fdbe24fd3292948` | 376455 |
| `Ascon-Hash256-SP800-232/expectedResults.json` | `3bbfd9148c81d1ae0d3679acc6220b4918d43ec640bc3a8bd7f9eff9e703953c` | 7735 | 1 of 1 | 60 of 60 | `3bbfd9148c81d1ae0d3679acc6220b4918d43ec640bc3a8bd7f9eff9e703953c` | 7735 |
| `Ascon-XOF128-SP800-232/prompt.json` | `ab2116b94644fff8e5761aeedd6c0f3f97b256205f6d2e1b3fae7e2cf670f6fd` | 377155 | 1 of 1 | 60 of 60 | `ab2116b94644fff8e5761aeedd6c0f3f97b256205f6d2e1b3fae7e2cf670f6fd` | 377155 |
| `Ascon-XOF128-SP800-232/expectedResults.json` | `9ed716929708339c9f0f0ef086243a63ff570d4e4c26a1d1bc0996818c7724bc` | 390074 | 1 of 1 | 60 of 60 | `9ed716929708339c9f0f0ef086243a63ff570d4e4c26a1d1bc0996818c7724bc` | 390074 |

The 18 JSON files total 12,686,831 bytes. `NIST-LICENSE.md` has SHA-256
`f953253f349bc2f288013ce28923597bbc202c62faaffe3b690bf9d592d8f621`.

## Set checksums recorded in `security/crypto-provenance.toml`

Each `acvp_*` key of `[test_vectors]` records the pinned commit and one
checksum: the SHA-256 of the concatenated vendored files of the set, in the
order of the table above, `prompt.json` before `expectedResults.json`.

| Key | Directories, in order | Set SHA-256 |
|---|---|---|
| `acvp_ml_kem_512_vectors` | `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203`, `ML-KEM-encapDecap-FIPS203-tr1` | `35dec4bf7071934046f9260bb05a9b73b4b815c205aa91a66b2e622bd7184413` |
| `acvp_ml_dsa_44_vectors` and `acvp_ml_dsa_65_vectors` | `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204` | `d4724b2b59092f3988f10171731c926e9d990d07da1e63ba7064612182e6235a` |
| `acvp_ascon_aead_vectors` | `Ascon-AEAD128-SP800-232` | `a84bf352a2449bab49bd96c7357f4eb3c00963c33ce55579fcf475711f2ece1e` |
| `acvp_ascon_hash_vectors` | `Ascon-Hash256-SP800-232`, `Ascon-XOF128-SP800-232` | `394f9eb853b16b430854f6de0c5becdbd1ef5c1442b5527c58f0a3129fe18472` |

ML-DSA-44 and ML-DSA-65 cases are in the same files, so the two keys carry the
same value. For example, from this directory:

```sh
cat Ascon-Hash256-SP800-232/prompt.json Ascon-Hash256-SP800-232/expectedResults.json \
    Ascon-XOF128-SP800-232/prompt.json Ascon-XOF128-SP800-232/expectedResults.json | shasum -a 256
```

## What the test runs

Counts are for the kept parameter sets and are asserted exactly by
`backend/tests/acvp_kat.rs`. A case is run only when the public API of the
locked crate can express it exactly; a skipped case is never counted as passed.
Result of the run on 2026-11-25 with `ml-kem 0.3.2`, `ml-dsa 0.1.1`,
`ascon-aead 0.6.0` and `ascon-hash 0.4.0`: every case that was run passed.

| Algorithm and mode | Set | Cases | Run | Passed | Skipped |
|---|---|---|---|---|---|
| ML-KEM-512 keyGen (d, z to ek, dk) | `ML-KEM-keyGen-FIPS203` | 25 | 25 | 25 | 0 |
| ML-KEM-512 encapsulation (ek, m to c, K) | `ML-KEM-encapDecap-FIPS203` | 25 | 25 | 25 | 0 |
| ML-KEM-512 decapsulation, expanded dk (5 valid, 5 implicit rejection) | `ML-KEM-encapDecap-FIPS203` | 10 | 10 | 10 | 0 |
| ML-KEM-512 encapsulation key check (5 valid, 5 rejected) | `ML-KEM-encapDecap-FIPS203` | 10 | 10 | 10 | 0 |
| ML-KEM-512 decapsulation key check (5 valid, 5 rejected) | `ML-KEM-encapDecap-FIPS203` | 10 | 10 | 10 | 0 |
| ML-KEM-512 encapsulation | `ML-KEM-encapDecap-FIPS203-tr1` | 25 | 25 | 25 | 0 |
| ML-KEM-512 decapsulation, seed key (5 valid, 5 implicit rejection) | `ML-KEM-encapDecap-FIPS203-tr1` | 10 | 10 | 10 | 0 |
| ML-KEM-512 decapsulation, expanded dk (5 valid, 5 implicit rejection) | `ML-KEM-encapDecap-FIPS203-tr1` | 10 | 10 | 10 | 0 |
| ML-KEM-512 encapsulation key check (5 valid, 5 rejected) | `ML-KEM-encapDecap-FIPS203-tr1` | 10 | 10 | 10 | 0 |
| ML-KEM-512 decapsulation key check (5 valid, 5 rejected) | `ML-KEM-encapDecap-FIPS203-tr1` | 10 | 10 | 10 | 0 |
| ML-DSA-44 keyGen (seed to pk, sk) | `ML-DSA-keyGen-FIPS204` | 25 | 25 | 25 | 0 |
| ML-DSA-65 keyGen (seed to pk, sk) | `ML-DSA-keyGen-FIPS204` | 25 | 25 | 25 | 0 |
| ML-DSA-44 sigGen | `ML-DSA-sigGen-FIPS204` | 120 | 90 | 90 | 30 preHash |
| ML-DSA-65 sigGen | `ML-DSA-sigGen-FIPS204` | 120 | 90 | 90 | 30 preHash |
| ML-DSA-44 sigVer (9 valid, 36 rejected among the run cases) | `ML-DSA-sigVer-FIPS204` | 60 | 45 | 45 | 15 preHash |
| ML-DSA-65 sigVer (9 valid, 36 rejected among the run cases) | `ML-DSA-sigVer-FIPS204` | 60 | 45 | 45 | 15 preHash |
| Ascon-AEAD128 encrypt | `Ascon-AEAD128-SP800-232` | 120 | 0 | 0 | 120 |
| Ascon-AEAD128 decrypt | `Ascon-AEAD128-SP800-232` | 120 | 1 | 1 | 119 |
| Ascon-Hash256 | `Ascon-Hash256-SP800-232` | 60 | 12 | 12 | 48 |
| Ascon-XOF128 | `Ascon-XOF128-SP800-232` | 60 | 3 | 3 | 57 |
| Total | | 915 | 481 | 481 | 434 |

ML-DSA sigGen and sigVer, per parameter set, by ACVP group (15 cases each):

| Interface | sigGen deterministic | sigGen hedged (`rnd` supplied) | sigVer |
|---|---|---|---|
| external, pure, with context string | run | run | run |
| external, preHash (HashML-DSA) | skipped | skipped | skipped |
| internal, `mu` supplied (`externalMu`) | run | run | run |
| internal, message supplied | run | run | run |

Skip reasons:

* HashML-DSA (`preHash`), 90 cases: `ml-dsa 0.1.1` has no HashML-DSA API, and
  GarudaNet signs pure ML-DSA only.
* Ascon-AEAD128 nonce masking (`secondKey`), 120 cases: `ascon-aead 0.6.0` has
  no API for it and GarudaNet does not use it.
* Ascon-AEAD128 payload or associated-data length not a whole number of bytes,
  110 cases (57 encrypt, 53 decrypt): the crate is byte-oriented.
* Ascon-AEAD128 tag length not a whole number of bytes, 9 cases (3 encrypt,
  6 decrypt): the crate truncates tags to whole bytes only.
* Ascon-Hash256 message length not a whole number of bytes, 48 cases.
* Ascon-XOF128 message length not a whole number of bytes, 47 cases; output
  length not a whole number of bytes, 10 further cases.

Limits worth stating wherever this result is cited:

* The ACVP Ascon sets are bit-oriented samples. Of 240 Ascon-AEAD128 cases
  exactly one can be run (`tcId` 197: decrypt, 120-bit tag, valid), and it runs
  through `TruncatedAsconAead128`, not through `AsconAead128`, the 128-bit-tag
  type GarudaNet uses. No Ascon-AEAD128 encryption case, no expected
  decryption failure and no 128-bit-tag case is covered by these vectors.
  Ascon-Hash256 is covered by 12 cases and Ascon-XOF128 by 3.
* Which ML-KEM decapsulation cases are implicit rejections is not stated in
  `prompt.json` or `expectedResults.json`. The test identifies them by
  decapsulating again under the same key with a different `z`; the count it
  finds (5 per group) equals the number of `modified ciphertext` cases in the
  upstream `internalProjection.json`, which is not vendored.
* ML-KEM `dk` and ML-DSA `sk` in the expanded FIPS encodings pass through crate
  APIs that the crates mark deprecated in favour of seeds. Hedged ML-DSA cases
  on the external and `externalMu` interfaces replay `rnd` through the crate's
  randomized entry points with a fixed randomness source.
  `EncapsulationKey::encapsulate_deterministic` is public but hidden from the
  `ml-kem` documentation unless its `hazmat` feature is enabled; no crate
  feature was added for these tests.

## Not vendored

* `ML-DSA-sigGen-FIPS204-tr1` (revision string `FIPS204-tr1`, which adds a
  `keyFormat` of `seed` or `expanded` to every group): 480 cases and about
  7.4 MB for ML-DSA-44 and ML-DSA-65. Left out for size; not run.
* `Ascon-CXOF128-SP800-232`: GarudaNet does not use CXOF128.
* `internalProjection.json`, `registration.json` and `validation.json` of each
  set. The `internalProjection.json` files of `ML-KEM-encapDecap-FIPS203`
  (SHA-256 `a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f`),
  `ML-KEM-encapDecap-FIPS203-tr1`
  (`5e88fbd351dc2915b2ab399f5dffd269e1cdbdd0186103ab0e90b374cf592187`) and
  `ML-DSA-sigVer-FIPS204`
  (`47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437`) were
  read for the reason attached to each negative case: modified ciphertext;
  modified `H` in the decapsulation key; encapsulation-key values out of range;
  modified message; modified signature commitment, hint or `z`.
* The test groups of ML-KEM-768, ML-KEM-1024 and ML-DSA-87.
