//! Known-answer tests against NIST's published ACVP vectors.
//!
//! The vectors under `tests/vectors/acvp/` are the `prompt.json` and
//! `expectedResults.json` files of the public `usnistgov/ACVP-Server`
//! repository at one pinned commit, reduced to the parameter sets GarudaNet
//! uses. `tests/vectors/acvp/MANIFEST.md` records the commit and checksums and
//! `scripts/fetch-acvp-vectors.sh --check` reproduces the files.
//!
//! Each test calls the RustCrypto crates the workspace locks (`ml-kem`,
//! `ml-dsa`, `ascon-aead`, `ascon-hash`) directly, not the GarudaNet wrappers,
//! because the wrappers draw their own randomness and cannot replay a vector.
//!
//! Scope, stated so the result is not over-read:
//!
//! * This is a run of published known-answer vectors on the host. It is not
//!   an ACVP validation: no ACVP server session took place, and nothing here
//!   covers the embedded pqm4/PQClean binding.
//! * A case is run only when the crate's public API can express it exactly.
//!   Every other case is skipped under a named reason, never counted as
//!   passed, and each test asserts the exact number of cases, runs, passes
//!   and skips per reason.
//! * ML-KEM keys in the expanded FIPS 203 encoding and ML-DSA signing keys in
//!   the expanded FIPS 204 encoding go through crate APIs marked deprecated in
//!   favour of seeds. `encapsulate_deterministic` is public but hidden from
//!   the crate documentation unless its `hazmat` feature is on; that feature
//!   only controls documentation and is not enabled here.
//! * The ACVP Ascon sets are bit-oriented samples. Only the cases whose
//!   lengths are whole bytes can be run against the byte-oriented crates,
//!   which leaves few cases; see the expected counts in each Ascon test.

#![cfg(feature = "pqc")]

use std::{collections::BTreeMap, convert::Infallible, fs, path::PathBuf};

use ascon_aead::{
    AsconAead128, Nonce, TruncatedAsconAead128,
    aead::{
        Aead, KeyInit, Payload,
        consts::{U4, U5, U6, U7, U8, U9, U10, U11, U12, U13, U14, U15},
    },
};
use ascon_hash::{AsconHash256, AsconXof128, Digest, ExtendableOutput, Update, XofReader};
use ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, Keypair, MlDsa44, MlDsa65,
    MlDsaParams, Signature, SigningKey, VerifyingKey,
    signature::rand_core::{TryCryptoRng, TryRng},
};
use ml_kem::{
    B32, DecapsulationKey512, EncapsulationKey512, Key, KeyExport, Seed, kem::Decapsulate,
    ml_kem_512::Ciphertext,
};
// The expanded FIPS 203 decapsulation-key encoding is deprecated in ml-kem in
// favour of seeds, but it is the encoding ACVP uses for `dk`.
#[allow(deprecated)]
use ml_kem::{ExpandedKeyEncoding, ml_kem_512::ExpandedDecapsulationKey};
use serde_json::Value;

const VECTOR_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/acvp");

const ML_DSA_PARAMETER_SETS: [&str; 2] = ["ML-DSA-44", "ML-DSA-65"];

const SKIP_PRE_HASH: &str =
    "HashML-DSA (preHash) has no API in ml-dsa 0.1.1 and GarudaNet signs pure ML-DSA";
const SKIP_NONCE_MASKING: &str = "nonce masking (secondKey) has no API in ascon-aead 0.6.0";
const SKIP_AEAD_INPUT_BITS: &str =
    "payload or associated-data bit length is not a multiple of 8; ascon-aead is byte-oriented";
const SKIP_AEAD_TAG_BITS: &str =
    "tag bit length is not a multiple of 8; ascon-aead truncates tags to whole bytes only";
const SKIP_MESSAGE_BITS: &str =
    "message bit length is not a multiple of 8; ascon-hash is byte-oriented";
const SKIP_OUTPUT_BITS: &str =
    "output bit length is not a multiple of 8; ascon-hash is byte-oriented";

// ---------------------------------------------------------------------------
// Vector loading
// ---------------------------------------------------------------------------

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    value
        .get(key)
        .unwrap_or_else(|| panic!("vector field `{key}` is missing in {value:.200}"))
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    field(value, key)
        .as_str()
        .unwrap_or_else(|| panic!("vector field `{key}` is not a string"))
}

fn uint(value: &Value, key: &str) -> u64 {
    field(value, key)
        .as_u64()
        .unwrap_or_else(|| panic!("vector field `{key}` is not an unsigned integer"))
}

fn bits(value: &Value, key: &str) -> usize {
    usize::try_from(uint(value, key)).expect("bit length fits in usize")
}

fn flag(value: &Value, key: &str) -> bool {
    field(value, key)
        .as_bool()
        .unwrap_or_else(|| panic!("vector field `{key}` is not a boolean"))
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    field(value, key)
        .as_array()
        .unwrap_or_else(|| panic!("vector field `{key}` is not an array"))
}

fn bytes(value: &Value, key: &str) -> Vec<u8> {
    hex::decode(text(value, key)).unwrap_or_else(|_| panic!("vector field `{key}` is not hex"))
}

fn fixed<const N: usize>(value: &Value, key: &str) -> [u8; N] {
    bytes(value, key)
        .try_into()
        .unwrap_or_else(|_| panic!("vector field `{key}` is not {N} bytes"))
}

fn load_json(set: &str, file: &str) -> Value {
    let path = PathBuf::from(VECTOR_ROOT).join(set).join(file);
    let content = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    serde_json::from_str(&content)
        .unwrap_or_else(|error| panic!("cannot parse {}: {error}", path.display()))
}

/// One vendored ACVP vector set: the prompt groups and the expected result of
/// every test case, keyed by `tcId`.
struct VectorSet {
    name: &'static str,
    groups: Vec<Value>,
    expected: BTreeMap<u64, Value>,
}

impl VectorSet {
    fn load(name: &'static str) -> Self {
        let prompt = load_json(name, "prompt.json");
        let results = load_json(name, "expectedResults.json");

        let mut expected = BTreeMap::new();
        for group in list(&results, "testGroups") {
            for test in list(group, "tests") {
                let previous = expected.insert(uint(test, "tcId"), test.clone());
                assert!(previous.is_none(), "{name}: duplicate tcId in results");
            }
        }

        let groups = list(&prompt, "testGroups").to_vec();
        let mut prompt_cases = 0;
        for group in &groups {
            for test in list(group, "tests") {
                prompt_cases += 1;
                assert!(
                    expected.contains_key(&uint(test, "tcId")),
                    "{name}: tcId {} has no expected result",
                    uint(test, "tcId")
                );
            }
        }
        assert_eq!(
            prompt_cases,
            expected.len(),
            "{name}: prompt and expected results disagree on the number of cases"
        );

        Self {
            name,
            groups,
            expected,
        }
    }

    fn expected(&self, test: &Value) -> &Value {
        &self.expected[&uint(test, "tcId")]
    }

    fn case_id(&self, group: &Value, test: &Value) -> String {
        format!(
            "{} tgId={} tcId={}",
            self.name,
            uint(group, "tgId"),
            uint(test, "tcId")
        )
    }
}

/// True if `group` belongs to `wanted`. Panics on a parameter set outside
/// `known`, so a group can never be ignored silently.
fn in_parameter_set(group: &Value, wanted: &str, known: &[&str]) -> bool {
    let parameter_set = text(group, "parameterSet");
    assert!(
        known.contains(&parameter_set),
        "unexpected parameter set {parameter_set} in the vendored vectors"
    );
    parameter_set == wanted
}

// ---------------------------------------------------------------------------
// Counting
// ---------------------------------------------------------------------------

/// Counts for one algorithm mode of one vector set.
#[derive(Default)]
struct Tally {
    cases: usize,
    passed: usize,
    failed: Vec<String>,
    /// Run cases in which the vector exercises a rejection path: a signature
    /// or key the vector expects to be rejected, a decryption expected to
    /// fail, or an ML-KEM implicit rejection.
    rejection_paths: usize,
    skipped: BTreeMap<&'static str, usize>,
}

impl Tally {
    fn run(&self) -> usize {
        self.passed + self.failed.len()
    }

    fn skipped_total(&self) -> usize {
        self.skipped.values().sum()
    }

    /// Records a case that was run. The case passes only if every named
    /// check holds.
    fn record(&mut self, case_id: String, rejection_path: bool, checks: &[(&str, bool)]) {
        self.cases += 1;
        self.rejection_paths += usize::from(rejection_path);
        let wrong: Vec<&str> = checks
            .iter()
            .filter(|(_, holds)| !holds)
            .map(|(name, _)| *name)
            .collect();
        if wrong.is_empty() {
            self.passed += 1;
        } else {
            self.failed
                .push(format!("{case_id} ({} wrong)", wrong.join(", ")));
        }
    }

    /// Records a case that was not run. It is never counted as passed.
    fn skip(&mut self, reason: &'static str) {
        self.cases += 1;
        *self.skipped.entry(reason).or_default() += 1;
    }
}

/// The exact counts a mode must produce.
struct Expect {
    mode: &'static str,
    cases: usize,
    run: usize,
    rejection_paths: usize,
    skipped: &'static [(&'static str, usize)],
}

/// The tallies of every mode of one test, keyed by mode name.
struct Tallies {
    title: String,
    modes: BTreeMap<String, Tally>,
}

impl Tallies {
    fn new(title: String) -> Self {
        Self {
            title,
            modes: BTreeMap::new(),
        }
    }

    fn mode(&mut self, mode: &str) -> &mut Tally {
        self.modes.entry(mode.to_owned()).or_default()
    }

    /// Prints every count, then asserts that nothing failed and that the
    /// counts are exactly the expected ones.
    fn finish(self, expected: &[Expect]) {
        let mut failures = Vec::new();
        for (mode, tally) in &self.modes {
            eprintln!(
                "acvp-kat | {} | {mode} | cases {} | run {} | passed {} | failed {} | skipped {} \
                 | rejection-path cases run {}",
                self.title,
                tally.cases,
                tally.run(),
                tally.passed,
                tally.failed.len(),
                tally.skipped_total(),
                tally.rejection_paths,
            );
            for (reason, count) in &tally.skipped {
                eprintln!(
                    "acvp-kat | {} | {mode} | skipped {count}: {reason}",
                    self.title
                );
            }
            failures.extend(tally.failed.iter().cloned());
        }
        assert!(
            failures.is_empty(),
            "{}: {} ACVP case(s) failed: {failures:#?}",
            self.title,
            failures.len()
        );

        let modes: Vec<&str> = self.modes.keys().map(String::as_str).collect();
        let mut expected_modes: Vec<&str> = expected.iter().map(|expect| expect.mode).collect();
        expected_modes.sort_unstable();
        assert_eq!(modes, expected_modes, "{}: modes present", self.title);

        for expect in expected {
            let tally = &self.modes[expect.mode];
            let context = format!("{} | {}", self.title, expect.mode);
            assert_eq!(tally.cases, expect.cases, "{context}: cases");
            assert_eq!(tally.run(), expect.run, "{context}: cases run");
            assert_eq!(tally.passed, expect.run, "{context}: cases passed");
            assert_eq!(
                tally.rejection_paths, expect.rejection_paths,
                "{context}: rejection-path cases run"
            );
            let skipped: BTreeMap<&str, usize> = expect.skipped.iter().copied().collect();
            assert_eq!(tally.skipped, skipped, "{context}: skipped cases");
            assert_eq!(
                tally.cases,
                tally.run() + tally.skipped_total(),
                "{context}: every case is either run or skipped"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// ML-KEM-512 (FIPS 203)
// ---------------------------------------------------------------------------

fn ml_kem_512_seed(test: &Value) -> Seed {
    let mut seed = bytes(test, "d");
    seed.extend(bytes(test, "z"));
    Seed::try_from(seed.as_slice()).expect("d || z is 64 bytes")
}

/// ML-KEM.KeyGen_internal(d, z): the encapsulation key and the expanded
/// decapsulation key must both match.
#[test]
#[allow(deprecated)] // the expanded decapsulation-key encoding is the ACVP output format
fn ml_kem_512_key_generation() {
    let set = VectorSet::load("ML-KEM-keyGen-FIPS203");
    let mut tallies = Tallies::new(format!("ML-KEM-512 | {}", set.name));
    for group in &set.groups {
        assert!(in_parameter_set(group, "ML-KEM-512", &["ML-KEM-512"]));
        assert_eq!(text(group, "testType"), "AFT");
        let tally = tallies.mode("keyGen");
        for test in list(group, "tests") {
            let expected = set.expected(test);
            let key = DecapsulationKey512::from_seed(ml_kem_512_seed(test));
            let ek = key.encapsulation_key().to_bytes();
            let dk = key.to_expanded_bytes();
            tally.record(
                set.case_id(group, test),
                false,
                &[
                    ("ek", ek.as_slice() == bytes(expected, "ek")),
                    ("dk", dk.as_slice() == bytes(expected, "dk")),
                ],
            );
        }
    }
    tallies.finish(&[Expect {
        mode: "keyGen",
        cases: 25,
        run: 25,
        rejection_paths: 0,
        skipped: &[],
    }]);
}

/// A decapsulation key from a vector, plus the same key with a different
/// implicit-rejection value `z`.
///
/// ML-KEM.Decaps returns a key that depends on `z` exactly when it rejects
/// the ciphertext, so decapsulating under both keys tells an implicit
/// rejection from a valid decapsulation without access to crate internals.
struct DecapsulationPair {
    key: DecapsulationKey512,
    other_z: DecapsulationKey512,
}

#[allow(deprecated)] // the expanded decapsulation-key encoding is an ACVP input format
fn ml_kem_512_decapsulation_pair(key_format: &str, test: &Value) -> DecapsulationPair {
    match key_format {
        "seed" => {
            let seed = ml_kem_512_seed(test);
            let mut other = seed;
            other[63] ^= 1;
            DecapsulationPair {
                key: DecapsulationKey512::from_seed(seed),
                other_z: DecapsulationKey512::from_seed(other),
            }
        }
        "expanded" => {
            // dk = dk_pke || ek || H(ek) || z, so the last byte belongs to z.
            let encoded = bytes(test, "dk");
            let dk = ExpandedDecapsulationKey::try_from(encoded.as_slice())
                .expect("expanded ML-KEM-512 decapsulation key is 1632 bytes");
            let mut other = dk;
            other[1631] ^= 1;
            DecapsulationPair {
                key: DecapsulationKey512::from_expanded_bytes(&dk)
                    .expect("decapsulation vectors carry a valid key"),
                other_z: DecapsulationKey512::from_expanded_bytes(&other)
                    .expect("changing z keeps the key valid"),
            }
        }
        other => panic!("unexpected ML-KEM key format {other}"),
    }
}

/// Runs one `ML-KEM-encapDecap` vector set. `has_key_formats` is true for the
/// `FIPS203-tr1` revision, whose decapsulation groups name a key format; the
/// `FIPS203` revision always supplies the expanded decapsulation key.
#[allow(deprecated)] // decapsulationKeyCheck validates the expanded encoding
fn ml_kem_512_encap_decap(set_name: &'static str, has_key_formats: bool) -> Tallies {
    let set = VectorSet::load(set_name);
    let mut tallies = Tallies::new(format!("ML-KEM-512 | {}", set.name));
    for group in &set.groups {
        assert!(in_parameter_set(group, "ML-KEM-512", &["ML-KEM-512"]));
        let function = text(group, "function");
        for test in list(group, "tests") {
            let expected = set.expected(test);
            let case_id = set.case_id(group, test);
            match function {
                // ML-KEM.Encaps_internal(ek, m) -> (c, K)
                "encapsulation" => {
                    let encoded = bytes(test, "ek");
                    let ek = Key::<EncapsulationKey512>::try_from(encoded.as_slice())
                        .ok()
                        .and_then(|encoded| EncapsulationKey512::new(&encoded).ok());
                    let m = B32::from(fixed::<32>(test, "m"));
                    let tally = tallies.mode("encapsulation");
                    match ek {
                        Some(ek) => {
                            let (c, k) = ek.encapsulate_deterministic(&m);
                            tally.record(
                                case_id,
                                false,
                                &[
                                    ("c", c.as_slice() == bytes(expected, "c")),
                                    ("k", k.as_slice() == bytes(expected, "k")),
                                ],
                            );
                        }
                        None => tally.record(case_id, false, &[("ek accepted", false)]),
                    }
                }
                // ML-KEM.Decaps_internal(dk, c) -> K, including implicit rejection
                "decapsulation" => {
                    let key_format = if has_key_formats {
                        text(group, "keyFormat")
                    } else {
                        "expanded"
                    };
                    let pair = ml_kem_512_decapsulation_pair(key_format, test);
                    let encoded = bytes(test, "c");
                    let c = Ciphertext::try_from(encoded.as_slice())
                        .expect("ML-KEM-512 ciphertext is 768 bytes");
                    let k = pair.key.decapsulate(&c);
                    let implicit_rejection = pair.other_z.decapsulate(&c) != k;
                    // GarudaNet decapsulates through the slice entry point.
                    let k_from_slice = pair.key.decapsulate_slice(&encoded);
                    tallies
                        .mode(&format!("decapsulation, {key_format} key"))
                        .record(
                            case_id,
                            implicit_rejection,
                            &[
                                ("k", k.as_slice() == bytes(expected, "k")),
                                (
                                    "k via decapsulate_slice",
                                    k_from_slice.is_ok_and(|from_slice| from_slice == k),
                                ),
                            ],
                        );
                }
                // FIPS 203 section 7.2 encapsulation-key check (modulus check)
                "encapsulationKeyCheck" => {
                    let encoded = bytes(test, "ek");
                    let accepted = Key::<EncapsulationKey512>::try_from(encoded.as_slice())
                        .is_ok_and(|encoded| EncapsulationKey512::new(&encoded).is_ok());
                    let valid = flag(expected, "testPassed");
                    tallies.mode("encapsulationKeyCheck").record(
                        case_id,
                        !valid,
                        &[("accept/reject decision", accepted == valid)],
                    );
                }
                // FIPS 203 section 7.3 decapsulation-key check (hash check)
                "decapsulationKeyCheck" => {
                    let encoded = bytes(test, "dk");
                    let accepted = ExpandedDecapsulationKey::try_from(encoded.as_slice())
                        .is_ok_and(|dk| DecapsulationKey512::from_expanded_bytes(&dk).is_ok());
                    let valid = flag(expected, "testPassed");
                    tallies.mode("decapsulationKeyCheck").record(
                        case_id,
                        !valid,
                        &[("accept/reject decision", accepted == valid)],
                    );
                }
                other => panic!("unexpected ML-KEM function {other}"),
            }
        }
    }
    tallies
}

#[test]
fn ml_kem_512_encapsulation_and_decapsulation() {
    ml_kem_512_encap_decap("ML-KEM-encapDecap-FIPS203", false).finish(&[
        Expect {
            mode: "encapsulation",
            cases: 25,
            run: 25,
            rejection_paths: 0,
            skipped: &[],
        },
        Expect {
            mode: "decapsulation, expanded key",
            cases: 10,
            run: 10,
            rejection_paths: 5,
            skipped: &[],
        },
        Expect {
            mode: "encapsulationKeyCheck",
            cases: 10,
            run: 10,
            rejection_paths: 5,
            skipped: &[],
        },
        Expect {
            mode: "decapsulationKeyCheck",
            cases: 10,
            run: 10,
            rejection_paths: 5,
            skipped: &[],
        },
    ]);
}

#[test]
fn ml_kem_512_encapsulation_and_decapsulation_tr1() {
    ml_kem_512_encap_decap("ML-KEM-encapDecap-FIPS203-tr1", true).finish(&[
        Expect {
            mode: "encapsulation",
            cases: 25,
            run: 25,
            rejection_paths: 0,
            skipped: &[],
        },
        Expect {
            mode: "decapsulation, seed key",
            cases: 10,
            run: 10,
            rejection_paths: 5,
            skipped: &[],
        },
        Expect {
            mode: "decapsulation, expanded key",
            cases: 10,
            run: 10,
            rejection_paths: 5,
            skipped: &[],
        },
        Expect {
            mode: "encapsulationKeyCheck",
            cases: 10,
            run: 10,
            rejection_paths: 5,
            skipped: &[],
        },
        Expect {
            mode: "decapsulationKeyCheck",
            cases: 10,
            run: 10,
            rejection_paths: 5,
            skipped: &[],
        },
    ]);
}

// ---------------------------------------------------------------------------
// ML-DSA-44 and ML-DSA-65 (FIPS 204)
// ---------------------------------------------------------------------------

/// ML-DSA.KeyGen_internal(seed): the public key and the expanded private key
/// must both match.
#[allow(deprecated)] // the expanded signing-key encoding is the ACVP output format
fn ml_dsa_key_generation<P: MlDsaParams>(parameter_set: &str) -> Tallies {
    let set = VectorSet::load("ML-DSA-keyGen-FIPS204");
    let mut tallies = Tallies::new(format!("{parameter_set} | {}", set.name));
    for group in &set.groups {
        if !in_parameter_set(group, parameter_set, &ML_DSA_PARAMETER_SETS) {
            continue;
        }
        assert_eq!(text(group, "testType"), "AFT");
        let tally = tallies.mode("keyGen");
        for test in list(group, "tests") {
            let expected = set.expected(test);
            let seed = ml_dsa::Seed::from(fixed::<32>(test, "seed"));
            let pk = SigningKey::<P>::from_seed(&seed).verifying_key().encode();
            let sk = ExpandedSigningKey::<P>::from_seed(&seed).to_expanded();
            tally.record(
                set.case_id(group, test),
                false,
                &[
                    ("pk", pk.as_slice() == bytes(expected, "pk")),
                    ("sk", sk.as_slice() == bytes(expected, "sk")),
                ],
            );
        }
    }
    tallies
}

const ML_DSA_KEY_GENERATION: [Expect; 1] = [Expect {
    mode: "keyGen",
    cases: 25,
    run: 25,
    rejection_paths: 0,
    skipped: &[],
}];

#[test]
fn ml_dsa_44_key_generation() {
    ml_dsa_key_generation::<MlDsa44>("ML-DSA-44").finish(&ML_DSA_KEY_GENERATION);
}

#[test]
fn ml_dsa_65_key_generation() {
    ml_dsa_key_generation::<MlDsa65>("ML-DSA-65").finish(&ML_DSA_KEY_GENERATION);
}

/// The interface of an ACVP ML-DSA test group.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DsaInterface {
    /// ML-DSA.Sign / ML-DSA.Verify with a context string (FIPS 204 Algorithms 2 and 3).
    ExternalPure,
    /// HashML-DSA.Sign / HashML-DSA.Verify (FIPS 204 Algorithms 4 and 5).
    ExternalPreHash,
    /// Sign_internal / Verify_internal with the message representative mu supplied.
    InternalMu,
    /// Sign_internal / Verify_internal with the formatted message M' supplied.
    InternalMessage,
}

impl DsaInterface {
    fn of(group: &Value) -> Self {
        match text(group, "signatureInterface") {
            "external" => match text(group, "preHash") {
                "pure" => Self::ExternalPure,
                "preHash" => Self::ExternalPreHash,
                other => panic!("unexpected preHash value {other}"),
            },
            "internal" => {
                if flag(group, "externalMu") {
                    Self::InternalMu
                } else {
                    Self::InternalMessage
                }
            }
            other => panic!("unexpected signature interface {other}"),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::ExternalPure => "external, pure",
            Self::ExternalPreHash => "external, preHash",
            Self::InternalMu => "internal, externalMu",
            Self::InternalMessage => "internal, message",
        }
    }
}

/// Hands a signer the 32-byte `rnd` of a hedged ACVP case as its only
/// randomness, so the crate's own randomized entry points can be replayed.
struct FixedRnd {
    rnd: [u8; 32],
    drawn: bool,
}

impl TryRng for FixedRnd {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("ML-DSA signing draws rnd with one 32-byte fill")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!("ML-DSA signing draws rnd with one 32-byte fill")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        assert!(!self.drawn, "rnd must be drawn exactly once");
        dst.copy_from_slice(&self.rnd);
        self.drawn = true;
        Ok(())
    }
}

impl TryCryptoRng for FixedRnd {}

/// Signature generation from the expanded private key the vectors supply.
#[allow(deprecated)] // the expanded signing-key encoding is the ACVP input format
fn ml_dsa_signature_generation<P: MlDsaParams>(parameter_set: &str) -> Tallies {
    let set = VectorSet::load("ML-DSA-sigGen-FIPS204");
    let mut tallies = Tallies::new(format!("{parameter_set} | {}", set.name));
    for group in &set.groups {
        if !in_parameter_set(group, parameter_set, &ML_DSA_PARAMETER_SETS) {
            continue;
        }
        assert_eq!(text(group, "testType"), "AFT");
        let interface = DsaInterface::of(group);
        let deterministic = flag(group, "deterministic");
        let variant = if deterministic {
            "deterministic"
        } else {
            "hedged"
        };
        let tally = tallies.mode(&format!("{}, {variant}", interface.label()));
        for test in list(group, "tests") {
            if interface == DsaInterface::ExternalPreHash {
                tally.skip(SKIP_PRE_HASH);
                continue;
            }
            let expected = set.expected(test);
            let encoded = bytes(test, "sk");
            let sk = ExpandedSigningKeyBytes::<P>::try_from(encoded.as_slice())
                .expect("expanded signing key has the parameter set's length");
            let key = ExpandedSigningKey::<P>::from_expanded(&sk);

            // A deterministic case fixes rnd to 32 zero bytes (FIPS 204
            // Algorithm 2); a hedged case supplies it.
            let rnd = if deterministic {
                assert!(test.get("rnd").is_none(), "deterministic case with rnd");
                [0u8; 32]
            } else {
                fixed::<32>(test, "rnd")
            };
            let mut rng = FixedRnd { rnd, drawn: false };

            let signature = match interface {
                DsaInterface::ExternalPure => {
                    let message = bytes(test, "message");
                    let context = bytes(test, "context");
                    if deterministic {
                        key.sign_deterministic(&message, &context)
                    } else {
                        key.sign_randomized(&message, &context, &mut rng)
                    }
                    .expect("ACVP context strings are at most 255 bytes")
                }
                DsaInterface::InternalMu => {
                    let mu = fixed::<64>(test, "mu").into();
                    if deterministic {
                        key.sign_mu_deterministic(&mu)
                    } else {
                        key.sign_mu_randomized(&mu, &mut rng)
                            .expect("the fixed rnd source cannot fail")
                    }
                }
                DsaInterface::InternalMessage => {
                    key.sign_internal(&[&bytes(test, "message")], &rnd.into())
                }
                DsaInterface::ExternalPreHash => unreachable!("skipped above"),
            };
            // The randomized entry points must have consumed the vector's rnd.
            let uses_rng = !deterministic && interface != DsaInterface::InternalMessage;
            assert_eq!(rng.drawn, uses_rng, "rnd consumption");

            tally.record(
                set.case_id(group, test),
                false,
                &[(
                    "signature",
                    signature.encode().as_slice() == bytes(expected, "signature"),
                )],
            );
        }
    }
    tallies
}

const fn dsa_run(mode: &'static str) -> Expect {
    Expect {
        mode,
        cases: 15,
        run: 15,
        rejection_paths: 0,
        skipped: &[],
    }
}

const fn dsa_pre_hash_skipped(mode: &'static str) -> Expect {
    Expect {
        mode,
        cases: 15,
        run: 0,
        rejection_paths: 0,
        skipped: &[(SKIP_PRE_HASH, 15)],
    }
}

const ML_DSA_SIGNATURE_GENERATION: [Expect; 8] = [
    dsa_run("external, pure, deterministic"),
    dsa_run("external, pure, hedged"),
    dsa_pre_hash_skipped("external, preHash, deterministic"),
    dsa_pre_hash_skipped("external, preHash, hedged"),
    dsa_run("internal, externalMu, deterministic"),
    dsa_run("internal, externalMu, hedged"),
    dsa_run("internal, message, deterministic"),
    dsa_run("internal, message, hedged"),
];

#[test]
fn ml_dsa_44_signature_generation() {
    ml_dsa_signature_generation::<MlDsa44>("ML-DSA-44").finish(&ML_DSA_SIGNATURE_GENERATION);
}

#[test]
fn ml_dsa_65_signature_generation() {
    ml_dsa_signature_generation::<MlDsa65>("ML-DSA-65").finish(&ML_DSA_SIGNATURE_GENERATION);
}

/// Signature verification, including every case the vectors expect to fail.
fn ml_dsa_signature_verification<P: MlDsaParams>(parameter_set: &str) -> Tallies {
    let set = VectorSet::load("ML-DSA-sigVer-FIPS204");
    let mut tallies = Tallies::new(format!("{parameter_set} | {}", set.name));
    for group in &set.groups {
        if !in_parameter_set(group, parameter_set, &ML_DSA_PARAMETER_SETS) {
            continue;
        }
        assert_eq!(text(group, "testType"), "AFT");
        let interface = DsaInterface::of(group);
        let tally = tallies.mode(interface.label());
        for test in list(group, "tests") {
            if interface == DsaInterface::ExternalPreHash {
                tally.skip(SKIP_PRE_HASH);
                continue;
            }
            let valid = flag(set.expected(test), "testPassed");
            let encoded = bytes(test, "pk");
            let pk = EncodedVerifyingKey::<P>::try_from(encoded.as_slice())
                .expect("public key has the parameter set's length");
            let key = VerifyingKey::<P>::decode(&pk);

            // A signature that does not decode (wrong length, malformed hint
            // or out-of-range z) is a rejection, as in FIPS 204 Algorithm 8.
            let accepted = Signature::<P>::try_from(bytes(test, "signature").as_slice()).is_ok_and(
                |signature| match interface {
                    DsaInterface::ExternalPure => key.verify_with_context(
                        &bytes(test, "message"),
                        &bytes(test, "context"),
                        &signature,
                    ),
                    DsaInterface::InternalMu => {
                        key.verify_mu(&fixed::<64>(test, "mu").into(), &signature)
                    }
                    DsaInterface::InternalMessage => {
                        key.verify_internal(&bytes(test, "message"), &signature)
                    }
                    DsaInterface::ExternalPreHash => unreachable!("skipped above"),
                },
            );

            tally.record(
                set.case_id(group, test),
                !valid,
                &[("accept/reject decision", accepted == valid)],
            );
        }
    }
    tallies
}

const fn dsa_verify_run(mode: &'static str) -> Expect {
    Expect {
        mode,
        cases: 15,
        run: 15,
        rejection_paths: 12,
        skipped: &[],
    }
}

const ML_DSA_SIGNATURE_VERIFICATION: [Expect; 4] = [
    dsa_verify_run("external, pure"),
    dsa_pre_hash_skipped("external, preHash"),
    dsa_verify_run("internal, externalMu"),
    dsa_verify_run("internal, message"),
];

#[test]
fn ml_dsa_44_signature_verification() {
    ml_dsa_signature_verification::<MlDsa44>("ML-DSA-44").finish(&ML_DSA_SIGNATURE_VERIFICATION);
}

#[test]
fn ml_dsa_65_signature_verification() {
    ml_dsa_signature_verification::<MlDsa65>("ML-DSA-65").finish(&ML_DSA_SIGNATURE_VERIFICATION);
}

// ---------------------------------------------------------------------------
// Ascon (SP 800-232)
// ---------------------------------------------------------------------------

/// Decodes a field whose bit length the vector states, for a case already
/// known to be byte-aligned.
fn aligned_bytes(test: &Value, key: &str, bit_length_key: &str) -> Vec<u8> {
    let decoded = bytes(test, key);
    assert_eq!(
        decoded.len() * 8,
        bits(test, bit_length_key),
        "{key} length"
    );
    decoded
}

/// Runs one byte-aligned Ascon-AEAD128 case with tag size `C::TagSize`.
/// Returns whether the case is expected to fail authentication and the
/// outcome of each check.
fn ascon_aead_case<C: KeyInit + Aead>(
    direction: &str,
    test: &Value,
    expected: &Value,
) -> (bool, Vec<(&'static str, bool)>) {
    let cipher = C::new_from_slice(&bytes(test, "key")).expect("Ascon-AEAD128 key is 16 bytes");
    let nonce =
        Nonce::<C>::try_from(bytes(test, "nonce").as_slice()).expect("Ascon nonce is 16 bytes");
    let aad = aligned_bytes(test, "ad", "adLen");
    match direction {
        "encrypt" => {
            let msg = aligned_bytes(test, "pt", "payloadLen");
            let mut ciphertext_and_tag = bytes(expected, "ct");
            ciphertext_and_tag.extend(bytes(expected, "tag"));
            let output = cipher.encrypt(
                &nonce,
                Payload {
                    msg: &msg,
                    aad: &aad,
                },
            );
            (
                false,
                vec![(
                    "ct || tag",
                    output.is_ok_and(|out| out == ciphertext_and_tag),
                )],
            )
        }
        "decrypt" => {
            let mut msg = aligned_bytes(test, "ct", "payloadLen");
            msg.extend(aligned_bytes(test, "tag", "tagLen"));
            let output = cipher.decrypt(
                &nonce,
                Payload {
                    msg: &msg,
                    aad: &aad,
                },
            );
            if flag(expected, "testPassed") {
                let plaintext = bytes(expected, "pt");
                (
                    false,
                    vec![("pt", output.is_ok_and(|out| out == plaintext))],
                )
            } else {
                (true, vec![("authentication failure", output.is_err())])
            }
        }
        other => panic!("unexpected AEAD direction {other}"),
    }
}

/// Ascon-AEAD128 encryption and decryption.
///
/// The ACVP sample set draws payload, associated-data and tag lengths in
/// bits and uses nonce masking in half of its groups, so almost all of it is
/// outside what the byte-oriented crate can express. In particular it holds
/// no runnable case with the full 128-bit tag, the only tag size GarudaNet
/// uses (`AsconAead128`): the single runnable case has a 120-bit tag and
/// runs through `TruncatedAsconAead128`, which shares the same core.
#[test]
fn ascon_aead128_encryption_and_decryption() {
    let set = VectorSet::load("Ascon-AEAD128-SP800-232");
    let mut tallies = Tallies::new(format!("Ascon-AEAD128 | {}", set.name));
    let mut full_tag_cases_run = 0;
    let mut truncated_tag_cases_run = 0;
    for group in &set.groups {
        assert_eq!(text(group, "testType"), "AFT");
        let direction = text(group, "direction");
        let nonce_masking = flag(group, "supportsNonceMasking");
        let tally = tallies.mode(direction);
        for test in list(group, "tests") {
            if nonce_masking {
                tally.skip(SKIP_NONCE_MASKING);
                continue;
            }
            assert!(test.get("secondKey").is_none(), "secondKey without masking");
            if bits(test, "payloadLen") % 8 != 0 || bits(test, "adLen") % 8 != 0 {
                tally.skip(SKIP_AEAD_INPUT_BITS);
                continue;
            }
            let tag_bits = bits(test, "tagLen");
            if tag_bits % 8 != 0 {
                tally.skip(SKIP_AEAD_TAG_BITS);
                continue;
            }

            let expected = set.expected(test);
            macro_rules! truncated {
                ($size:ty) => {
                    ascon_aead_case::<TruncatedAsconAead128<$size>>(direction, test, expected)
                };
            }
            let (rejection_path, checks) = match tag_bits / 8 {
                16 => ascon_aead_case::<AsconAead128>(direction, test, expected),
                15 => truncated!(U15),
                14 => truncated!(U14),
                13 => truncated!(U13),
                12 => truncated!(U12),
                11 => truncated!(U11),
                10 => truncated!(U10),
                9 => truncated!(U9),
                8 => truncated!(U8),
                7 => truncated!(U7),
                6 => truncated!(U6),
                5 => truncated!(U5),
                4 => truncated!(U4),
                other => panic!("SP 800-232 does not allow a {other}-byte tag"),
            };
            if tag_bits == 128 {
                full_tag_cases_run += 1;
            } else {
                truncated_tag_cases_run += 1;
            }
            tally.record(set.case_id(group, test), rejection_path, &checks);
        }
    }

    eprintln!(
        "acvp-kat | Ascon-AEAD128 | {} | cases run with the 128-bit tag (AsconAead128) \
         {full_tag_cases_run} | cases run with a truncated tag (TruncatedAsconAead128) \
         {truncated_tag_cases_run}",
        set.name
    );
    tallies.finish(&[
        Expect {
            mode: "encrypt",
            cases: 120,
            run: 0,
            rejection_paths: 0,
            skipped: &[
                (SKIP_NONCE_MASKING, 60),
                (SKIP_AEAD_INPUT_BITS, 57),
                (SKIP_AEAD_TAG_BITS, 3),
            ],
        },
        Expect {
            mode: "decrypt",
            cases: 120,
            run: 1,
            rejection_paths: 0,
            skipped: &[
                (SKIP_NONCE_MASKING, 60),
                (SKIP_AEAD_INPUT_BITS, 53),
                (SKIP_AEAD_TAG_BITS, 6),
            ],
        },
    ]);
    assert_eq!(full_tag_cases_run, 0, "cases run with the 128-bit tag");
    assert_eq!(truncated_tag_cases_run, 1, "cases run with a truncated tag");
}

/// Ascon-Hash256 on the byte-aligned messages of the ACVP sample set.
#[test]
fn ascon_hash256_digests() {
    let set = VectorSet::load("Ascon-Hash256-SP800-232");
    let mut tallies = Tallies::new(format!("Ascon-Hash256 | {}", set.name));
    for group in &set.groups {
        assert_eq!(text(group, "testType"), "AFT");
        let tally = tallies.mode("hash");
        for test in list(group, "tests") {
            if bits(test, "len") % 8 != 0 {
                tally.skip(SKIP_MESSAGE_BITS);
                continue;
            }
            let message = aligned_bytes(test, "msg", "len");
            let digest = AsconHash256::digest(&message);
            tally.record(
                set.case_id(group, test),
                false,
                &[("md", digest.as_slice() == bytes(set.expected(test), "md"))],
            );
        }
    }
    tallies.finish(&[Expect {
        mode: "hash",
        cases: 60,
        run: 12,
        rejection_paths: 0,
        skipped: &[(SKIP_MESSAGE_BITS, 48)],
    }]);
}

/// Ascon-XOF128 on the cases of the ACVP sample set whose message and output
/// lengths are both whole bytes.
#[test]
fn ascon_xof128_outputs() {
    let set = VectorSet::load("Ascon-XOF128-SP800-232");
    let mut tallies = Tallies::new(format!("Ascon-XOF128 | {}", set.name));
    for group in &set.groups {
        assert_eq!(text(group, "testType"), "AFT");
        let tally = tallies.mode("xof");
        for test in list(group, "tests") {
            if bits(test, "len") % 8 != 0 {
                tally.skip(SKIP_MESSAGE_BITS);
                continue;
            }
            let output_bits = bits(test, "outLen");
            if output_bits % 8 != 0 {
                tally.skip(SKIP_OUTPUT_BITS);
                continue;
            }
            let message = aligned_bytes(test, "msg", "len");
            let mut xof = AsconXof128::default();
            Update::update(&mut xof, &message);
            let mut output = vec![0u8; output_bits / 8];
            xof.finalize_xof().read(&mut output);
            tally.record(
                set.case_id(group, test),
                false,
                &[("md", output == bytes(set.expected(test), "md"))],
            );
        }
    }
    tallies.finish(&[Expect {
        mode: "xof",
        cases: 60,
        run: 3,
        rejection_paths: 0,
        skipped: &[(SKIP_MESSAGE_BITS, 47), (SKIP_OUTPUT_BITS, 10)],
    }]);
}
