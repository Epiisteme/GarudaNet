#!/usr/bin/env sh
# Reproduces backend/tests/vectors/acvp/ from one pinned commit of NIST's
# public ACVP-Server repository.
#
#   scripts/fetch-acvp-vectors.sh           download, verify, prune, write
#   scripts/fetch-acvp-vectors.sh --check   download, verify, prune, and compare
#                                           with the vendored files and with the
#                                           checksums recorded in
#                                           security/crypto-provenance.toml;
#                                           writes nothing
#
# Every upstream file is checked against the SHA-256 recorded below before it
# is used, so a changed upstream file stops the script instead of silently
# changing the vendored vectors. The only transformation applied is removing
# the test groups of parameter sets GarudaNet does not use (ML-KEM-768,
# ML-KEM-1024, ML-DSA-87). Test data inside the kept groups is not touched,
# and the Ascon files, which have no parameter sets to remove, are copied
# byte for byte. The license notice of the upstream repository is copied
# verbatim from its README into NIST-LICENSE.md next to the vectors.
set -eu

COMMIT="975de31eb83d87039ec88934fdc47d8c312b892d"
REPOSITORY="https://github.com/usnistgov/ACVP-Server"
RAW_ROOT="https://raw.githubusercontent.com/usnistgov/ACVP-Server/${COMMIT}"
RAW_BASE="${RAW_ROOT}/gen-val/json-files"
SETS="ML-KEM-keyGen-FIPS203
ML-KEM-encapDecap-FIPS203
ML-KEM-encapDecap-FIPS203-tr1
ML-DSA-keyGen-FIPS204
ML-DSA-sigGen-FIPS204
ML-DSA-sigVer-FIPS204
Ascon-AEAD128-SP800-232
Ascon-Hash256-SP800-232
Ascon-XOF128-SP800-232"

mode="write"
case "${1:-}" in
  "") ;;
  --check) mode="check" ;;
  *)
    echo "usage: $0 [--check]" >&2
    exit 2
    ;;
esac

cd "$(dirname "$0")/.."
OUT="${GARUDANET_ACVP_OUT:-backend/tests/vectors/acvp}"
PROVENANCE="security/crypto-provenance.toml"

for tool in curl python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "$tool is required to fetch the ACVP vectors" >&2
    exit 2
  }
done

work=$(mktemp -d "${TMPDIR:-/tmp}/garudanet-acvp.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/upstream"

for set in $SETS; do
  mkdir "$work/upstream/$set"
  for file in prompt.json expectedResults.json; do
    curl --fail --silent --show-error --location \
      "${RAW_BASE}/${set}/${file}" --output "$work/upstream/${set}/${file}"
  done
done
curl --fail --silent --show-error --location \
  "${RAW_ROOT}/README.md" --output "$work/upstream/README.md"

# -I keeps Python from importing anything from the working directory or the
# environment while it reads the downloaded files.
python3 -I - "$mode" "$work/upstream" "$OUT" "$REPOSITORY" "$COMMIT" "$PROVENANCE" <<'PY'
import hashlib
import json
import os
import sys

mode, upstream, out, repository, commit, provenance = sys.argv[1:7]

# Parameter sets GarudaNet uses. A set of None means the file has no
# parameter-set dimension and is vendored unchanged.
ML_KEM = {"ML-KEM-512"}
ML_DSA = {"ML-DSA-44", "ML-DSA-65"}

# (directory, kept parameter sets, SHA-256 of upstream prompt.json,
#  SHA-256 of upstream expectedResults.json) at the pinned commit.
SETS = [
    ("ML-KEM-keyGen-FIPS203", ML_KEM,
     "3f9ce34f6c836c77958bad2729e837c3b213f44ac36c3065976e7acca6389523",
     "a253d0ad91c95ebea5b409673defef0aa49d65d4ed72286399e2e798ddf073a4"),
    ("ML-KEM-encapDecap-FIPS203", ML_KEM,
     "998e22dfb12efb14ce9fdff911ca634b13612819a1806f25da69adba7e16db91",
     "9089ec6ff2424da9f2782b89b2f831a329a3e28d6e5e24b802b78ff36ac61cdf"),
    ("ML-KEM-encapDecap-FIPS203-tr1", ML_KEM,
     "a25430d886a8212a21ed0d4015eb91aa30d555588465d47da04ffb45236d27fd",
     "aa846067d30bebcfe4e839b076b1df5cdeb14332912b3e02dfe8d00c614098b4"),
    ("ML-DSA-keyGen-FIPS204", ML_DSA,
     "43e81ad820e495dbcad086fe27c1008393a8c32100bbbff77c558c3f06dcefef",
     "361f47ca19d592adcc66ff2cb591686ad785fea157b295648738bed6921a68df"),
    ("ML-DSA-sigGen-FIPS204", ML_DSA,
     "447749d72817b211160d243311ce32302f3023e59c355b0f70be2bd3e9e7830d",
     "228d011bbe274aeb93e22eea1e0d57b78f43795cf6a64fb5ef1e626485a0bedb"),
    ("ML-DSA-sigVer-FIPS204", ML_DSA,
     "e2cba4589389756fa0bea1a7e6837138bf0a81f9d14234c9ee8f6d33caa1654e",
     "e1d84ef1b2f35196278ab0b0ed6a46ec62cc03d2dfa92c564199e1999bfb8ea6"),
    ("Ascon-AEAD128-SP800-232", None,
     "717d20c79abdb55cf3afafac6322172eb4e2b8288148d6b8c0b5ca73b75dd357",
     "413d9e1524cdb1f3de5ecdd2592474eb2026904c5d1ef6099355f944cfb33235"),
    ("Ascon-Hash256-SP800-232", None,
     "d11192134479158cc83a51fed197153e15bee0f966e050084fdbe24fd3292948",
     "3bbfd9148c81d1ae0d3679acc6220b4918d43ec640bc3a8bd7f9eff9e703953c"),
    ("Ascon-XOF128-SP800-232", None,
     "ab2116b94644fff8e5761aeedd6c0f3f97b256205f6d2e1b3fae7e2cf670f6fd",
     "9ed716929708339c9f0f0ef086243a63ff570d4e4c26a1d1bc0996818c7724bc"),
]

# Keys of [test_vectors] in security/crypto-provenance.toml and the vendored
# directories each one covers. The value recorded for a key is the pinned
# commit plus the SHA-256 of the concatenation of the vendored files of those
# directories, in this order, prompt.json before expectedResults.json.
# ML-DSA-44 and ML-DSA-65 cases live in the same files, so their keys share
# one value. The ascon-hash key covers both functions of that crate.
ML_DSA_DIRECTORIES = ["ML-DSA-keyGen-FIPS204", "ML-DSA-sigGen-FIPS204", "ML-DSA-sigVer-FIPS204"]
PROVENANCE_KEYS = [
    ("acvp_ml_kem_512_vectors",
     ["ML-KEM-keyGen-FIPS203", "ML-KEM-encapDecap-FIPS203", "ML-KEM-encapDecap-FIPS203-tr1"]),
    ("acvp_ml_dsa_44_vectors", ML_DSA_DIRECTORIES),
    ("acvp_ml_dsa_65_vectors", ML_DSA_DIRECTORIES),
    ("acvp_ascon_aead_vectors", ["Ascon-AEAD128-SP800-232"]),
    ("acvp_ascon_hash_vectors", ["Ascon-Hash256-SP800-232", "Ascon-XOF128-SP800-232"]),
]


# SHA-256 of the upstream README.md, whose `License` section is the notice
# NIST asks redistributors to keep intact.
README_SHA256 = "d5a569884ee83bd1c4737042d0a2cc7d68c6950690f75a73ef14f505a9aa3555"
LICENSE_FILE = "NIST-LICENSE.md"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def serialise(document):
    # The upstream files are exactly json.dumps(..., indent=2) with no final
    # newline; `prune` asserts that, so a pruned file differs from upstream
    # only by the removed groups.
    return json.dumps(document, indent=2).encode("ascii")


def case_count(document):
    return sum(len(group["tests"]) for group in document["testGroups"])


def prune(name, original, kept_group_ids):
    document = json.loads(original)
    if serialise(document) != original:
        sys.exit(f"{name}: upstream formatting changed; refusing to re-serialise")
    if kept_group_ids is None:
        return original, document, document
    kept = dict(document)
    kept["testGroups"] = [g for g in document["testGroups"] if g["tgId"] in kept_group_ids]
    return serialise(kept), document, kept


def emit(relative_path, data):
    """Writes one vendored file, or compares it in check mode."""
    global failed
    target = os.path.join(out, relative_path)
    if mode == "check":
        try:
            with open(target, "rb") as handle:
                current = handle.read()
        except FileNotFoundError:
            current = None
        if current != data:
            print(f"MISMATCH {target}", file=sys.stderr)
            failed = True
    else:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as handle:
            handle.write(data)


def license_notice():
    with open(os.path.join(upstream, "README.md"), "rb") as handle:
        readme = handle.read()
    actual = sha256(readme)
    print(f"upstream sha256 {actual}  README.md")
    if actual != README_SHA256:
        sys.exit(f"README.md: checksum mismatch, pinned {README_SHA256}, got {actual}")
    lines = readme.decode("utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "## License")
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("## "))
    notice = "\n".join(lines[start + 1:end]).strip()
    header = (
        "# License notice of the vendored NIST ACVP vectors\n\n"
        f"The text below the rule is the `License` section of `README.md` in\n"
        f"{repository} at commit\n`{commit}`, copied verbatim by\n"
        "`scripts/fetch-acvp-vectors.sh`. It applies to the JSON files in this\n"
        "directory, which originate from that repository. `MANIFEST.md` states what\n"
        "was changed and when.\n\n---\n\n"
    )
    return (header + notice + "\n").encode("utf-8")


failed = False
vendored = {}
print(f"repository {repository}")
print(f"commit     {commit}")
notice = license_notice()
print(f"vendored sha256 {sha256(notice)}  {LICENSE_FILE}  bytes {len(notice)}")
emit(LICENSE_FILE, notice)
for directory, parameter_sets, prompt_sha, expected_sha in SETS:
    originals = {}
    for file, pinned in (("prompt.json", prompt_sha), ("expectedResults.json", expected_sha)):
        with open(os.path.join(upstream, directory, file), "rb") as handle:
            originals[file] = handle.read()
        actual = sha256(originals[file])
        print(f"upstream sha256 {actual}  gen-val/json-files/{directory}/{file}")
        if actual != pinned:
            sys.exit(f"{directory}/{file}: checksum mismatch, pinned {pinned}, got {actual}")

    # Only prompt.json names the parameter set of a group; expectedResults.json
    # is pruned to the same group identifiers.
    kept_group_ids = None
    if parameter_sets is not None:
        prompt = json.loads(originals["prompt.json"])
        kept_group_ids = {
            g["tgId"] for g in prompt["testGroups"] if g["parameterSet"] in parameter_sets
        }

    for file in ("prompt.json", "expectedResults.json"):
        name = f"{directory}/{file}"
        data, before, after = prune(name, originals[file], kept_group_ids)
        vendored[(directory, file)] = data
        print(
            f"vendored sha256 {sha256(data)}  {name}  "
            f"groups {len(after['testGroups'])}/{len(before['testGroups'])}  "
            f"cases {case_count(after)}/{case_count(before)}  bytes {len(data)}"
        )
        emit(os.path.join(directory, file), data)

try:
    with open(provenance, encoding="utf-8") as handle:
        provenance_lines = [line.split("#")[0].strip() for line in handle]
except FileNotFoundError:
    provenance_lines = []
for key, directories in PROVENANCE_KEYS:
    digest = hashlib.sha256()
    for directory in directories:
        for file in ("prompt.json", "expectedResults.json"):
            digest.update(vendored[(directory, file)])
    entry = f'{key} = "usnistgov/ACVP-Server@{commit} sha256:{digest.hexdigest()}"'
    print(f"provenance {entry}")
    if mode == "check" and entry not in provenance_lines:
        print(f"MISMATCH {provenance}: {key}", file=sys.stderr)
        failed = True

if failed:
    sys.exit("vendored ACVP vectors or recorded checksums differ from the pinned upstream files")
print("vendored files match the pinned upstream commit" if mode == "check" else f"wrote {out}")
PY
