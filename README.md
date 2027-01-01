# pq-scitt

A small Python library and command line for **checking evidence logs offline** and exporting them as IETF SCITT
Transparent Statements, with post-quantum options (ML-DSA signatures, SLH-DSA anchors); it also verifies the SCITT
statements and receipts of others:

- `pq_scitt.strict_json`: a strict JSON reader. Duplicate member names, NaN/Infinity, numbers that overflow to
  infinity, a BOM, lone surrogates, invalid UTF-8 and nesting deeper than 128 are refused with a named reason.
- `pq_scitt.ledger.verify` (`pq-scitt verify-ledger`): verifies a hash-chained JSONL ledger (`self_hash` = SHA-256 or
  SHA3-256 of the canonical JSON of the entry, `prev_hash` = the previous `self_hash`) and prints a JSON receipt.
  The entry schema is open: other keys are hashed, not refused (`verify-ledger-standalone` refuses them); the five
  fields `idx`, `ts`, `data`, `prev_hash`, `self_hash` must all be there (`missing_field:<keys>`), `ts` a JSON string
  and `data` a JSON object (`bad_type:<keys>`), since 0.2.0 in both verifiers. Ledgers
  in which no entry carries `idx` are checked by a generic hash recompute, or by linkage only (verdict `LINKED`, not `PASS`).
  Optional out-of-band anchors: expected entry count, expected tip, HMAC of the tip, signed checkpoint. The HMAC key
  is read from an environment variable (`--hmac-key-env VAR`) or a file (`--hmac-key-file FILE`); `--hmac-key KEY`, on
  the command line where other users of the machine can read it, is deprecated since 0.1.2.
- `pq_scitt.ledger.standalone` (`pq-scitt verify-ledger-standalone`): a ledger verifier that needs only the Python
  standard library (from cryptovalid-opencore, same author).
- `pq_scitt.scitt.export`, `pq_scitt.scitt.verify`, `pq_scitt.scitt.cbor` (`pq-scitt export`, `pq-scitt verify`):
  export such a ledger as IETF SCITT Transparent Statements (COSE_Sign1, RFC 9943) with RFC 9162 Merkle inclusion
  proofs in the receipts (RFC 9942), and verify an export with a closed verifier. Algorithms: Ed25519 (-19, RFC 9864),
  EdDSA (-8, interop mode; marked Deprecated in the IANA COSE Algorithms registry by RFC 9864), ML-DSA-65 (-49, RFC 9964); since 0.4.0 the composite ML-DSA-65 + ECDSA P-384 of RFC 10073 under the private-use
  number -65556 (`docs/COMPOSITE.md`); since 0.6.0 ML-DSA-44 (-48), ML-DSA-87 (-50) and ECDSA P-384 (-51), and the check of
  two exports of one ledger, one classical and one ML-DSA, as a pair (`--twin`, `docs/PAIR.md`). Profile 2 adds a signed issue time, key validity windows,
  revoked key ids, per-entry salted commitments and RFC 9162 consistency proofs between two exports.
- `pq_scitt.scitt.foreign` (`pq-scitt verify-statement`, since 0.6.0): verifies a Transparent Statement that another
  implementation made: its receipts (RFC 9942 with RFC9162_SHA256, and those of the CCF ledger,
  draft-ietf-scitt-receipts-ccf-profile-08), the signature of the issuer under a did:x509 or a key you give, the hash
  envelope of RFC 9995. Since 0.7.0 it reads the CCF ledger's receipts of consistency too: they relate a later root
  to older ones, which say something only when you compare them with a root you already hold, and never that the
  statement is in the log. Offline, JSON answer; what was not checked is in the answer.
  Rules, limits and what was measured:
  `docs/FOREIGN.md`.
- `pq_scitt.scitt.timestamp` (`pq-scitt timestamp request | attach`, since 0.3.0): an RFC 3161 time-stamp token on an
  export (RFC 9921, "COSE, then timestamp"), so that the time of the signatures rests on a third party and not only on
  the signer; `renew-request | renew-attach` (since 0.4.0) add later tokens over the data and the earlier tokens
  (`renewal.json`, format `omega-renewal/1` of omega-nucleo-comune, after RFC 4998 §5.2), so that the time still holds
  when the algorithms of the first token are disallowed. Every key of the path of a token, the anchor's included, must
  be admitted on the day of the check, or for a renewed link on the day of the next link, by rule 6 of
  omega-nucleo-comune 0.11.2 (RSA of 2048 to 2999 bits only up to 2028-12-31), and since 0.5.0 the anchor is held to the rules of the other issuers (validity, extensions, path length). The package contacts no time-stamping authority. Rules and limits: [docs/TIMESTAMP.md](https://github.com/robertolocatelli81-dev/pq-scitt/blob/main/docs/TIMESTAMP.md).
- `pq_scitt.ed25519_keys`, `pq_scitt.ed25519_order`: refuse Ed25519 public keys and signature R values of small
  order, keys outside the prime-order subgroup and non-canonical encodings (RFC 8032 §5.1.3), before the signature
  equation is checked.
- `pq_scitt.anchors.slh_dsa` (`pq-scitt anchor-selftest`): long-term anchors of a hash with SLH-DSA (FIPS 205, pure
  mode, empty context). `pq_scitt.anchors.keytool` (`pq-scitt anchor gen | verify | backfill`, since 0.2.0): makes the
  anchor key pair (the secret readable by its owner only: mode 0600 in a folder 0700, on Windows an access list with
  this user alone), checks every anchor of a rotated ledger against the SHA3-256 recomputed from each segment's bytes
  with a pinned key, and anchors the segments that have none (additive, under the ledger writers' lock).
- `pq_scitt.kms` (`pq-scitt kms`): signing backends where the private key stays in a PKCS#11 HSM, AWS KMS, HashiCorp
  Vault Transit or a NetHSM; backend URIs have a closed form (an unknown or repeated key is an error). A backend URL
  carries no user information and is `https://` (plain `http://` only to a loopback host); credentials come from the
  environment, and no error repeats a URL, a key or a PIN (`tests/test_secrets.py`). The PKCS#11
  calls run in a child process: at the time limit of the URI (`timeout=`, default 60 s) it is killed, on Linux,
  macOS and Windows. On Windows the DLLs a PKCS#11 module depends on must sit in the module's folder or in a folder
  listed in `PQ_PKCS11_DLL_DIRS` (Python does not search `PATH` for them).

Comments, docstrings and messages are in English. Some **stable identifiers are Italian words** and stay as they are (the ones added since 0.6.0 are English),
because they are part of the API or of the formats: reason codes (for example `kid_ignoto` = unknown kid,
`firma_receipt_non_valida` = invalid receipt signature, `catena_riga_non_valida` = invalid chain row), command-line
options and values (`--nome` name, `--effimere` ephemeral keys, `--revocata` revoked kid, `--payload chiaro|riservato`
clear|reserved), JSON keys of the manifest and of the policy (`chiavi_pubbliche_da_confrontare_fuori_banda` = public
keys to compare out of band, `valida_dal`/`valida_fino` = valid from/until), the policy rule text signed into leaf 0,
the `non verificato:` (not verified) marker in `sig_verified` and the `key_source` values of `pq-scitt verify-ledger`.
Format identifiers keep their names (`omega-scitt/1`, `omega-scitt/2`, `application/vnd.omega.*`,
`omega-slhdsa-anchor-v2`): changing any of these would change the format or break callers.

## Status

- **Releases**: 0.1.0, a GitHub release (12 November 2026: wheel, sdist, SHA256SUMS), not on PyPI, extracted on
  2026-11-08 from a larger private code base by the same author; 0.1.1 and 0.1.2 fix the defects listed in `CHANGELOG.md`;
  0.3.0 adds the time-stamp of an export; 0.3.1 (dated 2026-12-12) was never released, its changes come out with 0.4.0
  (dated 2026-12-21, released when the tag `v0.4.0` has its GitHub release): the composite signature and the renewal
  of the time-stamp; 0.5.0 (released when the tag `v0.5.0` has its GitHub release) changes which certification paths
  of a time-stamp token are accepted, refuses a signed checkpoint under an Ed25519 key of small order and closes the
  command lines (an option given twice, without a value or by a prefix is exit 2); 0.6.0 (released when the tag `v0.6.0`
  has its GitHub release) reads the statements and receipts of others, adds three signature algorithms and the pair, and
  refuses a time-stamp token that names a certificate outside its certification path, which 0.3.0, 0.4.0 and 0.5.0
  accepted (`CHANGELOG.md`); 0.7.0 (released when the tag `v0.7.0` has its GitHub release) reads the receipts of
  consistency of the CCF ledger; 0.7.1 (released when the tag `v0.7.1` has its GitHub release) does not repeat a private
  key typed on the command line by mistake.
- **One maintainer** (Roberto Locatelli). No independent review outside the author's own process yet.
- **Tests** of version 0.1.0, measured on 2026-11-08 on Linux x86-64 in clean virtual environments, against the **installed wheel**
  (dependencies from `requirements/ci.txt`): Python 3.10.22, 3.11.2, 3.12.15, 3.13.15 and 3.14.8, each 243 unittest
  tests run, 0 failed, 1 skipped, plus `test_verify_ledger.py` 3/3. Same result on 3.12 from the unpacked sdist.
  The skip: one SLH-DSA test needs `liboqs-python`. SoftHSM2, `pkcs11-tool` and podman with the Vault image were
  installed, so the 21 real-backend tests in `tests/test_kms_reali.py` ran; without them those 21 skip (measured on
  3.12: 243 run, 0 failed, 22 skipped). On the public CI (GitHub Actions `ubuntu-24.04`, no SoftHSM2 or podman) the
  result is 243 run, 0 failed, 22 skipped on Python 3.10 to 3.14 (the two CI runs on `main` of 8 November 2026,
  commits 4bf24e9 and 9692a74). The tests of the `chain` event format use
  events produced by the original implementation of that format, frozen in `tests/data/chain_events.json`.
- **Tests of version 0.1.1**: CI run 45369158453 (24 November 2026, commit 61ab771, 14 jobs; numbers read from each
  job's log): `ubuntu-24.04` with Python 3.10.22, 3.11.18, 3.12.16, 3.13.18 and 3.14.10, `macos-15` (arm64) and
  `windows-2025` with 3.13.17, each with and without `slh-dsa`: 266 unittest tests run, 0 failed in every job, plus
  `test_verify_ledger.py` 3/3. Skipped: 1 with `slh-dsa` (a test that needs `liboqs-python`), 12 without it (11 more
  tests need `slh-dsa`); on Windows 1 more, `test_descrittore_zero_chiuso_dopo_rifiuto` (no equivalent: no FIFO inside a
  folder, and a directory cannot be opened as a file). The real backends ran in every job (`PQ_REQUIRE_KMS=1`: a
  missing service fails it): SoftHSM2 through OpenSC's `pkcs11-tool` and a Transit server, the official OpenBao 2.7.4
  binary (MPL-2.0; HashiCorp Vault is BUSL-1.1 since 1.15). Versions: Ubuntu packages SoftHSM2 2.6.1-2.2ubuntu3 and
  OpenSC 0.25.0~rc1-1ubuntu0.2 (pinned); Homebrew SoftHSM2 2.7.0 and OpenSC 0.27.1 (Homebrew installs the current
  formula, no version pin; the job prints it); on Windows SoftHSM2 2.7.0 built from the commit of its tag, 13e6e86b, and the OpenSC
  0.27.1 MSI (sha256 checked); OpenBao by sha256 from its GPG-signed checksums. On Windows the tests use the system's
  own means: named pipes instead of FIFOs, the NUL device, ACLs instead of file modes, Git Bash's `sh`.
- **Conformance measurements** that can be repeated from this repository (run from `tests/`, package installed):

| What | Measured on 2026-11-08 | Command |
|---|---|---|
| SLH-DSA (FIPS 205) against NIST ACVP: 2 SLH-DSA-SHA2-128f sigGen vectors from usnistgov/ACVP-Server (1 external/pure, 1 internal), see `NOTICE` | pure: the anchor signature is byte-identical to the vector and verifies, the Bare interface refuses it; internal: verifies only as a legacy v1 anchor | `python -m unittest test_anchor_slhdsa_fips205` (needs `slh-dsa`) |
| Ed25519 against Wycheproof `ed25519_test.json` (210 cases) | 117/117 valid accepted, 64/64 invalid refused, 29/29 «acceptable» (small- or mixed-order keys) refused by the key check; the `cryptography` library alone accepts those 29 | `python -m unittest test_wycheproof_ed25519` |
| RFC 9162 Merkle tree roots for 1 to 8 leaves, transparency-dev/merkle vectors | equal | `python -m unittest test_scitt.TestRoundTrip.test_vettori_rfc6962` |
| Certification paths of a time-stamp token against x509-limbo, 9810 cases (2026-12-24; the 42 MB suite is not in the repository, the CI job `limbo` downloads it) | 28 cases use inputs this verifier does not have (CRL, a depth asked by the caller); 8838 of the other 9782 answered as x509-limbo expects; the other 944 are listed by kind, with the reason, in `tests/test_limbo.py` | `PQ_LIMBO=limbo.json python -m unittest test_limbo` |
| Statements of others (2026-12-29): microsoft/scitt-ccf-ledger, 2 good and 5 altered; scitt-cose v1, 2 good and 3 bad | the 4 good PASS, the 8 others refused | `python -m unittest test_foreign` |
| Receipts of consistency of the CCF profile (2026-12-31; the CI job `foreign` fetches the files): the working group's 39 proofs and 4 receipts; the 12 cases of veritaschain/vcp-spec #60 | the 15 valid proofs give both expected roots, the 24 invalid ones do not or are refused, the 4 invalid receipts are refused; #60: equal on `digest` in 11 cases and on `signature_math` in 10, the others are not reached and the other fields not decided (`docs/FOREIGN.md`) | `PQ_CCF_SAMPLES=DIR PQ_VCP_RECEIPTS=DIR python -m unittest test_foreign` |
| did:x509 test vectors of microsoft/did-x509, 227 cases (2026-12-29; the CI job `foreign` downloads them) | the 120 invalid refused; of the 107 valid 102 accepted and 5 refused: 2 with an extension this verifier does not apply (`x5chain_not_supported`), 2 where the DID is a DID URL, 1 whose leaf may not sign (`docs/FOREIGN.md`) | `PQ_DIDX509=test-vectors.json python -m unittest test_foreign` |
| AWS SigV4 signing key, AWS's published test vector | equal | `python -m unittest test_kms_http` |

  Only two ACVP vectors and one parameter set are in the repository: this is a check of the signing interface, not
  a validation of the SLH-DSA implementation (that comes from the `slh-dsa` or `liboqs` package). ML-DSA-65 signing and
  verification come from `cryptography`; this repository does not test them against ACVP vectors.

## Install

Python 3.10 or newer:

```sh
pip install pq-scitt
```

or, from a clone, with the versions the tests run on:

```sh
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements/ci.txt   # pinned, hash-checked dependencies
pip install --no-deps .
```

The only required dependency is `cryptography>=50.0.1`; on Windows on Arm wheels start at 51.0.0. On macOS on Intel
`cryptography` has no wheel since 49.0.0, so pip builds it from source, with Rust (1.83 or newer for 50.0.2, 1.85 or
newer for 51.0.1, the newest on 2026-12-10) and OpenSSL, which must be 3.5 or newer for ML-DSA. Take Rust from
[rustup](https://rustup.rs), not from Homebrew: Homebrew has no Intel bottles any more and would compile LLVM first.

```sh
brew install openssl@3
export OPENSSL_DIR="$(brew --prefix openssl@3)"
```

The minimum is not lowered there: 48.0.1, the last version with a wheel for it, has three published advisories
(CVE-2026-69247, CVE-2026-69248, CVE-2026-69249, read on PyPI on 2026-12-10).
SLH-DSA anchors need the optional `slh-dsa` package (`pip install 'pq-scitt[slh]'`, LGPL-3.0-or-later) or `liboqs-python`.
Key files and the salts file of profile 2 `riservato` must be private to the running user: on POSIX owned by the user
with no group or other permission bits, and on macOS (0.5.0) no access-list entry; on Windows owned by the user (or by the token's default owner, Administrators
for an elevated user) with access-allowed DACL entries only for the user, that owner, SYSTEM, Administrators and
OWNER RIGHTS; an entry of another type, except access-denied, is refused (`pq_scitt.filepriv`). On Windows
the salts file is created new (an existing path or link is refused, never followed) with a protected DACL for the
user only. The salts file and the anchor secret are read back when made and refused, with nothing left, where they are
not private (a volume that does not keep the mode; 0.5.0). Any other system refuses both.

## Example (5 commands)

`examples/ledger.jsonl` is a 3-entry ledger (`self_hash` = SHA-256 of the canonical JSON of the entry without
`self_hash`, `prev_hash` = the previous `self_hash`). From the root of a clone, with the package installed, this block
verifies the ledger, exports it as SCITT Transparent Statements with throw-away keys and verifies the export. It is
POSIX `sh` (no bash needed). `tests/test_readme_example.py` runs exactly this block with `sh`, and checks that
`examples/ledger.jsonl` is the ledger its own generator produces.

<!-- esempio:inizio -->
```sh
pq-scitt verify-ledger examples/ledger.jsonl
pq-scitt export examples/ledger.jsonl export --nome demo --payload chiaro --effimere
TS=$(sed 's/.*"ts":\[-19,"\([0-9a-f]*\)".*/\1/' export/manifest.json)
POL=$(sed 's/.*"politica":\[-19,"\([0-9a-f]*\)".*/\1/' export/manifest.json)
pq-scitt verify export --alg -19 --ts-pub "$TS" --politica-pub "$POL"
```
<!-- esempio:fine -->

Expected: a JSON receipt with `"verdict": "PASS"`, then `exported 4 Transparent Statements, root …` (3 entries plus
the registration policy as leaf 0) and `OK 4 leaves, root …`. The two `sed` lines read the transparency-service and
policy public keys from `export/manifest.json` (field `chiavi_pubbliche_da_confrontare_fuori_banda`).

In this example the public keys are read from the export itself, which proves nothing about who signed it. In real use
the verifier must get the transparency-service and policy keys **out of band** (the manifest field name says so).

## A time from a third party

```sh
pq-scitt timestamp request export request.tsq
curl -H 'Content-Type: application/timestamp-query' --data-binary @request.tsq -o reply.tsr "$TSA_URL"
pq-scitt timestamp attach export reply.tsr stamped --tsa-ca tsa-root.pem --alg -19 --ts-pub "$TS" --politica-pub "$POL"
pq-scitt verify stamped --tsa-ca tsa-root.pem --alg -19 --ts-pub "$TS" --politica-pub "$POL"
```

The second command is the only one that uses the network, and the TSA receives only a hash. The last one names the
time: `…, signatures existed at 2026-…Z (accuracy …; TSA …)`. Measured on 2026-12-10 with an export of
`examples/ledger.jsonl`: the replies of the public TSAs of DigiCert, Sectigo and GlobalSign pass here and with
`openssl ts -verify` (OpenSSL 3.0.22). The test suite compares the two verifiers on tokens made on the spot, good and
altered, with no network.

With a token, a key revoked today does not void what it signed before: `--revocata KID@2026-12-01T00:00:00Z` accepts an
export stamped before that second and refuses one stamped later, whatever time its signer wrote in it.

## A statement made by others

```sh
curl -o keys.cbor "https://$LEDGER/.well-known/scitt-keys"      # the keys of the log: check where they come from
pq-scitt verify-statement statement.cose --ts-keys keys.cbor --issuer "$DID"
```

`$DID` is the did:x509 you expect as issuer; `--issuer-keys FILE` takes its keys instead, and `--receipt-only` leaves the
issuer out and says so in the verdict. On 2026-12-29 a statement registered in Microsoft's ledger `esrp-cts-cp.confidential-ledger.azure.com`, taken from the tests of
microsoft/scitt-ccf-ledger, gives `PASS` with the keys kept beside it.

## Two signatures, two registered algorithms

```sh
pq-scitt export ledger.jsonl a --nome demo --payload chiaro --effimere --alg -51
pq-scitt export ledger.jsonl b --nome demo --payload chiaro --effimere --alg -50
pq-scitt verify a --alg -51 --ts-pub "$TS_A" --politica-pub "$POL_A" \
    --twin b --twin-alg -50 --twin-ts-pub "$TS_B" --twin-policy-pub "$POL_B"
```

Both exports must verify and hold the same lines. An export does not say that it has a twin: ask for the pair
(`docs/PAIR.md`, rule 4).

## A private key on the command line

No command takes a private key as an argument: a key goes in a file, a key service (`--backend`) or an environment variable. Since 0.7.1
an argument with the form of a private key where no public value goes ends the command with exit 2, before anything is read or
written, and is not repeated: a PEM, 43 or more hexadecimal or base64 digits (also in groups or lines), 31 or more bytes
one by one, a secret seed of Stellar. For a file whose name has that form write `./` before it.

- The one secret taken as an argument is `--hmac-key KEY` (deprecated since 0.1.2, readable by other users of the machine). It is not
  repeated.
- Not recognised: a secret shorter than 43 characters, such as a password; a key that is the whole name of a file in a folder that is
  there (`FOLDER/KEY`); a hexadecimal key after a `/`, whether the folder is there or not, or with an extension (`KEY.pem`); a key in
  base32 or bech32 (but for the seed of Stellar); a key typed as the value of an option for a public key, a digest, a key id or a name.
  So a hexadecimal seed given to `--nome`, `--iss` or `--iss-ts` is published in the export (`export` warns on stderr: do not publish it, and replace
  the key), and one given to `--expect-tip` is in the receipt: they have the form of what goes there.
- The shell, its history and the process list have seen the key all the same: a key typed there is to be replaced.

## What it does not do

- It is not a transparency log service: no server, no API for third-party submissions, no witnesses, no gossip. The
  export is a folder of files produced by whoever holds the ledger.
- A bare hash chain is tamper-evident only against partial edits. Whoever holds the file can rewrite an entry and
  re-chain everything after it, or cut the tail; only out-of-band anchors (expected count, tip, HMAC, signed
  checkpoints, an independent log) detect that.
- Consistency between two exports is checked only if you keep the older export and run the consistency check. Two
  different extensions of the same export both pass that check against it (measured: 5 rows extended to 8 and to 9
  with different new rows, two different roots, both OK); only comparing the two extensions with each other shows the
  fork.
- The issue time `iat` of profile 2 is stated by the signer: whoever holds a key can date a signature anywhere inside
  that key's validity window (measured: an export dated 200 days back inside a 360-day window verifies). A time-stamp
  token (0.3.0) proves that the signatures existed at its time, not when they were made, and its own signature is RSA or
  ECDSA, not post-quantum. A renewal (0.4.0) keeps that time only if a new token is added before the algorithms of the
  last one are disallowed (NIST IR 8547: after 2035 for RSA and ECDSA); its tokens are RSA or ECDSA too, no TSA with a
  post-quantum signature was used in the tests.
- Revoked key ids written in a policy cover only the export that carries that policy, and the exporter refuses to sign
  with a key its own policy revokes. For exports already handed out, a revocation works only when the verifier is given
  the key id: `pq-scitt verify … --revocata KID[@TIME]` (then `chiave_revocata`).
- Payload `riservato`: in profile 2 each row becomes a commitment SHA-256(domain ‖ 32-byte salt ‖ row) and the salts
  stay with the exporter, outside the export. The confidentiality rests entirely on the salts staying secret: with the
  salt, a guessed row is confirmed. The number of rows and the `iat` values stay visible. In profile 1, `riservato`
  publishes `idx`, `prev_hash` and `self_hash`, so a guessed row of a predictable ledger is confirmed by its hash.
- It does not certify anything about the content of the entries, only their integrity and who signed the export.
- `pq_scitt/ed25519_order.py` is not constant time. That is not needed: its only inputs are public keys and signatures
  being verified (it is called by `pq_scitt.ed25519_keys`, used only to verify: by `pq-scitt verify`, by `pq-scitt verify-ledger --checkpoint` since 0.5.0, and by
  `pq-scitt export --estendi`, which first verifies the previous export); signing goes through `cryptography` or a
  KMS/HSM backend and never passes a private key or another secret to it.
- Not tested in this repository: AWS KMS and NetHSM against real services (the AWS SigV4 signing key is checked against
  AWS's published test vector); YubiHSM hardware. `tests/test_kms_reali.py` runs SoftHSM2 (through OpenSC's
  `pkcs11-tool`) and a Transit dev server: the OpenBao binary (MPL-2.0, API of Vault Transit; `PQ_BAO_BIN`, or `bao`
  on PATH), or else an image in podman or docker (`PQ_VAULT_IMAGE` can name a Vault image); where they are missing it
  skips, unless `PQ_REQUIRE_KMS` names them.
- Interoperability: `tests/test_scitt_cose.py` reads the exports of `examples/ledger.jsonl` with the independent Python
  library [`scitt-cose`](https://github.com/action-state-group/scitt-cose) 0.6.0 (action-state-group, Apache-2.0), for
  Ed25519 (`-19`), EdDSA (`-8`) and ML-DSA-65 (`-49`), both payload modes and both profile versions: 48 of 48 statement
  signatures and 48 of 48 receipts verified, each at its position under the root and size of `manifest.json`. A wrong key,
  a leaf with one byte appended, a receipt with one bit flipped and a tree size off by one are refused. That library
  checks COSE signatures and RFC 9162 inclusion, not the rules of this profile (policy, key validity, revocation).
- Signed chain tips in `verify-ledger-standalone` need `cryptovalid_tip` from cryptovalid-opencore, which is not
  included: with `--tip` and `--trusted-pubkey` the verdict is FAIL (`tip_unreadable`); with `--tip` alone the tip is
  not checked (`tip_untrusted`) and the verdict is the bare chain's, as in the original verifier. Since 0.5.0
  `--trusted-pubkey` and `--tip-not-before` without a tip are FAIL (`tip_missing`), and `--expect-ledger-id` is compared
  with the `self_hash` of entry 0 with or without a tip.

## Tests

The tests import the **installed** package (the code is under `src/`, so the repository root does not shadow it):

```sh
pip install --require-hashes -r requirements/ci.txt && pip install --no-deps .
cd tests
python -m unittest test_verify_ledger_full test_scitt test_anchor_slhdsa_fips205 test_kms_reali test_kms_http \
    test_wycheproof_ed25519 test_cli test_readme_example test_strict_json test_secrets test_missing_core_field \
    test_anchor_keytool test_check_tree_newline test_timestamp test_scitt_cose test_composite \
    test_command_line test_foreign test_pair
python test_verify_ledger.py
cd .. && python check_tree.py   # the repository holds only the files listed in FILE_LIST.tsv
python check_tree.py --update    # after changing or adding files: rewrites FILE_LIST.tsv, then runs the checks
```

## How it relates to other projects

These projects run transparency logs or ledgers as services. This library does not; it can sit next to them.

| Project | What it is (from its own repository) | Relation |
|---|---|---|
| [Sigstore Rekor v2 (rekor-tiles)](https://github.com/sigstore/rekor-tiles) | "Sigstore's signature transparency log", redesigned on a tile-backed transparency log | Rekor is a public log you submit signatures to. This library checks your own ledger and exports it; it does not submit to Rekor. |
| [Tessera](https://github.com/transparency-dev/tessera) | "Go library for building tile-based transparency logs" ([C2SP tlog-tiles](https://c2sp.org/tlog-tiles)) | Tessera builds and serves logs. The Merkle tree hash here is the RFC 9162 one, which tlog-tiles takes from RFC 6962 (the tests check the roots for 1 to 8 leaves against transparency-dev/merkle vectors); this library does not read or write the tlog-tiles format. |
| [CCF](https://github.com/microsoft/CCF) and [scitt-ccf-ledger](https://github.com/microsoft/scitt-ccf-ledger) | "framework for building … secure, highly available … applications"; a SCITT ledger application on CCF that "targets AMD SEV-SNP" | scitt-ccf-ledger is a service that accepts signed claims submitted by others and returns receipts, on a CCF network (Confidential Consortium Framework). Here one party exports its own ledger; there is no service, consortium, replication or TEE. Since 0.6.0 `pq-scitt verify-statement` reads the statements and receipts of such a ledger. |

Sources read on 2026-11-08: the README of each repository linked above.

## Contributing and security

See `CONTRIBUTING.md` and `SECURITY.md` (vulnerabilities: private report, not a public issue).

## License

Apache License 2.0, see `LICENSE` and `NOTICE`.
