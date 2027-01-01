# Changelog

## 0.7.1 (2027-01-01): a private key typed on the command line by mistake is not repeated

- Security: a private key given in the place of a file, of a value, of an option or of a subcommand (`pq-scitt export
  "$(cat key.pem)" out`) came out of the error, of the receipt that names the file it did not find, or as the name of a file
  that was written, and stays in logs. Now the command ends with exit 2 before it reads or writes anything, and the error does
  not repeat it. The forms (a PEM, 43 or more hexadecimal or base64 digits, groups of them, a list of bytes, a Stellar
  seed) and what is not recognised are in the README, "A private key on the command line". Measured on 2027-01-01 with
  invented keys in every place and option of every command, misspelt options included: of 15550 command lines, 0.7.0
  repeated 20 characters or more of the key in 5414; 0.7.1 in 29, all of them the value of `--expect-tip`, a public digest
  that the receipt quotes as before. Those command lines read files without a record: with a real ledger the values of `--nome`, `--iss` and
  `--iss-ts` are in the export, as before, and `export` now warns on stderr when one has the form of a key.
- Exit codes: a command line with such an argument ends with 2; it was 2, 1, 74 or 0 (a file or a folder with the key as its name was
  written). A path that is there, and a new name in a folder that is there, are taken as before: for a file whose name has
  the form of a key write `./` before it. A path that is not there and has 43 or more letters, digits, `/`, `_` or `-` in a
  row, of both cases, without an extension after them, has that form too: exit 2.
- Public values are taken as before, whatever their form: the public keys, digests, key ids and names of the options
  listed in `PUBLIC` of `ledger/standalone.py`; a PEM is refused there too. `--hmac-key KEY`, deprecated since 0.1.2,
  works as before with every value, and is not repeated.
- `unrecognized arguments` names the options it does not know and no longer repeats values: a short password after
  `--hmac-kye` came out there, and its form says nothing. Nor does `--hmac-key=KEY` come out when it is typed ahead of the subcommand, with one dash
  (`-hmac-key=KEY`) or without the space (`--hmac-keyKEY`).
- `standalone.py` copied alone, without the package, verifies as before and says on stderr that it does not look for a key.
- Changed: `src/pq_scitt/_nucleo/` is omega-nucleo-comune 0.11.2 (commit 4362d25), which has the rule (`arguments.py`).
- Changed: `scitt/export.py` and `scitt/verify.py` no longer add a folder to `sys.path` when `pq_scitt` is not found. The folder
  they added was the package's own, which holds no `pq_scitt`: the import failed all the same. No command changes.
- Tests: `tests/test_key_argument.py` takes every command, option and place from the parsers; an option that is in none
  of the lists (public, secret given on purpose, URI of a key, others) fails it.

## 0.7.0 (2026-12-31): receipts of consistency of the CCF ledger

Exports verify as before. A statement that 0.6.0 accepted is accepted, with the same fields in the answer and `older_roots`
where a receipt has consistency proofs.

- `pq-scitt verify-statement` reads a receipt that has consistency proofs only (draft-ietf-scitt-receipts-ccf-profile-08,
  §4.2; -08 is still the latest version on 2026-12-31). 0.6.0 took it for a wrong receipt, `vdp_fuori_profilo`, and refused
  the statement also when a valid receipt of inclusion stood beside it. Now its `result` is `consistency`, with
  `older_roots` and `newer_root`: the tree with that older root is the beginning of the tree with the newer one. It never
  proves that the statement is in the log: alone it is `REFUSED`, `inclusion_missing`; its `iat` does not set the time at
  which the issuer's certificates are judged. The older root is not signed: compare it with a root you already hold.
  One that is wrong refuses the statement, as any wrong receipt does. Rule 7a of `docs/FOREIGN.md`.
- `--older-root HEX` (repeatable; `radici_tenute` in `verifica_statement`): the roots you verified before. The command then
  compares them with `older_roots` as §4.2 and §7.3 of the draft ask (`older_roots_held` in the answer), and when no
  receipt that holds has a consistency proof from one of them the statement is `REFUSED`, `older_root_not_found`.
- A receipt of consistency of RFC9162_SHA256 (RFC 9942 §5.3.1) refused the statement in the same way. This verifier does
  not apply it, and says so: `not_checked`, `consistency_not_supported`.
- The `detail` of a refusal for a wrong receipt always names the receipt (`receipt 2 ...`); some did not.
- `strict_json` and `verify-ledger-standalone`: a digit that is not 0-9 in a number, and an escape `\u` without four
  hexadecimal digits, are refused on every Python. Where json has no C module, up to Python 3.11 (PyPy 3.10 is one), a
  number written with Arabic-Indic digits was read as a number and `"\u+041"` as `"A"`. With the C module nothing is
  accepted or refused that was not; for a line with such an escape `verify-ledger-standalone` now words the error itself
  (`json_decode:an escape \u without four hexadecimal digits`).
- Changed: `src/pq_scitt/_nucleo/` is omega-nucleo-comune 0.11.1 (commit 0eb237f), copied by its `nucleo_sync.py`: the same
  correction in its own reader.
- Tests: `TestConsistency` in `tests/test_foreign.py` (every pair of sizes up to 24, every bit of a receipt, every pair of
  wrong receipts, the samples of the working group and the 12 cases of veritaschain/vcp-spec #60) and
  `TestWithoutTheCModule` in `tests/test_strict_json.py`.

## 0.6.0 (2026-12-30): statements and receipts of others, ML-DSA-44 and -87, two registered signatures on one ledger

Exports made by 0.5.0 verify as before, and what `pq-scitt verify` accepted or refused has not changed, except the three new
values of `--alg` and the time-stamp tokens of the first four entries below. The composite signature keeps its private-use number.

- Security: a time-stamp token whose signing-certificate attribute named, after the signer's certificate, a certificate
  that is not in the token's certification path was accepted by `pq-scitt verify --tsa-ca` and `pq-scitt timestamp`
  (0.3.0, 0.4.0 and 0.5.0 read only the first id). `openssl ts -verify` 3.0.22 refuses such a token. Now refused, `marca_non_valida`
  (rule 6c of `docs/TIMESTAMP.md`: erratum 6566 of RFC 5035, held for document update, and what OpenSSL 3 does). And
  RFC 5035 §3: «subsequent certificates limit the set of certificates that are used during validation»: a list that
  leaves out an issuer of the path is refused too. In this one point the verifier asks more than OpenSSL 3, which
  accepts such a list: 3 of the 22 tokens made for the comparison; a test keeps the difference. Only the
  TSA can make such a token, because the attribute is signed: nobody else can turn a token that holds into one of
  these, or the reverse. 301 tokens of Sectigo and ACCV that name their path verify as before (`docs/TIMESTAMP.md`).
  The path is looked for among the named certificates, by the code of omega-nucleo-comune (`token_problem`): the order of
  the certificates in the token and of the anchors does not count.
  Tests: `test_certificates_named_after_the_signer_limit_the_path`, `test_the_path_that_answers_is_the_one_named` and
  the forms judged by `openssl ts` in `TestOpenssl`.
- The issuerSerial of a certificate id holds one directoryName and nothing else: «the issuer MUST contain only the issuer
  name from the certificate encoded in the directoryName choice of GeneralNames» (RFC 5035 §4). 0.3.0, 0.4.0 and 0.5.0
  accepted a token whose signer's id held other names, also false ones, beside the right one; now it is refused,
  `marca_fuori_forma`. A name that differs only in case or white space is the same name (RFC 5280 §7.1); 0.5.0
  refused it.
- The reason of a refusal changes for a signing-certificate attribute that is out of its form: some forms that were
  `marca_fuori_forma` are `marca_non_valida` (an id with a member too many), and some the reverse (an id with the hash
  algorithm and no hash, an issuerSerial without a name). Each was refused and is refused.
- The extensions of the TSTInfo of a time-stamp token (rule 6d of `docs/TIMESTAMP.md`). An extension that writes its
  `critical` field as FALSE is accepted; 0.5.0 refused every extension that wrote the field. An extension whose
  identifier is not DER, or whose value is not an OCTET STRING, is refused, `marca_fuori_forma`; 0.5.0 accepted it, and
  `openssl ts -verify` 3.0.22 refuses it. A critical extension is refused as before, `marca_non_valida`, qcStatements
  too; a `critical` that is not a BOOLEAN of one octet, 00 or FF, was `marca_non_valida` and is `marca_fuori_forma`.
  Test: `test_extensions_of_the_token`.
- Changed: `src/pq_scitt/_nucleo/` is omega-nucleo-comune 0.11.0 (commit 22a86ad), copied by its `nucleo_sync.py`.

- `pq-scitt verify-statement`, before its first release: the `iat` of a receipt that is not a time (a text, a negative
  number, null) or is a floating-point number, which RFC 8392 §2 admits, was read as no `iat`, and the certificates of
  the issuer were judged now and not when the log says it registered the statement. Now a floating-point time is used
  (its fraction dropped) and anything else is `cwt_fuori_profilo` (`docs/FOREIGN.md`, rule 8).
- New command `pq-scitt verify-statement`: verifies a Transparent Statement made by another implementation, offline, with
  keys you give. Receipts of RFC 9942 (RFC9162_SHA256) and of the CCF ledger (draft-ietf-scitt-receipts-ccf-profile-08);
  issuer by did:x509 (version 0, all its predicates, those of Fulcio included) with its whole certificate chain, by a key,
  or left out with the verdict `RECEIPT_ONLY`; ECDSA, RSA-PSS, Ed25519 and ML-DSA; hash envelope of RFC 9995. A receipt that
  cannot be judged is in the answer as `not_checked`, one that is wrong refuses the statement. A chain with an extension this
  verifier does not apply is `x5chain_not_supported`, not invalid. Not checked: certificate revocation. Rules and
  measurements: `docs/FOREIGN.md`. 0.5.0 has no way to read these files. Tests: `tests/test_foreign.py`, with files of
  microsoft/scitt-ccf-ledger and scitt-cose (`NOTICE`) and the 227 did:x509 vectors, which the CI job `foreign` downloads.
- `pq-scitt export` and `verify`: ML-DSA-44 (-48), ML-DSA-87 (-50) and ECDSA P-384 with SHA-384 (-51, ESP384, with low `s`:
  `ecdsa_high_s`), table version 2 of `docs/COMPOSITE.md`. Keys from `file:` or `--effimere`, not from a KMS or HSM.
  0.5.0 refuses these numbers.
- `pq-scitt verify --twin`: two exports of one ledger, one under a classical algorithm and one under ML-DSA, both with
  numbers of the IANA registry, accepted only when both verify and hold the same lines (`twin_differs`). Rules, limits
  and what ETSI TS 119 312 V2.2.1 recommends: `docs/PAIR.md`. `export --sali-precedenti` without `--estendi` takes the
  salts of the twin (0.5.0: usage error). Tests: `tests/test_pair.py`.
- `docs/COMPOSITE.md` cites ETSI TS 119 312 V2.2.1 (December 2026) in place of V2.1.1.
- `SOURCES.json`: did-x509 and the files taken from scitt-ccf-ledger are watched too.
- CI: on macOS Python 3.10 and 3.14, on Arm (`macos-latest`; `macos-15` stays for liboqs) and on Intel, no longer the versions between
  them; the author runs 3.10 to 3.14 on a Mac before a release. Linux and Windows are unchanged.

## 0.5.0 (2026-12-27): the certification path of a time-stamp token, closed command lines, omega-nucleo-comune 0.10.0

Some tokens that 0.4.0 accepted are refused, and some that it refused are accepted. Rules: `docs/TIMESTAMP.md`, 6a and 6b.

- Security: an RSA key in the certification path of a token (the TSA's, an issuer's, the anchor's) whose modulus is a
  prime, a power or has a factor under 752 is refused (`marca_non_valida`, `rsa_key` in the detail), and so is a modulus
  over 8192 bits. Under a prime modulus anyone can compute the private key from the public one. 0.4.0 accepted a token
  under such an anchor; it had to be one the user gave as `--tsa-ca`, or a key certified below it. The check is
  `path_key_problem` of omega-nucleo-comune 0.10.0 (NIST SP 800-89 §5.3.3, tests 3 to 5). One token has RSA keys tested
  up to a bound (two of 8192 bits, sixteen of 4096), then a key is not admitted: a key of 8192 bits takes about 1.4 s.
  Ed25519 and Ed448 keys, whose new reason in the core is `eddsa_point`, were already not admitted in these paths.
- Security: `pq-scitt verify-ledger --checkpoint FILE --checkpoint-pubkey HEX` verified the checkpoint under any 32
  bytes given as the trusted key. Under a key of small order (`01` and 31 zero bytes) the signature made of those 32
  bytes and 32 zero bytes verifies every checkpoint: 0.4.0 answered PASS for a ledger cut to its first entry, with a
  checkpoint anyone can write. It had to be a key the user gave as trusted, or any key with `--checkpoint-tofu`, which
  binds no identity. The key and the R of the signature now pass `pq_scitt.ed25519_keys.signature_problem` first, as
  in `pq-scitt verify` (`checkpoint_chiave_ed25519_rifiutata` in the reason). Tests:
  `test_signature_verified_with_the_trusted_key` and `test_a_trusted_key_of_small_order_signs_nothing` of
  `TestSignedCheckpoint` in `tests/test_verify_ledger_full.py` (with the `ledger/verify.py` of 0.4.0 neither passes).
- Security: `pq-scitt verify-ledger --checkpoint` took a checkpoint without `count` or without `last_hash` (or with a
  null `last_hash`; a null `count` was already refused) and compared only the other; without both, a valid signature
  alone was PASS. Both are now required (`checkpoint_senza_ancora`), `last_hash` as 64 lowercase hex characters. Test:
  `test_a_checkpoint_that_anchors_nothing` in `tests/test_verify_ledger_full.py`.
- Security: `pq-scitt verify-ledger-standalone` read `--expect-ledger-id`, `--tip-not-before` and `--trusted-pubkey` only
  beside a signed tip: without one, PASS, exit 0, for another ledger too. The id is now compared with the `self_hash` of
  entry 0 in every case (`ledger_id_mismatch`; a value that is not 64 lowercase hex is exit 2, in the function a
  `ValueError`), and the other two make a tip required (`tip_missing`), as in cryptovalid-opencore, from which this file
  comes. Test: `test_what_is_asked_of_the_standalone_verifier` in `tests/test_command_line.py`.
- Security: the command lines are closed. An option with a value given twice is a usage error, exit 2 (0.4.0 kept the last:
  `--expect-tip A --expect-tip B` checked B alone; twelve options of `export` (not `--nome`, `--formato`, `--alg`,
  `--iss` and `--iss-ts`), `--tsa-ca` of `verify` and the three of the HMAC key already refused it); so are an empty
  value (`--opt ""`, `--opt=--`; `verify-ledger --out ""` wrote no receipt and exited 0) and a prefix of an option
  (`--ts-p` for `--ts-pub`). `verify-ledger --expect-count` is 1 or more, in ASCII digits: 0 and negative numbers held
  for every ledger. `export --revocata` and `verify --revocata` are still repeatable. Tests:
  `tests/test_command_line.py`, which tries every option that takes a value, of every command.
- Fixed: `pq-scitt verify` never read `manifest.json`, so an export whose manifest had another root, size or key was `OK`
  with the true root printed. The file is not signed and is still not trusted; when it is in the folder it must be, byte
  for byte, the one the signatures give (`manifest_diverso`): a manifest saved again with other line ends, a byte order
  mark or another layout is refused too. A folder without it verifies as before. Tests: `test_a_manifest_that_differs`
  and `test_a_manifest_rewritten_or_not_a_file` in `tests/test_scitt.py`.
- Security: on macOS an entry of a file's access list is evaluated before its mode, and a folder's entry marked
  `file_inherit` is copied to the files made in it. 0.4.0 read the mode only: a key file with such an entry was taken as
  private. A key file, a salts file or an anchor secret with any entry is now refused (`chmod -N` removes them), a
  "deny" entry included. Tests in `TestFilePrivati` (`tests/test_scitt.py`): simulated on every POSIX system, with a
  real `chmod +a` on the macOS jobs of the CI.
- Security: the salts file was asked with mode 0600 and what it got was not read back: on a volume whose modes come
  from the mount (vfat) that mode is not kept, and the salts would be readable by others. The salts file, the secret of
  `pq-scitt anchor gen` and its `--keydir` folder are now read back; one that is not private is refused before a byte
  of the secret is written, and the file is removed. A `--keydir` folder that another user owns is refused as well
  (0.4.0 did not read the owner of the folder). Tests: `TestPrivateReadBack` in `tests/test_anchor_keytool.py`
  and `test_un_volume_che_non_tiene_il_modo` in `tests/test_scitt.py` (such a volume is simulated, not mounted).
- Fixed: a FIFO given as the PKCS#11 `module` held the call until its time limit (60 s by default); a path that exists
  and is not a regular file is refused at once (a name without a folder is left to the loader, as in 0.4.0).
- Fixed: `anchor gen` left a descriptor open, and on Windows would have left the temporary file, when a new file could
  not be wrapped for writing.
- Fixed: `check_tree.py` started `git` and `gitleaks` by name: with a relative folder in `PATH`, and on Windows even without
  one, a program of that name in the current folder could be the one run. Both are now looked up by
  `which_absolute` of the core. Test: `ProgramsByAbsolutePath` in `tests/test_check_tree_newline.py`.
- Changed: the anchor (`--tsa-ca`) is held to the rules of the other issuers. 0.4.0 did not read its validity, its path
  length, its name constraints and its critical extensions; now an anchor that was not valid at the time of the token,
  whose path length is exceeded, that has name constraints or a critical extension this verifier does not apply is
  refused. Its own signature is still not verified. RFC 5280 §6.1.1 (d) and §6.2, as RFC 6818 §4 replaces it, leave this
  choice to the implementation.
- Changed: an issuer, the anchor included, with an extKeyUsage without time-stamping or anyExtendedKeyUsage is refused.
  A rule of this verifier: RFC 5280 gives none, and `openssl verify -purpose timestampsign` (3.0.22) accepts an
  intermediate for serverAuth only; Go's crypto/x509 (1.27.5) refuses it. Why, and what it costs: `docs/TIMESTAMP.md`, 6a.
- Fixed: a self-issued intermediate (a key rollover) was counted against the path length; RFC 5280 §6.1.4 (l) does not
  count it.
- Fixed: with several branches to the same issuer (cross-certificates) a valid path could be missed, because each
  certificate was tried once. The path is now a shortest one that satisfies the rules, found whenever there is one of at
  most 8 issuers, within the bound on RSA keys.
- Measured: x509-limbo (Apache-2.0; commit in `SOURCES.json`), 9782 of its 9810 cases: of the 928 it expects accepted
  0.4.0 refused 805 and 0.5.0 refuses 820 (801 of them for name constraints); of the 8854 it expects refused 0.4.0
  accepted 150 and 0.5.0 accepts 124. The answers that differ are a closed list with reasons in `tests/test_limbo.py`.
  The 1668 `.tsr` files at hand on 2026-12-24 (1205 distinct), answers of public TSAs and altered copies, get the same
  answer from 0.4.0 and 0.5.0.
- Tests: `TestPath` in `tests/test_timestamp.py` (13; with the code of 0.4.0, 10 fail), among them 600 random graphs of
  certificates against an oracle that tries every path; `tests/test_limbo.py` (fails with the code of 0.4.0).
- Changed: `src/pq_scitt/_nucleo/` is omega-nucleo-comune 0.10.0 (commit 4794457), copied by its `nucleo_sync.py`; new
  file `ed448_order.py`. The weekly check of the sources uses its `fonti.py`, taken at that commit; `SOURCES.json` pins 3a7df4c, the last commit
  that changed that file (what the check compares). The time of
  a token is still read by this package's own reader (exact fractions, a bound of 2^31 on the seconds of accuracy).
- Sources: `SOURCES.json` now names four IETF documents with the revision read on 2026-12-26, so that the weekly check
  says when one moves: `draft-ietf-jose-pq-composite-sigs` (07, the one `docs/COMPOSITE.md` follows),
  `draft-ietf-scitt-scrapi` (11, published as RFC 10103 on 2026-12-23), `draft-ietf-scitt-receipts-ccf-profile` (08) and
  `draft-ietf-cose-sphincs-plus` (13). None of the last three is implemented here, and none changes this release.
- CI: the liboqs backend of the SLH-DSA anchors runs for real (jobs `liboqs` and `liboqs-macos`: liboqs 0.17.0 built
  from source, sha256 checked, liboqs-python 0.17.0 by hash): 12 parameter sets signed by liboqs and verified by both
  backends, the 6 fast sets also signed by `slh-dsa`, the two ACVP vectors, the anchor command line. Until now that test was skipped.
- CI: the macOS jobs are separate (`test-macos`, at most 4 at a time, plus 1 of `liboqs-macos`); the 40 combinations of
  system, Python and `slh-dsa` are the same. New job `limbo`. `SOURCES.json` follows the releases of SoftHSM2, not its
  `main`: the Windows module is built from the commit of the tag 2.7.0 (13e6e86b), without what `main` changed later.

## 0.4.0 (2026-12-21): composite signature, renewal of the time-stamp, omega-nucleo-comune 0.8.0

- 0.3.1 was never released: its entries below come out with 0.4.0.
- CI: OpenBao 2.7.4 (from 2.7.3: nine security entries in its release notes, seven advisories, GHSA-6746-jjxj-w8mv and others, in the
  Transit server of the KMS tests only; sha256 from its checksums.txt, equal to the digests GitHub gives for the six
  files), SoftHSM2 at commit ad79831a (still 2.7.0; built for the Windows HSM tests), the check of the pinned sources
  at omega-nucleo-comune 7f2abea; the runner's Microsoft package list is removed before apt-get update. None of them
  is in the package.
- Fixed (security): rule 6 held only the TSA's own key to RSA of 2048 bits or more or ECDSA on P-256, P-384 or
  P-521; an issuer of the chain, the anchor included, with RSA of 1024 bits or a key on another curve (secp256k1) was
  accepted. Every issuer is now held to the same kinds (`marca_non_valida`). Present since 0.3.0.
- Security: rule 6 also asks rule 6 of "A check by openssl" of omega-nucleo-comune 0.8.0 (`path_key_problem`) for the
  key of every certificate of the path, the TSA's, each intermediate's and the anchor's: a key is taken only when both
  take it. This adds a day to RSA (2048 to 2999 bits only before 2029-01-01, 3000 bits or more on every day) and the
  exponent (odd, 2^16 < e < 2^256: e = 3 was accepted). The day is the day of the check; for a renewal, the keys of
  link n are judged on the day of T of link n+1 (`renewed_too_late: links[n]`) and those of the last link on the day
  of the check (`expired: links[n]`), and `renew_by` is no later than the last year in which every key of the last
  link's path is admitted. In `verifica_cartella` with a `renewal.json`, the token of the receipt, when it is link 0,
  is judged as link 0 (on the day of link 1); another token at link 0 leaves it judged on the day of the check. An issuer whose key is not admitted on that day is skipped when the path is built.
  `verifica_token(token, firma, radici, adesso=None)` and `verifica_transparent_statement(..., adesso=None)` take the
  time of the check (seconds; default: the clock); calls without it keep working and judge on the day of the clock. Rules: `docs/TIMESTAMP.md`, 6 and 11;
  tests: `TestKeyDays` in `tests/test_timestamp.py` (13). All 13 fail on 6946386; with `verifica_token` there given an
  `adesso` it ignores, 11 fail and 2 pass (RSA of 3072 bits on every day, RSA of 1024 bits refused also on 2019-09-30,
  a day the core alone admits it: pq-scitt keeps 2048 bits or more).
- New: the renewal of the time-stamp of an export. `pq-scitt timestamp renew-request` writes the request for the next
  link (SHA-384 or SHA-512), `pq-scitt timestamp renew-attach` adds the TSA's token to `renewal.json` in the folder of
  the export only if the whole document verifies; `pq-scitt verify --tsa-ca` reads `renewal.json` when it is there
  and prints the number of links, the upper bound and the year by which to renew. Format `omega-renewal/1` and its
  check: the rule "A window of time and its renewal" of omega-nucleo-comune (after RFC 4998 §5.2). Each signature of a
  token and of its certificates must have a name in the core's registry (`omega-registry/1`), or the link fails.
  Reason added: `rinnovo_non_valido`. Rules: `docs/TIMESTAMP.md`, "Renewal"; tests: `TestRenewal` in
  `tests/test_timestamp.py`. Without `renewal.json` the verifier answers as before.
  A document that would exceed the size the verifier reads (`cbor.MAX_BYTES`) is not written, and a
  `renewal.json.new` already there is refused (`rinnovo_non_valido`, with the reason).
- Changed: `src/pq_scitt/_nucleo/` is omega-nucleo-comune 0.8.0 (commit 10fe509), copied by its `nucleo_sync.py`; it
  was 0.2.0. `pq_scitt/ed25519_keys.py` uses the core's `ed25519_order`, the module the core took from this package
  in its 0.7.0 with one change: `strict_problem` answers `key_not_decodable` for a key that is not bytes or bytearray
  before it reads the cache. `pq_scitt/ed25519_order.py` stays as a name for the same module. `check_tree.py`
  resolves relative imports against the file's package (one that leaves the package is still refused).
- New: `--alg -65556`, the composite signature ML-DSA-65 + ECDSA P-384 (`id-MLDSA65-ECDSA-P384-SHA512` of RFC 10073),
  in `pq-scitt export`, `verify` and `timestamp`. The number is one of those the IANA registry "COSE Algorithms"
  reserves for private use (less than -65536): on 2026-12-18 the registry has no composite algorithm and
  `draft-ietf-jose-pq-composite-sigs-07` only asks for -56. Rules, the table of numbers and what happens when IANA
  registers one: `docs/COMPOSITE.md`; code: `pq_scitt.composite`. Keys: `--effimere`, or `file:` with 192 hexadecimal
  digits (RFC 10073 §4.2); no KMS or HSM. The ECDSA part has low `s`, when signing and when verifying: reason
  added, `firma_composita_s_alta`.
- Measured on 2026-12-18: the test case `id-MLDSA65-ECDSA-P384-SHA512` of RFC 10073, Appendix E (public key from the
  private one, both signatures, the context); the COSE example A.2 of the draft -07 for `ML-DSA-65-ES384` (the `M'` it
  prints, the key, the signature), read from a file outside the repository (`PQ_SCITT_DRAFT_COMPOSITE`).
- Changed: `lunghezza_firma_ammessa(alg, n)` replaces the comparison with `LUNGHEZZA_FIRMA[alg]` (a composite signature
  has 3317 to 3413 bytes); an algorithm of the list without a verifier is `alg_non_atteso`, where the code had an
  `else` that took it for ML-DSA-65 (no such algorithm existed: nothing changes for the exports of 0.3.0).
- Tests: `tests/test_composite.py`.

## 0.3.1 (never released, written on 2026-12-12): ML-DSA missing from `cryptography` is a refusal, CI on Arm, interoperability test

- README: `pip install pq-scitt` (on PyPI since 0.3.0).
- With a `cryptography` that has the `mldsa` module and not the algorithm (measured with the Linux wheel of 47.0.0, older
  than the 50.0.1 this package requires), `--alg -49` ended in a Python traceback. `verify` now answers
  `REFUSED mldsa_non_disponibile` (reason added), `export` one line.
- CI: also Linux and Windows on Arm, with the real HSM and Transit servers as on the other systems. The tests run on
  `cryptography` 51.0.1 (it was 50.0.2, which has no wheel for Windows on Arm); the minimum stays 50.0.1.
- Interoperability test with an independent library, `scitt-cose` 0.6.0: statements and receipts of the three
  algorithms, ML-DSA-65 included, verified by code that is not ours (`tests/test_scitt_cose.py`; README, "What it does not do").
- It updates itself (it proposes, it does not apply): Dependabot every week for the Actions and pip; the CI also runs
  every Tuesday; `SOURCES.json` lists the releases and commits the CI downloads (gitleaks, OpenSC, SoftHSM2, OpenBao)
  and `.github/workflows/sources-drift.yml` checks them every Tuesday with `fonti.py` of omega-nucleo-comune. On
  2026-12-12 SoftHSM2 had a commit newer than the one the CI builds; updating it is a change of its own.

## 0.3.0 (2026-12-10): time-stamp of an export (RFC 3161 token, RFC 9921 CTT)

- New: `pq-scitt timestamp request` writes the request for a time-stamping authority (TSA), `pq-scitt timestamp attach`
  checks its reply and writes a new folder with the token on the receipt of leaf 0. The package contacts no TSA.
  Rules and limits: `docs/TIMESTAMP.md`; code: `pq_scitt.scitt.timestamp`.
- New: `pq-scitt verify … --tsa-ca PEM` requires the token and checks it; the output names the time at which the
  signatures already existed. `pq-scitt export … --estendi` takes `--tsa-ca` when the previous export carries a token.
  Reasons added: `marca_assente`, `marca_fuori_forma`, `marca_impronta`, `marca_non_valida`, `iat_dopo_marca`.
- New: `--revocata KID@YYYY-MM-DDTHH:MM:SSZ`, the second from which a key is revoked: its signatures pass only with a
  token whose time is before it. `--revocata KID` refuses all of them, as before.
- Without `--tsa-ca` an export that carries a token is refused (`header_non_protetto_fuori_profilo`), as 0.2.1 does. An
  export without a token has the same verdicts as in 0.2.1.
- CI: macOS on Intel (15 and 26) and the newest macOS on Arm added. On Intel `cryptography` has no wheel since 49.0.0
  and is built from source, in the CI too (README, "Install"); the minimum stays 50.0.1 everywhere.
- `ruff check` runs in CI (rules F, E, W); the 18 findings it had are closed, with no change of behaviour.


## 0.2.1 (2026-12-08): the vendored common core is omega-nucleo-comune 0.2.0; the anchor files are read in pieces

- `src/pq_scitt/_nucleo/` is omega-nucleo-comune 0.2.0 (commit 1e6446b, `nucleo_sync.py check`: OK); it was 0.1.0.
  pq-scitt calls only `files.create_private`, `files.create_exclusive` and `programs.which_absolute`, which did not
  change (`files.py` is the same file; in `programs.py` only `run_program` changed): no verdict and no receipt field
  change, beyond the version in the `verifier` field. Two functions that pq-scitt does not call could, in 0.1.0,
  repeat a secret in an error (`run_program` on a timeout, `json_loads_bounded` on bytes not in their encoding): the
  copy now ships them as corrected in omega-nucleo-comune 0.1.1, and adds `json_loads_strict` (not used here).
- NOTICE and FILE_LIST.tsv name the core copied: v0.2.0, commit 1e6446b, the sha256 of each source file.
- Tests: the `verifier` field is checked in the four receipts (it was two: the generic and the linkage receipt
  could keep an old version), and the installed `_nucleo` is compared with its NUCLEO_MANIFEST.json and with NOTICE.
- `pq-scitt anchor` (`anchors/keytool.py`): the JSON files (public key, secret key, manifest, anchors) are read in
  pieces of at most 1 MiB (`strict_json.leggi_a_pezzi`, as `strict_json.leggi_file` since 0.1.2), and a rotated segment
  is hashed in pieces of 1 MiB, never held whole; `read(MAX_FILE + 1)` asked the allocator for 256 MiB before reading
  a byte. Peak traced by tracemalloc, 2026-12-07, Python 3.11: reading a 9-byte file 268,440,330 bytes (`_read`) and
  268,440,822 bytes (secret file) before, 1,053,461 and 1,054,017 after; hashing a 200 MiB segment 268,440,294 bytes
  before, 2,102,086 after. A JSON file near the bound costs about twice its size while it is read (the pieces and
  their copy; it was the bound, 256 MiB). On POSIX a folder where a file is expected is refused as "not a regular
  file" and its descriptor is closed (`os.fdopen` raised `IsADirectoryError` and it stayed open). The bound (256 MiB,
  inclusive) and the verdicts do not change; tests: `TestBoundedReads` (the peaks, the bound inclusive on the three
  reads, the folder).

## 0.2.0 (2026-12-06): verdicts change

- `pq-scitt verify-ledger` and `pq-scitt verify-ledger-standalone`: an entry of a ledger with `idx` that lacks one of
  the five fields of the verified schema (`idx`, `ts`, `data`, `prev_hash`, `self_hash`) is FAIL with
  `missing_field:<keys>` in `schema_failures` (keys in code-point order); a present `ts` that is not a JSON string, or a
  present `data` that is not a JSON object, is FAIL with `bad_type:<keys>`. Measured on c5f8742 (0.1.2) on 2026-12-06:
  an entry without `ts` or `data`, or with them of another type, its `self_hash` recomputed, was PASS in both; a changed
  entry was FAIL. The same rules as cryptovalid-opencore 0.30.0 (SPEC_EVIDENCE_FORMAT v0.17 §2.1). The content of `ts`
  is not checked. The receipt of a ledger whose entries are complete is unchanged (`verify-ledger` adds
  `schema_failures` only when it is not empty). A ledger in which NO entry carries `idx` keeps the generic recompute and
  the linkage check, whose schema is the ledger's own; until 0.1.2 `verify-ledger` chose on the first three entries only,
  and a ledger whose first three entries had no `idx` was PASS there with a later entry without `ts` (measured on
  2026-12-06; `verify-ledger-standalone` has no such branch). `tests/test_missing_core_field.py`.
- New: `pq-scitt anchor gen | verify | backfill` (`pq_scitt.anchors.keytool`), from OMEGA's `chain/anchor_keytool.py`
  (same author), on the functions `pq_scitt.anchors.slh_dsa` already had. `gen` writes the secret whole, never through
  a link, readable by its owner only (0600 in a folder 0700; on Windows a protected access list with this user alone,
  `pq_scitt._nucleo.files`), refuses to replace one without `--force`, and has no default folder. `verify` needs a pinned
  key (`--pub`, `--keydir`) or says it uses the embedded one (`--embedded-pub`); an empty `--keydir` or `--pub` is a
  usage error. Two `gen` started together leave one pair: the second is refused. `backfill` anchors only a segment whose
  bytes hash to the manifest's `sha3`, never writes over an existing sidecar, and adds the anchor fields to the manifest
  read again under `LEDGER.scrittori.lock`. `tests/test_anchor_keytool.py`.
- `check_tree.py --update` writes `FILE_LIST.tsv` with LF on Windows too (it wrote CRLF there: text mode without
  `newline=`; `tests/test_check_tree_newline.py` reproduces that text mode on every system); the CI finds the SoftHSM2
  DLL with `find -print -quit` instead of `find | head -1`.

## 0.1.2 (2026-11-27)

Security: a secret given to pq-scitt no longer comes out of it, and a program is never taken from the current folder.
Each change has a test in `tests/test_secrets.py` (new, permanent) that fails on 0.1.1 (34606f7): 18 of its
19 tests fail there (the one left is the positive control of the search, which passes on both).

- `pq_scitt.kms`, `pq-scitt kms`: the URL of a backend (`vault:url=`, `nethsm:url=`, `awskms-http:endpoint=`) is
  written by `describe()` into what `pq-scitt kms` prints, and was repeated by the errors. It must now be `http` or
  `https`, a host (an IPv6 address without a zone), an optional port and an optional path, which `describe()` prints
  (put no credential there), with no query or fragment (the API path is appended to the URL: with either, no request
  reached the service's API), with no user information (RFC 3986 section 3.2.1: `user:password` in the
  userinfo "is deprecated", and applications "should reject the storage of such data in unencrypted form"), printable
  ASCII without spaces; any other is refused before the network, and the error does not repeat it. NetHSM had no
  scheme check (an `ftp:` or a plain `HTTP://` URL to a remote host was accepted); now plain `http://` only to a
  loopback host, as Vault and AWS already required.
- `pq_scitt.kms`: an error of a service that could not be asked names the kinds of the errors and the errno
  (`Vault unreachable: URLError: ConnectionRefusedError [Errno 111]`), never their text or the URL (Vault and AWS
  repeated both); NetHSM's network errors were not caught (a traceback through the API, the text of urllib on the
  command line). The answers of the services are read up to 1 MiB (they were read whole).
- `pq_scitt.kms`, backend URI: a segment that is not `key=value` is no longer repeated (its first 40 characters were),
  and a key name longer than 32 characters is named by its length: either could be a secret put in the wrong place.
- `pq_scitt.kms`, PKCS#11: `pkcs11-tool` is found by `which_absolute` (omega-nucleo-comune 0.1.0, `_nucleo/`), never in
  the current folder (Windows' `shutil.which` and `CreateProcess` look there first; on every system an empty or relative
  PATH entry is the current folder), and run by that absolute path (0.1.1 checked with `shutil.which` and then ran the
  bare name). A call of `pkcs11-tool` that does not log in gets the environment without the PIN's variable, and the
  child process that reads the public key and signs is started without it: the PIN reaches it in the sign request, so
  neither the module nor a process the module starts inherits it.
- `pq_scitt.kms`: the name of an environment variable (`pin=env:VAR`, `token_env=`, `pass_env=`) is not repeated when
  the variable is unset or empty (it was: a token, passphrase or PIN put where the name goes came out whole); a
  backend scheme longer than 32 characters is named by its length, here and in `pq-scitt export --chiave-*`; a
  `timeout=` or `region=` that is refused is not repeated (20 and 40 characters of it were).
- `pq_scitt.kms`, PKCS#11: the PIN goes to the child process as the bytes of the environment variable, the ones
  `pkcs11-tool` reads. A PIN that is not UTF-8 could not sign, and the error named one of its characters and where it
  stands (`UnicodeEncodeError ... in position 2`).
- `pq_scitt.kms`, Vault, NetHSM and AWS over HTTP: a redirect is followed only to the same scheme, host and port.
  `urllib` copies the headers of a request (`X-Vault-Token`, `Authorization`, the SigV4 headers and the session token)
  to whatever address a redirect names, plain `http://` included; any other redirect is now the error `HTTP 3xx`.
  A Vault standby that redirects to the active node on another host is refused: name the active node or the load
  balancer in `url=`.
- `pq_scitt.kms`, `file:` backend: a key file that is not one 32-byte hex line is one fixed message; the decoding error
  named a byte of it.
- `pq-scitt verify-ledger`: `--hmac-key-env VAR` and `--hmac-key-file FILE` (its bytes, one final LF or CRLF removed,
  at most 64 KiB, a regular file) give the HMAC key without putting it on the command line, where other users of the
  machine read it in the process list. `--hmac-key KEY` still works and is deprecated: it prints a warning on standard
  error. Giving the key twice (two of the options, or one of them twice), an unset or empty variable, or an unreadable
  or empty file is a usage error (exit 2) that names the option, never the key nor the name of the variable (the key
  itself may have been put where the name goes).
- `pq_scitt.strict_json`: a repeated member name longer than 32 characters is named by its length (60 characters of it
  were repeated). An integer of more than 4300 digits is `non_json` with the same reason on every Python (CPython read
  one whole before 3.10.7, and refused it with its own message after). `pq-scitt verify-ledger-standalone` counts the
  digits before `int()` and no longer repeats the integer in its reason.
- Reads in pieces of at most 1 MiB: `read(bound + 1)` asked the allocator for the whole bound before reading one byte,
  so under a data limit a 1-byte ledger was a MemoryError (measured 2026-11-26: Python 3.13, `RLIMIT_DATA` 80 MB,
  256 MiB asked). `strict_json.leggi_file` and every bounded read of `export`, `verify`, `verify-ledger-standalone`.

Measured 2026-11-26 on Linux x86-64 (this branch, not committed yet when measured; clean virtual environments from
`requirements/ci.txt`, the package installed): the CI's unittest list plus `test_secrets`, 285 tests, OK on Python
3.11.2 and 3.13.15, skipped 9 with `slh-dsa` and 20 without; `test_verify_ledger.py` 3/3. The SoftHSM2 tests of
`test_kms_reali.py` ran (SoftHSM2 and OpenSC installed); its OpenBao tests skipped here (no OpenBao binary or image).
Mutants on the new lines (by hand, each against `test_secrets`): 36, 35 killed, 1 equivalent (`_net_reason` with a
reason that is a string: the kind printed differs, nothing of the text is printed either way). Python 3.10, the
floor, was not run here (no interpreter on this machine): the CI runs it. The lines added by the review of the same
day (the four entries on variable names, the PIN's bytes, redirects and an option given twice): 15 mutants, 13 killed
by its first tests, 1 (a redirect to another scheme on the same host and port) killed by a test added after, 1
equivalent on POSIX (`os.fsencode` is UTF-8 with `surrogateescape` there). The bound of 32 characters (`kms._nameable`,
`strict_json.nominabile`): a mutant `< 32` passed the whole suite; a test of 32 and 33 characters now kills it.

`pq_scitt.__version__` and the `verifier` string of the ledger receipts are 0.1.2.

CI: on every branch Linux, macOS and Windows with Python 3.10 to 3.14, each with and without `slh-dsa` (0.1.1: macOS
and Windows with 3.13 only); a newer push to a `ci-prova-*` branch stops the run it supersedes. CI run 45953426965
(27 November 2026, commit 7b688ff of the `ci-prova-0.1.2` branch): 30 jobs, `ubuntu-24.04`, `macos-15` and
`windows-2025`, each with Python 3.10 to 3.14, with and without `slh-dsa`, all passed; the release commit adds to
7b688ff the refusal of a query or fragment in a backend URL with its test cases, the checksum step of the release
workflow on its own line, and this text.

## 0.1.1 (2026-11-24)

Defects of 0.1.0, all present since the initial import (4bf24e9). Each fix has a test that fails on 0.1.0 on the
system where the defect shows (the Windows and macOS ones were seen in the CI of the `ci-prova-0.1.1` branch):

- A FIFO given as input blocked forever, `/dev/zero` was read whole (MemoryError traceback) and a directory was a
  traceback, in `pq-scitt verify-ledger` (ledger and `--checkpoint`), `verify-ledger-standalone`, `export`,
  `verify --registro` and `kms … --backend file:`. Inputs are now regular files only, opened without blocking, at most
  256 MiB (key files 64 KiB). The salts file (`verify --sali`, `export --sali-precedenti`) was already refused when
  not a regular file, but was read whole (a 5 GiB file was a MemoryError traceback): same bound now.
- `pq_scitt.strict_json`: the depth pre-scan was quadratic on an unterminated string (80 KB took 48 s on Python 3.12)
  and named the wrong reason (`troppo_profondo` instead of `non_json`).
- `pq-scitt verify-ledger`, generic mode (ledgers without `idx`): cutting the head of a ledger, with no hash recomputed,
  was PASS. Entry 0 must now start from the genesis (64 zeros) or have no `prev` key; a ledger without `idx` whose
  first entry names another genesis value is FAIL in this mode (it was PASS).
- `pq-scitt verify-ledger`: `idx` true or 1.0 was accepted as 1.
- `pq-scitt verify` and `export`: a refusal naming a non-UTF-8 path or argument raised UnicodeEncodeError in a UTF-8
  locale.
- `pq-scitt verify-ledger`: `--expect-hmac` with a non-ASCII character, `--hmac-key` given as non-UTF-8 bytes and an
  unwritable `--out` were tracebacks.
- `pq_scitt.kms`: a malformed NetHSM answer was a KeyError traceback.
- `pq-scitt export` on Windows (no `O_NOFOLLOW`, no `geteuid`): `file:` keys and the salts file were an AttributeError
  traceback. New `pq_scitt.filepriv`: the same rule with the Windows means (owner SID and DACL; no reparse point;
  the salts file is created with CreateFileW, CREATE_NEW and FILE_FLAG_OPEN_REPARSE_POINT, born with a protected
  DACL for the user only). Another system refuses with the reason. Found by the CI run 45341103851 before release:
  creating it with os.open(O_CREAT|O_EXCL) on Windows followed a dangling link at the salts path and created the
  link's target.
- Windows: a directory given as input was a PermissionError; now "not a regular file", as on POSIX. A device path
  (`\\.\pipe\…`) is refused by its name, never opened (opening would connect to a named pipe).
- `verify-ledger --out` writes the receipt as UTF-8 with LF on every system (Windows wrote CRLF).
- `.gitattributes`: no CRLF conversion on Windows checkouts (the tests pin the sha256 of `tests/data`; the CI run of the
  `ci-prova-0.1.1` branch showed a different hash of the Wycheproof file on Windows).
- `pq_scitt.kms`, PKCS#11: on Windows the ctypes structures had the default layout, while pkcs11.h packs them to 1
  byte there; now packed (the attribute checks start from refusing values, so a template read wrongly ended in a
  refusal, not in an accepted key). The public key was read with `pkcs11-tool --read-object --output-file`, which
  failed on Windows (a temporary file held open) and on macOS (Homebrew's OpenSC 0.27.1 refused the point stored by
  Homebrew's SoftHSM2 2.7.0); now it is read through the module (CKA_EC_POINT, closed: Ed25519 parameters, DER OCTET
  STRING or the 32 raw bytes of PKCS#11 3.1). The signature ran in a thread: at the time limit the caller stopped
  waiting, but a call hung in the module could not be stopped; now the public-key read and the signature run in a
  child process that is killed at the limit, on every system. The child does not import from the current directory
  (`python -c` would: a `json.py` there ran in the process that holds the PIN), answers on a private copy of standard
  output (a module that prints on standard output cannot enter the protocol), and an answer out of form stops it; a
  child that does not read its input is stopped at the limit too. On Windows, `PQ_PKCS11_DLL_DIRS` lists extra
  folders for the DLLs a module depends on.

Other changes:

- The `verifier` field of the `verify-ledger` and `verify-ledger-standalone` receipts names the installed version
  (0.1.1).

Texts corrected:

- The docstring of `anchors.slh_dsa.verify_anchor` said that a swapped backend fails: false for v2 anchors (`backend`
  is not signed), true for v1.
- README: EdDSA (-8) is Deprecated in the IANA COSE Algorithms registry (RFC 9864); the schema of `verify-ledger` is
  open; the CI result of 0.1.0 comes from the two CI runs on `main` of 8 November 2026.
- A commit message of 0.1.0 cannot be changed; corrected here. 9692a74, «README: CI result measured on the first run
  (243 run, 0 failed, 22 skipped on 3.10-3.14)»: the same result came from the two CI runs on `main`, on 4bf24e9 and on
  9692a74; the run of 9692a74 was the second, not the first. The two commits of 0.1.0 are not signed
  (`git log --format=%G?` = N); the commits of 0.1.1 are.
- NOTICE keeps the NIST notice of usnistgov/ACVP-Server intact, as it requires; SECURITY.md supported versions;
  CONTRIBUTING; `--help` of the two ledger verifiers.

Build and CI:

- `requirements/ci.txt`: cryptography 50.0.2 (regenerated from the PyPI JSON API on 2026-11-24, every published file);
  supersedes the Dependabot pull request #1, which could not pass `check_tree.py`.
- CI on every branch: Linux with Python 3.10 to 3.14, macOS and Windows with 3.13, each with and without `slh-dsa`; the
  log lists every skip with its reason, and a skip for a missing POSIX `sh` fails the job.
- `tests/test_kms_reali.py` runs in the CI on Linux, macOS and Windows: SoftHSM2 + OpenSC (Ubuntu packages pinned;
  Homebrew; on Windows SoftHSM2 built from the 2.7.0 commit with vcpkg OpenSSL and cached, and the OpenSC 0.27.1 MSI)
  and the official OpenBao 2.7.3 binary run natively (sha256 from its checksums.txt, whose GPG signature was checked on
  2026-11-24). HashiCorp Vault is BUSL-1.1 since 1.15 (its LICENSE, read on 2026-11-24): the tests use OpenBao, whose
  Transit API is the same. `PQ_REQUIRE_KMS` turns a missing required service into a failure, with a positive control
  in the CI and in `TestRequisitoKms`.

Measured: CI run 45369158453 (GitHub Actions, 24 November 2026, commit 61ab771, all 14 jobs green; numbers read from
each job's log with `gh run view --job <id> --log`), the suite of `tests/` against the installed package with
`PQ_REQUIRE_KMS=1` (SoftHSM2 + OpenSC and OpenBao 2.7.3 required, so their 21 tests in `tests/test_kms_reali.py` ran), plus
`test_verify_ledger.py` 3/3 in every job:

| Runner | Python | with `slh-dsa` | without `slh-dsa` |
|---|---|---|---|
| ubuntu-24.04 | 3.10.22, 3.11.18, 3.12.16, 3.13.18, 3.14.10 | 266 run, 0 failed, 1 skipped | 266 run, 0 failed, 12 skipped |
| macos-15 (arm64) | 3.13.17 | 266 run, 0 failed, 1 skipped | 266 run, 0 failed, 12 skipped |
| windows-2025 | 3.13.17 | 266 run, 0 failed, 2 skipped | 266 run, 0 failed, 13 skipped |

Skips, from the same logs: 1 everywhere, the interoperability test that needs `liboqs-python` (not installed);
11 more without `slh-dsa`, the tests that need it; 1 more on Windows, `test_descrittore_zero_chiuso_dopo_rifiuto`
(no equivalent: Windows has no FIFO inside a folder and does not open a directory as a file). Backends installed:
SoftHSM2 2.6.1-2.2ubuntu3 and OpenSC 0.25.0~rc1-1ubuntu0.2 (Ubuntu), SoftHSM2 2.7.0 and OpenSC 0.27.1 (Homebrew),
SoftHSM2 2.7.0 built from commit 13e6e86b and OpenSC 0.27.1 (Windows); OpenBao 2.7.3 on all three.

## 0.1.0 (initial import 2026-11-08, GitHub release 2026-11-12)

First version: SCITT export and closed verifier (Ed25519, EdDSA, ML-DSA-65), strict JSON reader, Ed25519 key checks,
hash-chained ledger verifiers, SLH-DSA anchors, KMS/HSM signing backends. Commits 4bf24e9 and 9692a74.
