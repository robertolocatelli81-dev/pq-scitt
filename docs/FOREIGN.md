# Statements and receipts made by others: rules (0.6.0)

`pq-scitt verify` reads only the exports of this package, a closed profile, and has not changed. `pq-scitt
verify-statement` reads a Transparent Statement that another implementation made and another log registered. It is a
verifier only: nothing here registers a statement, contacts a service or fetches a key.

Read on 2026-12-29: RFC 9942 with its errata 9316, 9317 and 9386 (all "Reported"), RFC 9943, RFC 9964, RFC 9995,
RFC 9360, RFC 10103, draft-ietf-scitt-receipts-ccf-profile-08 (an Internet-Draft, expires 2027-06-20), the did:x509
method version 0 (microsoft/did-x509, a draft of its authors, commit 38405b99).

## The message

1. **Input**: one COSE_Sign1 with tag 18. Its receipts are in the unprotected header (label 394) or given as files with
   `--receipt`, 1 to 16 in all. The CWT Claims (label 15) of the statement must have `iss` and `sub`, text.
2. **Encoding**: map keys in any order, lengths not in the shortest form, other tags and floats are read, because others
   write them and the signature is over the bytes received. A key repeated in a map, bytes after the item, an indefinite
   length, more than 4 MiB or 16 levels are refused. A label present in both headers is refused (RFC 9052 §3).
3. **Keys** come from the caller, never from the message: a COSE Key Set, which is what a service answers at
   `/.well-known/scitt-keys` (RFC 10103), one COSE_Key, or PEM public keys. A file with a private part, two keys with one `kid`, or
   one key that is not admitted is refused whole (exit 2). A signature under a key may only declare the algorithms of that
   key: P-256 ES256 and ESP256; P-384 ES384 and ESP384; P-521 ES512 and ESP512; RSA from 2048 bits PS256, PS384 and
   PS512; Ed25519 EdDSA and Ed25519; ML-DSA-44, -65 and -87 their own. A key is taken by `kid`; without a `kid` in the
   message, or in the key, only when a single key was given. RSA and Ed25519 keys pass the checks of the rest of this package.
4. **Header labels**: `crit` with a label this verifier does not know is refused (RFC 9052 §3.1). Any other unknown label
   is accepted, as RFC 9052 has it, and listed in the answer under `not_applied`, for instance `ccf.v1`. `alg` must be in
   the protected header.

## Receipts

5. Three outcomes for each receipt. **Verified**. **Not checked**: a verifiable data structure other than 1 and 2, an
   algorithm outside rule 3, or no key given for its `kid`; the reason is in the answer. **Wrong**: anything else that
   does not hold. One wrong receipt refuses the statement, even beside a verified one. At least one must be verified. What
   can be proved wrong is said before what is missing.
6. `vds` 1, RFC9162_SHA256 (RFC 9942 §5): inclusion proofs only; every proof of the receipt must lead to one root. The entry
   that the log hashes as its leaf is the statement as registered: the bytes received, tag included, with an empty
   unprotected header (RFC 9943 §7 and RFC 9942 do not fix this for every log). `--entry statement-sha256` is
   for a log whose entry is the SHA-256 of those bytes, as scitt-cose does; the caller must know which one the log uses.
   An empty path is read as a tree of one leaf (erratum 9386). The tree size and the leaf index are not under the
   signature (erratum 9316): only the root is, and the answer does not repeat them.
7. `vds` 2, the CCF ledger (the draft above; IANA has not assigned the number yet): leaf of three elements with the
   sizes of the draft, the data hash equal to the SHA-256 of the entry of rule 6, the path folded as the draft says. Every
   inclusion and consistency proof of the receipt must lead to one root. The payload must be detached.
8. With `--ts-iss NAME` every verified receipt must have that `iss`. Without it, a receipt without CWT Claims is accepted:
   the key that verified it is the identity of the log. An `iat`, when the receipt has one, is a time (RFC 8392 §2: an
   integer or a floating-point number, here from 0 to the end of the year 9999; a fraction is dropped): anything else
   is `cwt_fuori_profilo`, not «no time», because rule 10 would then judge the certificates now.

## Issuer

9. One of three, and the caller must choose: `--issuer DID`, `--issuer-keys FILE`, `--receipt-only`. The last one does not check the
   signature of the statement and its verdict is `RECEIPT_ONLY`, never `PASS`: a receipt says that the log registered these
   bytes; whether it checked the issuer is its policy.
10. `--issuer DID`: `iss` must be exactly that did:x509, `x5chain` (label 33, protected) an array of 2 to 10 certificates, leaf first,
   each signed by the next. Every certificate is valid at the earliest `iat` of the verified receipts, or now when none
   states one; SHA-256, SHA-384 or SHA-512; keys as in rule 3. Issuers are CAs with keyCertSign and hold their path
   length; the leaf, when it has a keyUsage, has digitalSignature. `x5t` (label 34), when there, is the hash of the leaf.
   Name constraints, and a critical extension outside basicConstraints, keyUsage, extKeyUsage and subjectAltName, are not
   applied by this verifier: `x5chain_not_supported`, which says that nothing was found wrong and that the issuer is not
   established; a chain, a DID or a signature that is wrong is said first. The time comes from the log: who holds the log's key chooses it. **Revocation is not checked** (no CRL, no OCSP).
11. The DID: the fingerprint is that of a certificate above the leaf, and every predicate holds for the leaf. `subject`,
   `san` (email, dns, uri and the registered `othername`, the Fulcio username 1.3.6.1.4.1.57264.1.7), `eku`,
   `fulcio-issuer` (extension .1, raw UTF-8) and the 17 fields of `fulcio` (.8 to .24, one DER UTF8String each) are read as the
   specification fixes them: compared exactly, a selected extension that is absent or malformed is a refusal, a critical one of
   that arc refuses the chain. Any other predicate, field or type of alternative name is `did_x509_invalid`, and so is
   a DID URL (`#`, `?`, `/`). A `fulcio` field other than `issuer` means something only beside `fulcio:issuer`: the
   specification asks for both, and this verifier does not add it to the DID you give.

## Content

12. A hash envelope (RFC 9995: label 258, with 259 and 260, only in the protected header, no label 3): the payload has the length
   of its hash (SHA-256, SHA-384 or SHA-512), and with `--payload FILE` the content must have that hash. Without it the answer says
   `hash, content not given`. A detached payload needs `--payload`. An attached one is compared when it is given.

## Answer

JSON. `verdict`: `PASS` (exit 0), `RECEIPT_ONLY` (exit 0), `REFUSED` with `reason` and `detail` (exit 1; exit 2 when a file
or an option cannot be used). `PASS` says that a key trusted by the caller signed these bytes and that a log whose key the
caller trusts has registered them. It does not say that the content is true, that the log is honest (no witnesses, no
consistency with an earlier state) or that the certificate had not been revoked.

## Measured

On 2026-12-29, with `tests/test_foreign.py` (files of others: see `NOTICE`):

| Data | Result |
|---|---|
| microsoft/scitt-ccf-ledger, a statement registered in Microsoft's ledger `esrp-cts-cp.confidential-ledger.azure.com` and one of a test ledger | both PASS, issuer checked |
| the 5 altered copies of that repository | all refused, for the alteration each one has |
| scitt-cose v1, 5 cases | 2 valid PASS, 3 invalid refused; for `fail-unsupported-vds` the reason differs: that suite expects vds 2 to be unknown, here it is read and the proof has not its form |
| did:x509, 227 cases of its repository (not copied here: the CI job `foreign` downloads them) | 120 invalid all refused: 115 found wrong, 5 as `x5chain_not_supported` (name constraints and an unknown critical extension, which this verifier does not apply, so it cannot say that they are violated); of 107 valid 102 accepted, 5 refused: name constraints and critical certificate policies (`x5chain_not_supported`), two DID URLs with a fragment (`did_x509_invalid`), a leaf with keyAgreement only, which may not sign a statement (`x5chain_invalid`) |
