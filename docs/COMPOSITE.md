# Composite signature ML-DSA-65 + ECDSA P-384: rules (0.4.0, table of algorithms version 2)

Status: in pq-scitt 0.4.0; the table of rule 5 grew in 0.6.0. Sources read on 2026-12-18, ETSI TS 119 312 on 2026-12-29.

## Why

An export signed with Ed25519 alone rests on an algorithm that NIST IR 8547 (final, October 2026,
doi:10.6028/NIST.IR.8547), Table 2, lists as "Deprecated after 2030, Disallowed after 2035". An export signed with
ML-DSA-65 alone rests on an algorithm standardised in 2024 (FIPS 204). A composite signature is valid only if both parts
are (RFC 10073 §3.3): who forges it has to break both. It is the form for a statement that has to be believed for
twenty years. ETSI TS 119 312 V2.2.1 (2026-12), Table 3.3, lists "ECDSA (P-256/P-384)" with "ML-DSA-65" among its
recommended hybrid combinations, and clause 6.4.1 says that "rejection of either component shall cause the overall
signature verification to fail"; its Note 2 names RFC 10073 for certificates. That table is for CAdES, XAdES and PAdES,
not for COSE. Two exports with registered numbers instead of one composite: `docs/PAIR.md`.

## The algorithm

1. The signature algorithm is `id-MLDSA65-ECDSA-P384-SHA512` of RFC 10073 ("Composite Module-Lattice-Based Digital
   Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure", Proposed Standard, November 2026), OID
   1.3.6.1.5.5.7.6.46, used in COSE as `draft-ietf-jose-pq-composite-sigs-07` (2026-11-23, a working-group draft,
   expires 2027-05-27) section 4.1 says for its `ML-DSA-65-ES384`:
   - the message `M` is the `Sig_structure` of RFC 9052 §4.4, as for every other algorithm of this profile;
   - `M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA65-ECDSA-P384-SHA512" || 0x00 || SHA-512(M)`: the
     application context is empty, so the length byte is 0x00;
   - the signature is the 3309 bytes of ML-DSA-65 over `M'`, with the label as the ML-DSA context, then the ECDSA
     signature over `M'` with SHA-384, a DER `Ecdsa-Sig-Value`;
   - the public key is the 1952 bytes of ML-DSA-65 then the uncompressed P-384 point (97 bytes): 2049 bytes; the
     private key is the 32-byte ML-DSA seed then the 64-byte `ECPrivateKey` without `publicKey`: 96 bytes.
2. Stricter than RFC 10073, for this profile only: the ECDSA part has `s` at most half the group order ("low-s"), when
   signing and when verifying. With `(r, n - s)` anyone can write a second valid signature for the same message, and so
   a second Signed Statement with other bytes; here there is one. A signature with the other `s` is refused
   (`firma_composita_s_alta`), and the vectors of RFC 10073 are checked by the function without this rule.

## The number

3. The IANA registry "COSE Algorithms" (last updated 2026-11-13, read on 2026-12-18; `algorithms.csv` sha256
   `981f3d1f0b98e4bd66e0b3dfbe4e00113d8e429b3ce540bfd78324803aad3e78`) has no composite algorithm. The draft asks for
   -56 ("TBD (request assignment -56)", section 7.2.3). In the registry
   -256 to -54 are "Unassigned" and the integers "less than -65536" are "Reserved for Private Use". (In -05 of the
   draft the request for -56 was under `ML-DSA-87-ES384`; in -07 it is under `ML-DSA-65-ES384`.)
4. This profile uses the private-use number **-65556** for the algorithm of rule 1. It is not -56 and never will be: a
   file written today with -56 could be read tomorrow as another algorithm.
5. The meaning of a number is part of the profile, in a table that only grows:

   | table version | `alg` | algorithm | since |
   |---|---|---|---|
   | 1 | -19 | Ed25519 (RFC 9864) | 0.1.0 |
   | 1 | -8 | EdDSA, here Ed25519 only (RFC 9053; deprecated by RFC 9864) | 0.1.0 |
   | 1 | -49 | ML-DSA-65, empty context (RFC 9964) | 0.1.0 |
   | 1 | -65556 | rule 1 and rule 2 of this document | 0.4.0 |
   | 2 | -48 | ML-DSA-44, empty context (RFC 9964): 1312-byte key, 2420-byte signature | 0.6.0 |
   | 2 | -50 | ML-DSA-87, empty context (RFC 9964): 2592-byte key, 4627-byte signature | 0.6.0 |
   | 2 | -51 | ESP384, ECDSA on P-384 with SHA-384 (RFC 9864): the key is the uncompressed point (97 bytes), the signature `r` and `s`, 48 bytes each, with low `s` as in rule 2 (`firma_ecdsa_s_alta`) | 0.6.0 |

   An entry is never changed or removed. An export under `omega-scitt/1` or `omega-scitt/2` that carries -65556 means
   rule 1 for as long as these profiles are read. A version older than a row refuses its number (`alg_non_atteso`). Keys
   for the rows of version 2: `file:` (PEM PKCS #8; for ML-DSA also the 64 hexadecimal digits of the seed) or
   `--effimere`; the KMS and HSM schemes refuse them.
6. When IANA registers a number for `ML-DSA-65-ES384` and the document that registers it describes the algorithm of
   rule 1, that number becomes a new row of the table, in a new table version. New exports use it; the exports with
   -65556 stay valid and are verified as before. The two numbers are two algorithms for the verifier: a statement
   signed under one is not accepted under the other (`alg_non_atteso`), and the number is inside the protected header,
   under the signature. If the registered algorithm differs from rule 1 in any byte, it is a new algorithm with its
   own code, and -65556 stays what it is.
7. A verifier outside this project does not know -65556: for it the export is signed with an unknown algorithm. That
   is the cost of rule 4 until rule 6 applies; `--alg -49` and `--alg -19` remain.

## Keys

8. `file:` key: 192 hexadecimal digits, the 96 bytes of rule 1, in a file with the permissions of every key file.
   PEM is not read for this algorithm (RFC 10073 §5 defines a PKCS #8 form; not implemented here). `--effimere` makes
   new keys. The KMS and HSM schemes are refused with -65556: none of the backends of `pq_scitt/kms.py` signs both
   parts over `M'` today.
9. The two component keys are made together and used only together (RFC 10073 §9.3): this code never takes a key of
   an Ed25519 or ML-DSA-65 export as a part of a composite one.

## What the verifier refuses

A key that is not 2049 bytes or whose point is not on P-384; a signature shorter than 3309 + 8 or longer than
3309 + 104 bytes; an ECDSA part that is not DER (`firma_lunghezza`, `firma_statement`, `firma_receipt`, ...: the reasons
of the other algorithms); an ECDSA part with high `s` (`firma_composita_s_alta`); either part that does not verify.

## Twenty years

- The receipt and the statement under -65556 hold while ML-DSA-65 or ECDSA P-384 holds.
- The time-stamp of an export (docs/TIMESTAMP.md) is an RFC 3161 token signed with RSA or ECDSA: by the schedule of
  NIST IR 8547 it is not a proof after 2035 unless it is renewed before. The renewal (a new token over the data and
  the earlier tokens, after RFC 4998 §5.2) is the rule "A window of time and its renewal" of omega-nucleo-comune
  (rule of 0.6.0, copied here with 0.7.0): since pq-scitt 0.4.0, `pq-scitt timestamp renew-request | renew-attach`
  and `renewal.json` (docs/TIMESTAMP.md, "Renewal").
- `kid` is the first 16 bytes of SHA-256 of the public key, as for the other algorithms.
