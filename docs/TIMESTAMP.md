# Time-stamp of an export: rules (0.3.0; renewal 0.4.0; path 0.5.0; certificates named by the token 0.6.0)

An export says when it was signed (`iat`) on the signer's word. With a time-stamp token of a third party (RFC 3161), put
in the export as RFC 9921 says, the verifier knows a time at which the signatures already existed.

## What is stamped

1. Mode: only CTT ("COSE, then timestamp", RFC 9921 §2.1): header parameter `3161-ctt`, label 270, a CBOR byte string
   with the DER time-stamp token, in the **unprotected** header of the receipt of leaf 0 (`ts_000000.cose`).
2. The message imprint is the hash of the CBOR-encoded `signature` field of that receipt, heading bytes included
   (RFC 9921 §3.1.1). `timestamp request` asks for SHA-512; the verifier accepts SHA-256, SHA-384 and SHA-512.
3. One token covers the export: the signature of that receipt is over the Merkle root, and every leaf holds a signed
   statement with its signature. The receipts of the other leaves are signatures over the same root; their own existence
   at that time is not proven, and nothing rests on it.

## What the verifier does

4. `--tsa-ca FILE` (PEM, the trust anchors of the TSA, chosen by the verifier) makes the token **required**: missing =
   `marca_assente`. Without `--tsa-ca` an export that carries a token is refused, never read as if it were not there.
5. A token anywhere else (a statement, the receipt of another leaf) and `3161-ttc` (label 269, the token over the
   payload) are refused. A token over the payload says nothing about when the signature was made (RFC 9921 §5.1).
6. The token: DER only; one signer; `message-digest` and `content-type` attributes; the ESS signing-certificate
   attribute names the signer's certificate, and what it names after it limits the path (rule 6c); signature RSA PKCS#1 v1.5 (2048 bits or more) or ECDSA on P-256, P-384 or
   P-521 with SHA-256, SHA-384 or SHA-512; the certificate has the critical extended key usage time-stamping and no
   other. Its certification path is the one of rule 6a, and every key of it is admitted by rule 6b. The certificates
   are read by the `cryptography` library, which admits some encodings that are not DER; the rest of the token is read
   here. Reasons: `marca_fuori_forma`, `marca_impronta`, `marca_non_valida`.

   **6a, the path** (version 0.5.0; what 0.4.0 did is in the table below). It goes from the signer to an anchor of
   `--tsa-ca` through the certificates of the token, with at most 8 issuers, the anchor included. An anchor is an
   issuer: the TSA's own certificate given as an anchor is not accepted. Every certificate of the path, the anchor
   included:
   - is valid **at the time of the token**, not today;
   - has no critical extension outside basicConstraints, keyUsage and extKeyUsage, and no name constraints, critical
     or not: this verifier does not apply them, so it refuses them;
   - is signed with SHA-256, SHA-384 or SHA-512, the anchor excepted: its own signature is not verified, nothing rests
     on it.

   Every issuer, the anchor included, is a CA (basicConstraints); its keyUsage, when there is one, has keyCertSign; its
   extKeyUsage, when there is one, critical or not, has time-stamping or anyExtendedKeyUsage; its path length, when
   there is one, is not less than the number of intermediate certificates below it, self-issued ones not counted
   (RFC 5280 §4.2.1.9 and §6.1.4 (l); self-issued: subject and issuer hold the same attributes with the same text, so a
   name that differs only in case, which §7.1 calls the same, is counted).

   Of the paths that satisfy all this the verifier takes a shortest one; it finds one whenever there is one, except
   that one token has a bounded number of RSA keys tested (6b).

   The anchor is held to these rules by choice. For RFC 5280 (May 2008, Proposed Standard, read with its errata on
   rfc-editor.org on 2026-12-24) an anchor is information, a name and a key (§6.1.1 (d)), and a self-signed certificate
   that carries it is not part of the path (§6.1); on what else the certificate says, §6.2 as replaced by RFC 6818 §4
   leaves implementations "free to make use of any additional information that is included in a trust anchor
   representation, or to ignore such information". A limit written in the anchor and ignored without a word is what
   this verifier does not do: it applies it or refuses.

   RFC 5280 gives no rule on the extKeyUsage of an issuer ("In general, this extension will appear only in end entity
   certificates", §4.2.1.12); the one above is this verifier's, since 0.5.0. Why: a CA whose certificate limits it to
   other purposes, TLS servers for example, does not certify a time-stamping authority. Measured on 2026-12-24 on a
   path whose intermediate, or whose anchor, has an extKeyUsage of serverAuth only, the TSA's certificate being right:
   Go's crypto/x509 (1.27.5), asked for time-stamping, refuses it ("certificate specifies an incompatible key usage");
   `openssl verify -purpose timestampsign` (3.0.22) accepts it. On x509-limbo the rule refuses 5 cases the suite expects
   refused and 0.4.0 accepted, and 15 chains of TLS servers the suite expects accepted (for serverAuth, not for
   time-stamping). None of the 148 roots of a Debian 12 system store (ca-certificates 20250419~deb12u2) has such an
   extKeyUsage.

   | | 0.4.0 | 0.5.0 |
   |---|---|---|
   | anchor not valid at the time of the token | accepted | refused |
   | anchor with an extension not applied (critical) or name constraints | accepted | refused |
   | path length of the anchor exceeded | accepted | refused |
   | self-issued intermediate under a path length | counted | not counted |
   | issuer with an extKeyUsage without time-stamping | accepted | refused |
   | a certificate that can be reached by several branches | tried once, a valid path could be missed | every path within the bounds |

   **6c, the certificates the token names** (0.6.0; up to 0.5.0 only the first was read). The text in force is
   RFC 5035 §3 for `signing-certificate-v2` (§5 says the same for `signing-certificate`; RFC 5816 lets a token carry
   either): «The first certificate identified in the sequence of certificate identifiers MUST be the certificate used
   to verify the signature», and «If more than one certificate is present, subsequent certificates limit the set of
   certificates that are used during validation. Certificates can be either attribute certificates (limiting
   authorizations) or public key certificates (limiting path validation). […] If only the signing certificate is
   present in the sequence, there are no restrictions on the set of certificates used in validating the signature».
   Here, when a token names more than one certificate, in each attribute that does:

   1. every certificate of the path of rule 6a that is not an anchor of `--tsa-ca` is named (by its hash and, when
      the id has one, by issuer and serial number). This is the sentence of the RFC. That sentence has no «MUST», and
      it does not say whether the anchor is among the certificates «used during validation»: leaving the anchor free,
      named or not, is this verifier's reading.
   2. every id after the first names a certificate of that path, the anchor included. This is **not** in the text of
      the RFC: it is what its erratum 6566 proposes («all certificates referenced there MUST be part of the signature
      validation chain»; reported 2021-04-29, held for document update on 2025-04-03, so not part of the RFC; the
      same proposal for RFC 2634, erratum 6562, was rejected the same day with the note that RFC 5035 offers a
      replacement for that section) and what `openssl ts -verify` 3.0.22 does. It is taken here as this verifier's rule.

   It is rule 10 of "A check by openssl" of omega-nucleo-comune 0.11.1 (`pq_scitt/_nucleo/rfc3161.py`, `token_problem`),
   the same code in every work that uses it. The path is looked for among the certificates the token names: when the
   token or `--tsa-ca` hold two certificates of one issuer, or an intermediate that is an anchor too, their order does
   not count. What a token names above an anchor that is an intermediate is not used, and agrees when it is in the token
   and each one signed the one below. The issuerSerial of an id holds one directoryName (RFC 5035 §4: «MUST contain only the issuer name from the
   certificate encoded in the directoryName choice»), compared as RFC 5280 §7.1 says; up to 0.5.0 the signer's could hold
   others beside it, and was compared by its bytes. At most 8 ids after the
   signer's in one attribute, a repeated one counted each time: a limit of this verifier, not of the RFC.

   The order is free. Otherwise `marca_non_valida`, or `marca_fuori_forma` for an attribute that cannot be read. Read on 2026-12-29 at rfc-editor.org: RFC 5035 and RFC 5816 are
   not updated nor obsoleted, and no verified erratum touches these sentences.

   Up to 0.5.0 a token of a TSA under your anchors that named a certificate outside its path was accepted, and
   `openssl ts -verify` (3.0.22) refuses it. Only the TSA can make one, since the attribute is signed.

   **Where this verifier and OpenSSL 3 differ, on purpose.** A list that names some issuers of the path and not all
   of them is accepted by `openssl ts -verify` 3.0.22 and refused here, by point 1 (the test
   `test_a_list_that_leaves_out_an_issuer_is_refused_here_and_not_by_openssl_3` keeps it so). Of 22 tokens made for
   this comparison, 3 are of this kind; on the other 19 the two agree. The other way, OpenSSL builds one path and then
   looks at the names: with two certificates of one issuer it refuses, by their order, a token that is accepted here.

   Measured on 2026-12-29 on the 1 249 distinct tokens of real TSAs found on one machine: 301 that name more than
   one certificate (300 of Sectigo with three, one of ACCV with two), judged with the anchors of a Debian 12 system
   store (ca-certificates 20250419~deb12u2), all verify with `openssl ts -verify`, with 0.5.0 and here. Each of them
   names every issuer of its path: no real token with a partial list was found, so point 1 is tried on made tokens
   only. With the self-signed twin of a named cross-certificate as the only anchor such a token is refused by point
   2 (tried on a made token, not on a real one): the anchor to give is the one the named path
   ends in.

   **6d, the extensions of the token** (0.6.0). A critical extension of the TSTInfo is refused, `marca_non_valida`,
   qcStatements (ETSI EN 319 422 V1.1.1, §9.1) too, as in 0.5.0. The refusal is a choice of this verifier: RFC 5280
   §4.2 asks it of a certificate, and RFC 3161 §2.4.2 says that requesters «are not mandated to understand the
   semantics of any extension» of a token. What 0.6.0 changes: an extension that writes `critical` as FALSE, which
   DER does not do, is accepted (0.5.0 refused every extension that wrote the field), and an extension that is not
   in the form of RFC 5280 §4.1 (an identifier that is not DER, a `critical` that is not a BOOLEAN of one octet, 00
   or FF, a value that is not an OCTET STRING) is `marca_fuori_forma`. The `ordering` of the TSTInfo written as
   FALSE is refused, `marca_fuori_forma`, as in 0.5.0.

   **6b, the keys** (since 0.4.0 of every certificate of the path; 0.3.0 checked only the TSA's). RSA of 2048 bits or
   more, or ECDSA on P-256, P-384 or P-521, **and** admitted by rule 6 of "A check by openssl" of omega-nucleo-comune
   0.11.1 (`path_key_problem`, after ECCG Agreed Cryptographic Mechanisms v3.0, ETSI TS 119 312 V2.1.1 and EU DSS
   6.5.2) on the day of the check (`verify`: the day of the clock; `verifica_token(..., adesso)` and
   `verifica_cartella(..., adesso=)`: the day of `adesso`): RSA of 3000 bits or more on every day, RSA of 2048 to 2999
   bits only before 2029-01-01 (up to 2028-12-31), and an RSA exponent odd with 2^16 < e < 2^256. Since 0.5.0, on every
   day: an RSA modulus of 8192 bits at most that passes tests 3 to 5 of NIST SP 800-89 §5.3.3 (odd, no factor under 752,
   not a prime, not a power); 0.4.0 did not ask it. Under a prime modulus anyone can compute the private key: 0.4.0
   accepted a token whose anchor was an RSA key with a prime modulus, 0.5.0 refuses it (`rsa_key` in the detail). One
   token has RSA keys tested up to a sum of 1024, where each certificate reached with an RSA key counts
   (bits / 1024, rounded up)^3: two of 8192 bits, sixteen of 4096; beyond it a key is not admitted. A key is taken only
   when both rules take it. An issuer whose key is not admitted on that day is skipped when the path is built, so
   another certificate of the same name can complete it.
7. T = genTime plus the accuracy of the token (an accuracy not stated counts as 0), rounded up to the second: the time
   the verifier prints. An accuracy of 2^31 seconds or more is refused (`marca_fuori_forma`). Profile 2:
   an `iat` after T is refused (`iat_dopo_marca`); T after the end of the validity of a key is refused
   (`chiave_fuori_validita`): the token does not prove that the signature was made while the key was valid.
8. `--revocata KID@YYYY-MM-DDTHH:MM:SSZ`: the key is revoked from that second on. Its signatures pass only with a token
   whose T is before it; without a token, or with a later one, `chiave_revocata`. `--revocata KID` without a time, and
   the keys revoked by the policy of the export, are refused whatever the token says.

## What it does not prove

- Not the time of the signature: only that it existed **at T**. A signature may be older than its `iat` says.
- The revocation of the TSA's certificate is not checked. The TSA's signature is RSA or ECDSA: an attacker with a
  quantum computer, or with the TSA's key, can make tokens with any time.
- The header is unprotected: whoever holds the export can take the token out or put a later one in (RFC 9921 §5). With
  `--tsa-ca` a missing token is a refusal; a later valid token passes, with its later time.
- Whether a token is *qualified* (eIDAS) is not checked.

This package contacts no TSA: `timestamp request` writes the request, the user sends it, `timestamp attach` checks the
reply and writes a new folder with the files of the export: an entry that is not a regular file of at most 4 MiB (a
folder, a pipe, a link to a device) is a refusal, and nothing is left behind.

## Renewal (0.4.0)

The token's signature is RSA or ECDSA, disallowed after 2035 by NIST IR 8547. A renewal adds, before that, a new
token over the data and every earlier token: the rule "A window of time and its renewal" of omega-nucleo-comune
(format `omega-renewal/1`, after RFC 4998 §5.2 in the form that hashes the data again, and §5.3 step 2; RFC 4998 is a
Proposed Standard of August 2007, read on rfc-editor.org on 2026-12-21). Its code is `pq_scitt/_nucleo/longterm.py`,
copied unchanged.

9. The document is `renewal.json` in the folder of the export, strict JSON of that format. Its data is the CBOR-encoded
   `signature` field of the receipt of leaf 0 (rule 2): link 0 is a token over it, as the token of the receipt is;
   each later link stamps H(domain ‖ H(data) ‖ H(every earlier token)) with SHA-384 or SHA-512 (a renewal over
   SHA-256 is refused). Every link's kind is `rfc3161`.
10. `timestamp renew-request FOLDER FILE [--hash sha384|sha512]` writes the request for the next link (SHA-512 by
    default); when the folder has no `renewal.json` yet, link 0 is the token of the receipt. `timestamp renew-attach
    FOLDER REPLY --tsa-ca PEM` adds the token of the reply as the next link and writes `renewal.json` only if the whole
    document verifies at the time of the clock and is at most 4 MiB, the most `verify` reads; otherwise
    `rinnovo_non_valido` and the folder is as it was. A `renewal.json.new` already in the folder (a renewal interrupted)
    is a refusal: nothing is written through it.
11. `verify --tsa-ca PEM` reads `renewal.json` when it is in the folder, never ignores it, and verifies every link with
    the same anchors at the time of the clock. A link holds when its token passes rule 6 over its own imprint with the
    hash of its link; T of rule 7 is its time. The registry of omega-nucleo-comune (`omega-registry/1`) must name every
    signature of the token and of each certificate up to the anchor: RSA of 2048 bits or more (RS256, RS384, RS512),
    ECDSA only with the hash of its curve (ES256 on P-256, ES384 on P-384, ES512 on P-521). A signature it cannot name
    (for example ECDSA on P-384 with SHA-256, which rule 6 accepts) makes the link fail. Each link must be followed by
    the next one in a year in which none of its algorithms is disallowed (`renewed_too_late`), and the last one must
    not be disallowed now (`expired`). Since 0.4.0 the keys of rule 6b follow the same order: the keys of the path of
    link n are judged on the day of T of link n+1 (`renewed_too_late: links[n]` when one is not admitted then; the
    token of the receipt, when it is link 0, is judged so and not on the day of the check), those
    of the last link on the day of the check (`expired: links[n]`). A path of RSA of 2048 bits is thus renewed by
    2028-12-31 at the latest, and the year by which to renew is never later than the last year in which every key of
    the last link's path is admitted (2028 for RSA of 2048 bits). The output adds the number of links, the upper bound (T of link 0), the time of
    the last link and the last year by which to renew. Refused: `rinnovo_non_valido` with the reason of
    omega-nucleo-comune (`bad_stamp: links[1]`, `unknown_key: document`, ...); a `renewal.json` without `--tsa-ca`, or
    one that is not a regular file or is larger than 4 MiB, is refused. Without `renewal.json` the verifier does what it did in 0.3.0.

What the renewal does not prove: that the TSA's clock was right, or anything once a link was renewed too late. The
anchors are the same for every link: a later TSA under another root needs that root in the same PEM file. The
container is JSON, not the ASN.1 `EvidenceRecord` of RFC 4998: a record of another tool is not read.
