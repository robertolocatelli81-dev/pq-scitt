# Time-stamp of an export: rules (0.3.0; renewal 0.4.0)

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
   attribute names the signer's certificate; signature RSA PKCS#1 v1.5 (2048 bits or more) or ECDSA on P-256, P-384 or
   P-521 with SHA-256, SHA-384 or SHA-512; the certificate has the critical extended key usage time-stamping and no
   other. The chain goes from the signer to an anchor of `--tsa-ca` through the certificates of the token; every
   certificate below the anchor is valid **at the time of the token**, not today; issuers are CAs that may sign
   certificates, within their path length, with a key of the same kinds as the TSA's (RSA of 2048 bits or more, or
   ECDSA on P-256, P-384 or P-521; since 0.4.0, the anchor included: 0.3.0 checked only the TSA's key) (each certificate is tried once: a chain built to be met again at another
   length can be refused). Since 0.4.0 the key of every certificate of the path, the TSA's, each intermediate's and
   the anchor's, must also be admitted by rule 6 of "A check by openssl" of omega-nucleo-comune 0.8.0
   (`path_key_problem`, after ECCG Agreed Cryptographic Mechanisms v3.0, ETSI TS 119 312 V2.1.1 and EU DSS 6.5.2) on
   the day of the check (`verify`: the day of the clock; `verifica_token(..., adesso)` and
   `verifica_cartella(..., adesso=)`: the day of `adesso`): RSA of 3000 bits or more on every day, RSA of 2048 to 2999
   bits only before 2029-01-01 (up to 2028-12-31), and an RSA exponent odd with 2^16 < e < 2^256. A key is taken only
   when both rules take it. An issuer whose key is not admitted on that day is skipped when the path is built, so
   another certificate of the same name can complete it; a critical extension outside basicConstraints, keyUsage and extKeyUsage, or
   name constraints, is refused because this verifier does not apply them. An anchor is an issuer: the TSA's own
   certificate given as an anchor is not accepted, and the validity of an anchor is not checked. The certificates are
   read by the `cryptography` library, which admits some encodings that are not DER; the rest of the token is read
   here. Reasons: `marca_fuori_forma`, `marca_impronta`, `marca_non_valida`.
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
    not be disallowed now (`expired`). Since 0.4.0 the keys of rule 6 follow the same order: the keys of the path of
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
