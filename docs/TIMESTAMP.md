# Time-stamp of an export: rules (0.3.0)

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
   certificates, within their path length (each certificate is tried once: a chain built to be met again at another
   length can be refused); a critical extension outside basicConstraints, keyUsage and extKeyUsage, or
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
