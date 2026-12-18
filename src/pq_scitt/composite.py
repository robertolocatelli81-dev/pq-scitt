#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pq_scitt/composite.py — the composite signature id-MLDSA65-ECDSA-P384-SHA512 of RFC 10073 (docs/COMPOSITE.md).

Written from RFC 10073 (Proposed Standard, November 2026): section 2.2 (prefix), 3.2 (Sign), 3.3 (Verify),
4.1-4.3 (serialisations), 6 (label, OID). One algorithm, closed: exact lengths, an uncompressed point on P-384, an
ECDSA signature in DER and nothing else. `verifica` is section 3.3 as it is; `verifica_profilo` adds the rule of this
profile that `s` of the ECDSA part is at most half the group order (docs/COMPOSITE.md, rule 2).

Dependencies: `cryptography` with ML-DSA (>= 48)."""
from __future__ import annotations

import hashlib
import os
from typing import Optional

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

NOME = "id-MLDSA65-ECDSA-P384-SHA512"
OID = "1.3.6.1.5.5.7.6.46"
PREFISSO = b"CompositeAlgorithmSignatures2025"            # RFC 10073 §2.2
ETICHETTA = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512"          # RFC 10073 §6
MLDSA_PUB, MLDSA_FIRMA, MLDSA_SEME = 1952, 3309, 32
P384_PUNTO = 97                                           # 0x04 || x || y
ECDSA_MIN, ECDSA_MAX = 8, 104                             # DER Ecdsa-Sig-Value of P-384: two integers of 1 to 49 bytes
LUNGHEZZA_PUB = MLDSA_PUB + P384_PUNTO                    # 2049
FIRMA_MIN, FIRMA_MAX = MLDSA_FIRMA + ECDSA_MIN, MLDSA_FIRMA + ECDSA_MAX
# RFC 10073 §4.2: ECPrivateKey (RFC 5915) in DER, version 1, the 48-byte scalar, parameters [0] = secp384r1
# (1.3.132.0.34), no publicKey. With those members the DER has one layout: compared byte for byte, not parsed.
_EC_TESTA = bytes.fromhex("303e020101" "0430")
_EC_CODA = bytes.fromhex("a007" "06052b81040022")
LUNGHEZZA_PRIV = MLDSA_SEME + len(_EC_TESTA) + 48 + len(_EC_CODA)      # 96
ORDINE_P384 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
MOTIVI = ("ctx", "chiave", "firma_lunghezza", "firma_der", "mldsa", "ecdsa", "s_alta", "tipo")


class ErroreComposita(ValueError):
    pass


def m_primo(messaggio: bytes, ctx: bytes = b"") -> bytes:
    """M' = Prefix || Label || len(ctx) || ctx || SHA-512(M) (RFC 10073 §3.2 step 2)."""
    return PREFISSO + ETICHETTA + bytes([len(ctx)]) + ctx + hashlib.sha512(messaggio).digest()


def _s_alta(parte_ecdsa: bytes) -> bool:
    _, s = decode_dss_signature(parte_ecdsa)
    return s > ORDINE_P384 // 2


def verifica(pub, messaggio, firma, ctx=b"") -> Optional[str]:
    """Composite-ML-DSA.Verify of RFC 10073 §3.3: None when both parts verify, otherwise a reason of MOTIVI."""
    if any(type(x) is not bytes for x in (pub, messaggio, firma, ctx)):
        return "tipo"
    if len(ctx) > 255:
        return "ctx"
    if len(pub) != LUNGHEZZA_PUB:
        return "chiave"
    if not FIRMA_MIN <= len(firma) <= FIRMA_MAX:
        return "firma_lunghezza"
    parte_ml, parte_ec = firma[:MLDSA_FIRMA], firma[MLDSA_FIRMA:]
    try:
        chiave_ml = mldsa.MLDSA65PublicKey.from_public_bytes(pub[:MLDSA_PUB])
        chiave_ec = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), pub[MLDSA_PUB:])
    except (ValueError, UnsupportedAlgorithm):
        return "chiave"
    if pub[MLDSA_PUB] != 4:                 # the uncompressed form only (§4.1); a compressed point has another length
        return "chiave"
    try:
        r, s = decode_dss_signature(parte_ec)
    except ValueError:
        return "firma_der"
    # DER and nothing else (§4.3): the one encoding of (r, s), with both in [1, n-1]
    if not (0 < r < ORDINE_P384 and 0 < s < ORDINE_P384) or encode_dss_signature(r, s) != parte_ec:
        return "firma_der"
    mp = m_primo(messaggio, ctx)
    try:
        chiave_ml.verify(parte_ml, mp, ETICHETTA)
    except InvalidSignature:
        return "mldsa"
    try:
        chiave_ec.verify(parte_ec, mp, ec.ECDSA(hashes.SHA384()))
    except InvalidSignature:
        return "ecdsa"
    return None


def verifica_profilo(pub, messaggio, firma) -> Optional[str]:
    """`verifica` with the empty context and the low-s rule of this profile (docs/COMPOSITE.md, rules 1 and 2)."""
    motivo = verifica(pub, messaggio, firma)
    if motivo is None and _s_alta(firma[MLDSA_FIRMA:]):
        return "s_alta"
    return motivo


def _chiavi(priv):
    """(ML-DSA-65 private key, P-384 private key) from the §4.2 serialisation; anything else is ErroreComposita."""
    if type(priv) is not bytes or len(priv) != LUNGHEZZA_PRIV:
        raise ErroreComposita("composite private key: %d bytes (32-byte ML-DSA seed, then ECPrivateKey without "
                              "publicKey, RFC 10073 §4.2)" % LUNGHEZZA_PRIV)
    parte_ec = priv[MLDSA_SEME:]
    if parte_ec[:len(_EC_TESTA)] != _EC_TESTA or parte_ec[-len(_EC_CODA):] != _EC_CODA:
        raise ErroreComposita("composite private key: the ECDSA part is not ECPrivateKey for secp384r1 in DER "
                              "without publicKey")
    d = int.from_bytes(parte_ec[len(_EC_TESTA):len(_EC_TESTA) + 48], "big")
    if not 0 < d < ORDINE_P384:
        raise ErroreComposita("composite private key: the ECDSA scalar is outside [1, n-1]")
    try:
        return mldsa.MLDSA65PrivateKey.from_seed_bytes(priv[:MLDSA_SEME]), ec.derive_private_key(d, ec.SECP384R1())
    except UnsupportedAlgorithm:
        raise ErroreComposita("this cryptography has no ML-DSA-65 (cryptography >= 48 needed)") from None


def genera() -> bytes:
    """A new composite private key: fresh material for each part, never a key used elsewhere (RFC 10073 §3.1, §9.3)."""
    d = ec.generate_private_key(ec.SECP384R1()).private_numbers().private_value
    return os.urandom(MLDSA_SEME) + _EC_TESTA + d.to_bytes(48, "big") + _EC_CODA


def chiave_pubblica(priv: bytes) -> bytes:
    """RFC 10073 §4.1: the 1952 bytes of ML-DSA-65, then the uncompressed P-384 point."""
    m, e = _chiavi(priv)
    return m.public_key().public_bytes_raw() + e.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def firma(priv: bytes, messaggio: bytes, ctx: bytes = b"") -> bytes:
    """Composite-ML-DSA.Sign of RFC 10073 §3.2, with low s in the ECDSA part. The value is verified before it is
    returned: an error, never a signature that does not verify."""
    if type(messaggio) is not bytes or type(ctx) is not bytes:
        raise ErroreComposita("message and ctx are bytes")
    if len(ctx) > 255:
        raise ErroreComposita("ctx: at most 255 bytes (RFC 10073 §3.2 step 1)")
    m, e = _chiavi(priv)
    mp = m_primo(messaggio, ctx)
    r, s = decode_dss_signature(e.sign(mp, ec.ECDSA(hashes.SHA384())))
    if s > ORDINE_P384 // 2:
        s = ORDINE_P384 - s
    valore = m.sign(mp, ETICHETTA) + encode_dss_signature(r, s)
    if verifica(chiave_pubblica(priv), messaggio, valore, ctx) is not None or _s_alta(valore[MLDSA_FIRMA:]):
        raise ErroreComposita("the signature just made does not verify")
    return valore
