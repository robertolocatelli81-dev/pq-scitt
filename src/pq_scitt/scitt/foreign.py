#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pq_scitt/scitt/foreign.py — Transparent Statements and COSE Receipts made by others (`pq-scitt verify-statement`).

The rules are in docs/FOREIGN.md, written before the code; the numbers below are its rules. This is not the profile of
pq_scitt/scitt/verify.py, which reads only the exports of this package and stays as closed as it was.

RFC 9943 (statement and receipt), RFC 9942 (receipts, RFC9162_SHA256), draft-ietf-scitt-receipts-ccf-profile-08 (the CCF
ledger), RFC 9995 (hash envelope), RFC 9360 (x5chain, x5t), RFC 9964 (ML-DSA), RFC 10103 (the COSE Key Set of a
service), did:x509 version 0. No network: the keys are files that the caller trusts."""
from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import sys
import time
from typing import Dict, List, NamedTuple, Optional, Tuple
from urllib.parse import unquote_to_bytes

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509.oid import ExtensionOID, NameOID

from pq_scitt import ed25519_keys
from pq_scitt._nucleo import openssl as nucleo_openssl
from pq_scitt.ledger.standalone import Parser   # the closed command line
from pq_scitt.scitt import cbor, export as sx, timestamp, verify as sv
from pq_scitt.scitt.verify import Esito, _Rifiuto

H_CRIT, H_X5CHAIN, H_X5T, H_HASH_CONTENUTO, H_TIPO_CONTENUTO, H_LUOGO = 2, 33, 34, 258, 259, 260
VDS_CCF, VDP_CONSISTENZA = 2, -2                              # 2 is asked for, not assigned yet (ccf-profile-08, 9.1.1)
CAPITE = frozenset({sx.H_ALG, sx.H_CTY, sx.H_KID, sx.H_CWT, H_X5CHAIN, H_X5T, H_HASH_CONTENUTO, H_TIPO_CONTENUTO,
                    H_LUOGO, sx.H_VDS})                       # labels this verifier applies or repeats in its answer
VOCI = ("statement", "statement-sha256")                      # rule 6: what the entry of an RFC9162_SHA256 log is
MAX_RECEIPT, MAX_CERTI = 16, 10
# COSE algorithm → (hash, signature length of ECDSA or None); the curve or the key type is in _alg_di
_ECDSA = {-7: (hashes.SHA256, 32), -9: (hashes.SHA256, 32), -35: (hashes.SHA384, 48), -51: (hashes.SHA384, 48),
          -36: (hashes.SHA512, 66), -52: (hashes.SHA512, 66)}
_PSS = {-37: hashes.SHA256, -38: hashes.SHA384, -39: hashes.SHA512}
_CURVE = {"secp256r1": (-7, -9), "secp384r1": (-35, -51), "secp521r1": (-36, -52)}
_CRV = {1: (ec.SECP256R1, 32), 2: (ec.SECP384R1, 48), 3: (ec.SECP521R1, 66)}
_MLDSA = {-48: mldsa.MLDSA44PublicKey, -49: mldsa.MLDSA65PublicKey, -50: mldsa.MLDSA87PublicKey}
NOMI = {-7: "ES256", -9: "ESP256", -35: "ES384", -51: "ESP384", -36: "ES512", -52: "ESP512", -37: "PS256", -38: "PS384",
        -39: "PS512", -8: "EdDSA", -19: "Ed25519", -48: "ML-DSA-44", -49: "ML-DSA-65", -50: "ML-DSA-87"}
HASH_CONTENUTO = {-16: "sha256", -43: "sha384", -44: "sha512"}


class Chiave(NamedTuple):
    algoritmi: Tuple[int, ...]      # what a signature under it may declare
    pub: object
    kid: Optional[bytes]


class _NonControllata(Exception):
    """A receipt this verifier cannot judge: reported, neither accepted nor a reason to refuse the others (rule 5)."""
    def __init__(self, motivo: str, dettaglio: str = ""):
        assert motivo in sv.MOTIVI, motivo
        self.motivo, self.dettaglio = motivo, dettaglio


# ------------------------------------------------------------------ keys (rule 3)

def _alg_di(pub) -> Tuple[int, ...]:
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return _CURVE.get(pub.curve.name, ())
    if isinstance(pub, rsa.RSAPublicKey):
        return tuple(_PSS)
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return (sx.ALG_EDDSA, sx.ALG_ED25519)
    return tuple(a for a, t in _MLDSA.items() if isinstance(pub, t))


def _chiave(pub, kid: Optional[bytes], alg: Optional[int], giorno: str) -> Chiave:
    algoritmi = _alg_di(pub)
    if alg is not None:
        algoritmi = tuple(a for a in algoritmi if a == alg)
    if not algoritmi:
        raise ValueError("a key type or algorithm outside the list")
    if isinstance(pub, rsa.RSAPublicKey):
        n = pub.public_numbers()
        problema = nucleo_openssl.rsa_key_problem(n.n, n.e, at=giorno)
        if pub.key_size < 2048 or problema:
            raise ValueError("an RSA key that is not admitted (%s)" % (problema[0] if problema else "under 2048 bits"))
    if isinstance(pub, ed25519.Ed25519PublicKey):
        problema = ed25519_keys.key_problem(pub.public_bytes_raw())
        if problema:
            raise ValueError("an Ed25519 key that is not admitted (%s)" % problema)
    return Chiave(algoritmi, pub, kid)


def _cose_key(m, giorno: str) -> Chiave:
    """COSE_Key (RFC 9052 §7), public and usable to verify. A private part is a refusal: it is not a file to hand out."""
    if not isinstance(m, dict):
        raise ValueError("a key is not a map")
    kty, kid, alg = m.get(1), m.get(2), m.get(3)
    if (2 in m and not isinstance(kid, bytes)) or (3 in m and type(alg) is not int):
        raise ValueError("kid: bstr, alg: int")
    if 4 in m and (not isinstance(m[4], list) or 2 not in m[4]):
        raise ValueError("key_ops without verify")
    if type(kty) is not int or kty not in (1, 2, 3, 7):
        raise ValueError("a key type outside the list")
    if any(k in m for k in {1: (-4,), 2: (-4,), 3: range(-12, -2), 7: (-2,)}[kty]):
        raise ValueError("the private part of a key")
    if kty == 2:
        curva, n = _CRV.get(m.get(-1), (None, 0)) if type(m.get(-1)) is int else (None, 0)
        x, y = m.get(-2), m.get(-3)
        if curva is None or not isinstance(x, bytes) or len(x) != n or not (type(y) is bool or isinstance(y, bytes) and len(y) == n):
            raise ValueError("an EC2 key out of form")
        punto = bytes([2 + y]) + x if type(y) is bool else b"\x04" + x + y
        pub = ec.EllipticCurvePublicKey.from_encoded_point(curva(), punto)
    elif kty == 1:
        if m.get(-1) != 6 or not isinstance(m.get(-2), bytes):
            raise ValueError("an OKP key that is not Ed25519")
        pub = ed25519.Ed25519PublicKey.from_public_bytes(m[-2])
    elif kty == 3:
        n, e = m.get(-1), m.get(-2)
        if not isinstance(n, bytes) or not isinstance(e, bytes) or len(n) > 1024 or len(e) > 32:
            raise ValueError("an RSA key out of form")
        pub = rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big")).public_key()
    else:                                       # AKP, RFC 9964 §3: alg is required
        if alg not in _MLDSA or not isinstance(m.get(-1), bytes):
            raise ValueError("an AKP key without an ML-DSA alg")
        pub = _MLDSA[alg].from_public_bytes(m[-1])
    return _chiave(pub, kid, alg, giorno)


def carica_chiavi(dati: bytes, giorno: Optional[str] = None) -> List[Chiave]:
    """The trusted keys of a file: a COSE Key Set (the answer of /.well-known/scitt-keys of RFC 10103), one COSE_Key, or
    PEM «PUBLIC KEY» blocks. Anything else, one key out of the list included, is ValueError."""
    giorno = giorno or time.strftime("%Y-%m-%d", time.gmtime())
    try:
        if dati.lstrip().startswith(b"-----BEGIN"):
            blocchi = re.findall(rb"-----BEGIN PUBLIC KEY-----[A-Za-z0-9+/=\s]+-----END PUBLIC KEY-----", dati)
            if not blocchi or re.sub(rb"\s", b"", dati) != re.sub(rb"\s", b"", b"".join(blocchi)):
                raise ValueError("PEM «PUBLIC KEY» blocks and nothing else")
            chiavi = [_chiave(serialization.load_pem_public_key(b), None, None, giorno) for b in blocchi]
        else:
            v = cbor.loads_largo(dati)
            voci = v if isinstance(v, list) else [v]
            if not 1 <= len(voci) <= 64:
                raise ValueError("1 to 64 keys")
            chiavi = [_cose_key(m, giorno) for m in voci]
    except UnsupportedAlgorithm:
        raise ValueError("keys_malformed a key this library does not support") from None
    except (ValueError, TypeError, OverflowError) as e:
        raise ValueError("keys_malformed %s" % e) from None
    kid = [c.kid for c in chiavi if c.kid is not None]
    if len(set(kid)) != len(kid):
        raise ValueError("keys_malformed two keys with one kid")
    return chiavi


def _scegli(chiavi: List[Chiave], prot: dict, cosa: str) -> Chiave:
    """The key with the kid of the message. The only key given is taken when the message or the key has no kid."""
    kid = prot.get(sx.H_KID)
    trovate = [c for c in chiavi if kid is not None and c.kid == kid]
    if not trovate and len(chiavi) == 1 and (kid is None or chiavi[0].kid is None):
        trovate = chiavi
    if not trovate:
        raise _NonControllata("kid_ignoto", "%s: %s" % (cosa, "no kid and more than one key" if kid is None
                                                       else "no key given with kid " + kid[:64].hex()))
    return trovate[0]


def _verifica_firma(alg: int, pub, firma: bytes, messaggio: bytes, motivo: str, cosa: str) -> None:
    try:
        if alg in _ECDSA:
            h, n = _ECDSA[alg]
            if len(firma) != 2 * n:
                raise _Rifiuto("firma_lunghezza", cosa)
            pub.verify(encode_dss_signature(int.from_bytes(firma[:n], "big"), int.from_bytes(firma[n:], "big")),
                       messaggio, ec.ECDSA(h()))
        elif alg in _PSS:                       # RFC 8230 §2: MGF1 and salt length of the same hash
            h = _PSS[alg]()
            pub.verify(firma, messaggio, padding.PSS(padding.MGF1(h), h.digest_size), h)
        elif alg in (sx.ALG_ED25519, sx.ALG_EDDSA):
            problema = ed25519_keys.signature_problem(pub.public_bytes_raw(), firma)
            if problema:
                raise _Rifiuto("chiave_ed25519_rifiutata", cosa + " " + problema)
            pub.verify(firma, messaggio)
        else:                                   # ML-DSA, pure and with the empty context (RFC 9964 §4)
            pub.verify(firma, messaggio)
    except UnsupportedAlgorithm:
        raise _Rifiuto("mldsa_non_disponibile", cosa) from None
    except (InvalidSignature, ValueError):
        raise _Rifiuto(motivo, cosa) from None


# ------------------------------------------------------------------ COSE_Sign1 (rules 2 and 4)

class _Messaggio(NamedTuple):
    prot_b: bytes
    prot: dict
    nonprot: dict
    contenuto: Optional[bytes]
    firma: bytes
    foglia: bytes                   # the bytes received, the unprotected header replaced by an empty map


def _apri(dati, cosa: str) -> _Messaggio:
    try:
        v, testa, pezzi = cbor.parti_sign1(dati)
        if not pezzi:
            raise _Rifiuto("non_cose_sign1", cosa)
        prot_b, nonprot, contenuto, firma = v.value
        if (not isinstance(prot_b, bytes) or not isinstance(nonprot, dict) or not isinstance(firma, bytes)
                or not (contenuto is None or isinstance(contenuto, bytes))):
            raise _Rifiuto("forma_cose", cosa)
        prot = cbor.loads_largo(prot_b)
    except cbor.CBORError as e:
        raise _Rifiuto(e.motivo, cosa) from None
    if not isinstance(prot, dict):
        raise _Rifiuto("forma_cose", cosa + " protected header not a map")
    if set(prot) & set(nonprot):                # RFC 9052 §3: a label in both is a malformed message
        raise _Rifiuto("label_repeated", cosa + ": in the protected and in the unprotected header")
    if H_CRIT in nonprot:
        raise _Rifiuto("crit_not_understood", cosa + ": crit outside the protected header")
    if H_CRIT in prot:                          # RFC 9052 §3.1
        crit = prot[H_CRIT]
        if not isinstance(crit, list) or not crit or any(type(c) not in (int, str) or c not in prot for c in crit):
            raise _Rifiuto("crit_not_understood", cosa + ": crit out of form")
        ignote = [c for c in crit if c not in CAPITE]
        if ignote:
            raise _Rifiuto("crit_not_understood", "%s: %s" % (cosa, json.dumps(ignote)[:200]))
    if type(prot.get(sx.H_ALG)) is not int:
        raise _Rifiuto("alg_not_admitted", cosa + ": no integer alg in the protected header")
    if sx.H_KID in prot and not isinstance(prot[sx.H_KID], bytes):
        raise _Rifiuto("forma_cose", cosa + " kid")
    return _Messaggio(prot_b, prot, nonprot, contenuto, firma, testa + pezzi[0] + b"\xa0" + pezzi[2] + pezzi[3])


def _cwt(prot: dict, cosa: str, richiesti: bool) -> dict:
    if sx.H_CWT not in prot and not richiesti:
        return {}
    c = prot.get(sx.H_CWT)
    if (not isinstance(c, dict) or type(c.get(sx.CWT_ISS)) is not str or not 1 <= len(c[sx.CWT_ISS]) <= 8192
            or type(c.get(sx.CWT_SUB)) is not str):
        raise _Rifiuto("cwt_fuori_profilo", cosa + ": iss and sub, text (RFC 9943 §6)")
    return c


# ------------------------------------------------------------------ receipts (rules 5 to 8)

def _elenco_prove(vdp, chiave: int) -> list:
    prove = vdp[chiave]
    if not isinstance(prove, list) or not 1 <= len(prove) <= MAX_RECEIPT or any(not isinstance(p, bytes) for p in prove):
        raise _Rifiuto("vdp_fuori_profilo", "an array of 1 to %d bstr" % MAX_RECEIPT)
    try:
        return [cbor.loads_largo(p) for p in prove]
    except cbor.CBORError as e:
        raise _Rifiuto(e.motivo, "proof") from None


def _h32(v) -> bool:
    return isinstance(v, bytes) and len(v) == 32


def _radice_rfc9162(vdp, voce: bytes) -> bytes:
    if set(vdp) == {VDP_CONSISTENZA}:           # RFC 9942 §5.3.1, not applied here (rule 6)
        _elenco_prove(vdp, VDP_CONSISTENZA)
        raise _NonControllata("consistency_not_supported", "a receipt of consistency of RFC9162_SHA256")
    if set(vdp) != {sx.VDP_INCLUSIONE}:
        raise _Rifiuto("vdp_fuori_profilo", "RFC 9942 §5.2.1: inclusion proofs only")
    radici = set()
    for p in _elenco_prove(vdp, sx.VDP_INCLUSIONE):
        if (not isinstance(p, list) or len(p) != 3 or type(p[0]) is not int or type(p[1]) is not int or p[0] < 1 or p[1] < 0
                or not isinstance(p[2], list) or len(p[2]) > sv.MAX_PERCORSO or not all(map(_h32, p[2]))):
            raise _Rifiuto("prova_fuori_profilo")
        radici.add(sv.radice_da_prova(voce, p[1], p[0], p[2]))
    if len(radici) != 1:
        raise _Rifiuto("roots_differ")
    return radici.pop()


def _percorso_ccf(p, minimo: int) -> list:
    if (not isinstance(p, list) or not minimo <= len(p) <= sv.MAX_PERCORSO
            or any(not isinstance(x, list) or len(x) != 2 or type(x[0]) is not bool or not _h32(x[1]) for x in p)):
        raise _Rifiuto("prova_fuori_profilo", "path")
    return p


def _radice_ccf(vdp, impronta: bytes) -> Tuple[bytes, List[bytes]]:
    """ccf-profile-08 §3.2, §4.2 and §5: every proof of the map, of either kind, recomputes one root. With it, the older
    root of each consistency proof (rule 7a): nobody signed those."""
    if not vdp or not set(vdp) <= {sx.VDP_INCLUSIONE, VDP_CONSISTENZA}:
        raise _Rifiuto("vdp_fuori_profilo", "inclusion proofs, consistency proofs or both, and nothing else")
    h = lambda b: hashlib.sha256(b).digest()   # noqa: E731
    radici, vecchie = set(), []
    for p in _elenco_prove(vdp, sx.VDP_INCLUSIONE) if sx.VDP_INCLUSIONE in vdp else ():
        if not isinstance(p, dict) or set(p) != {1, 2} or not isinstance(p[1], list) or len(p[1]) != 3:
            raise _Rifiuto("prova_fuori_profilo", "leaf (1) and path (2)")
        interno, evidenza, dato = p[1]
        if not _h32(interno) or not _h32(dato) or type(evidenza) is not str or not 1 <= len(evidenza.encode("utf-8")) <= 1024:
            raise _Rifiuto("prova_fuori_profilo", "leaf")
        percorso = _percorso_ccf(p[2], 0)
        if dato != impronta:
            raise _Rifiuto("leaf_differs", "the data-hash is not the one of this statement")
        r = h(interno + h(evidenza.encode("utf-8")) + dato)
        for a_sinistra, x in percorso:
            r = h(x + r) if a_sinistra else h(r + x)
        radici.add(r)
    for p in _elenco_prove(vdp, VDP_CONSISTENZA) if VDP_CONSISTENZA in vdp else ():
        if not isinstance(p, dict) or set(p) != {1, 2} or not _h32(p[1]) or _percorso_ccf(p[2], 1)[0][0]:
            raise _Rifiuto("prova_fuori_profilo", "consistency: anchor (1) and path (2), its first sibling on the right")
        vecchia = r = p[1]
        for a_sinistra, x in p[2]:
            r = h(x + r) if a_sinistra else h(r + x)
            if a_sinistra:                      # a left sibling is in both trees, a right one only in the newer
                vecchia = h(x + vecchia)
        radici.add(r)
        vecchie.append(vecchia)
    if len(radici) != 1:
        raise _Rifiuto("roots_differ")
    return radici.pop(), vecchie


def _receipt(dati, foglia: bytes, chiavi: List[Chiave], voce: str, iss_ts: Optional[str], cosa: str) -> dict:
    """One receipt: its fields when it holds, _Rifiuto when something in it is wrong, _NonControllata otherwise."""
    m = _apri(dati, cosa)
    vds = m.prot.get(sx.H_VDS)
    if type(vds) is not int:
        raise _Rifiuto("vds_non_ammesso", cosa + ": no integer vds in the protected header")
    if vds not in (sx.VDS_RFC9162_SHA256, VDS_CCF):
        raise _NonControllata("vds_non_ammesso", "vds %d" % vds)
    vdp = m.nonprot.get(sx.H_VDP)
    if not isinstance(vdp, dict):
        raise _Rifiuto("vdp_fuori_profilo", cosa)
    cwt = _cwt(m.prot, cosa, iss_ts is not None)
    vecchie: List[bytes] = []
    if vds == VDS_CCF:
        radice, vecchie = _radice_ccf(vdp, hashlib.sha256(foglia).digest())
    else:
        radice = _radice_rfc9162(vdp, foglia if voce == "statement" else hashlib.sha256(foglia).digest())
    if m.contenuto is not None and (vds == VDS_CCF or m.contenuto != radice):    # a CCF receipt: detached, §3.1
        raise _Rifiuto("payload_receipt_attaccato", cosa)
    alg = m.prot[sx.H_ALG]
    if alg not in NOMI:
        raise _NonControllata("alg_not_admitted", "alg %d" % alg)
    chiave = _scegli(chiavi, m.prot, cosa)
    if alg not in chiave.algoritmi:
        raise _Rifiuto("kid_altro_alg", cosa)
    _verifica_firma(alg, chiave.pub, m.firma, sx.sig_structure(m.prot_b, radice), "firma_receipt_non_valida", cosa)
    if iss_ts is not None and cwt[sx.CWT_ISS] != iss_ts:
        raise _Rifiuto("iss_differs", cosa)
    iat = cwt.get(sx.CWT_IAT)
    # RFC 8392 §2: a NumericDate, integer or floating-point. One that is not a time is not read as «no time»: rule 10
    # would judge the certificates now, and not when the log says it registered the statement.
    if sx.CWT_IAT in cwt and (type(iat) not in (int, float) or not 0 <= iat <= timestamp.longterm.MAX_TIME):
        raise _Rifiuto("cwt_fuori_profilo", cosa + ": iat is not a time")
    # rule 7a: consistency proofs alone say nothing of this statement, and the word for them is another one
    inclusa = sx.VDP_INCLUSIONE in vdp
    return {"result": "verified" if inclusa else "consistency", "vds": {1: "RFC9162_SHA256", 2: "CCF_LEDGER_SHA256"}[vds], "alg": NOMI[alg],
            "kid": None if sx.H_KID not in m.prot else m.prot[sx.H_KID].hex(), "iss": cwt.get(sx.CWT_ISS),
            "sub": cwt.get(sx.CWT_SUB), "iat": None if iat is None else math.floor(iat),
            "root" if inclusa else "newer_root": radice.hex(),
            **({"older_roots": [v.hex() for v in vecchie]} if vecchie else {}),
            "not_applied": _non_applicate(m, {sx.H_VDP})}


def _non_applicate(m: _Messaggio, letti: set) -> list:
    """Rule 4: the labels this verifier does not apply, in both headers. Reported, as RFC 9052 has them ignored."""
    return sorted((k for k in [*m.prot, *m.nonprot] if k not in CAPITE and k not in letti and k != H_CRIT), key=str)


# ------------------------------------------------------------------ the issuer: did:x509 (rules 9 to 11)

_ETICHETTE = {NameOID.COMMON_NAME: "CN", NameOID.LOCALITY_NAME: "L", NameOID.STATE_OR_PROVINCE_NAME: "ST",
              NameOID.ORGANIZATION_NAME: "O", NameOID.ORGANIZATIONAL_UNIT_NAME: "OU", NameOID.COUNTRY_NAME: "C",
              NameOID.STREET_ADDRESS: "STREET"}
_IDCHAR = r"(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})+"
_DID = re.compile(r"did:x509:0:(sha256|sha384|sha512):([A-Za-z0-9_-]+)((?:::[a-z0-9-]+(?::%s)+)+)" % _IDCHAR)
_OID = re.compile(r"[0-9]+(?:\.[0-9]+)*")
_ARCO_FULCIO = "1.3.6.1.4.1.57264.1."
_FULCIO = {n: _ARCO_FULCIO + str(i) for i, n in enumerate((
    "issuer", "build-signer-uri", "build-signer-digest", "runner-environment", "source-repository-uri",
    "source-repository-digest", "source-repository-ref", "source-repository-identifier", "source-repository-owner-uri",
    "source-repository-owner-identifier", "build-config-uri", "build-config-digest", "build-trigger", "run-invocation-uri",
    "source-repository-visibility-at-signing", "deployment-environment", "token-subject"), 8)}


def _no_did(perche: str) -> _Rifiuto:
    return _Rifiuto("did_x509_invalid", perche)


def _utf8(v: bytes) -> str:
    try:
        return v.decode("utf-8")
    except UnicodeDecodeError:
        raise _no_did("a value that is not UTF-8") from None


def _utf8_der(v: bytes) -> str:
    """One DER UTF8String and nothing else: encoded again, it must be the same bytes."""
    testo = v[2 + max(0, v[1] - 128):] if len(v) > 1 else b""
    n = len(testo)
    lungo = b"" if n < 128 else n.to_bytes((n.bit_length() + 7) // 8, "big")
    if v != b"\x0c" + (bytes([128 + len(lungo)]) + lungo if lungo else bytes([n])) + testo:
        raise _no_did("a Fulcio value that is not one DER UTF8String")
    return _utf8(testo)


def _nome(n: x509.Name) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for a in n:
        k = _ETICHETTE.get(a.oid, a.oid.dotted_string)
        if k in out or type(a.value) is not str:
            raise _no_did("a certificate name with a repeated attribute, or one that is not text")
        out[k] = a.value
    return out


def _san(c: x509.Certificate) -> list:
    e = timestamp._estensione(c, ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    tipi = {x509.RFC822Name: "email", x509.DNSName: "dns", x509.UniformResourceIdentifier: "uri"}
    out = []
    for g in () if e is None else e.value:
        if isinstance(g, x509.DirectoryName):
            _nome(g.value)
        elif isinstance(g, x509.OtherName) and g.type_id.dotted_string == _ARCO_FULCIO + "7":
            out.append(("othername", _ARCO_FULCIO + "7", _utf8_der(g.value)))
        elif type(g) not in tipi:
            raise _no_did("a subject alternative name of a type did:x509 version 0 does not map")
        else:
            out.append((tipi[type(g)], g.value))
    return out


def _estensione_fulcio(c: x509.Certificate, oid: str) -> Optional[bytes]:
    e = timestamp._estensione(c, x509.ObjectIdentifier(oid))
    return None if e is None else e.value.value


def risolvi_did_x509(did: str, catena: List[x509.Certificate]) -> None:
    """did:x509 version 0 against the chain, leaf first: the fingerprint is that of a certificate above the leaf and every
    predicate of the specification holds for the leaf. The signatures of the chain are _catena's work."""
    d = _DID.fullmatch(did)
    if not d:
        raise _no_did("not did:x509:0:<hash>:<fingerprint>::<predicate>")
    impronte = {base64.urlsafe_b64encode(hashlib.new(d[1], c.public_bytes(serialization.Encoding.DER)).digest())
                .rstrip(b"=").decode("ascii") for c in catena[1:]}
    if d[2] not in impronte:
        raise _no_did("the fingerprint is not that of a certificate above the leaf")
    for c in catena:                            # the specification maps every certificate, not the leaf alone
        _nome(c.subject), _nome(c.issuer), _san(c)
    nomi, san = _nome(catena[0].subject), _san(catena[0])
    for predicato in d[3][2:].split("::"):
        nome, _, valore = predicato.partition(":")
        parti = valore.split(":")
        if nome == "subject":
            chiavi = parti[::2]
            if len(parti) % 2 or len(set(chiavi)) != len(chiavi) or not all(
                    k in _ETICHETTE.values() or _OID.fullmatch(k) for k in chiavi):
                raise _no_did("subject: distinct keys, each with a value")
            vale = all(nomi.get(k) == _utf8(unquote_to_bytes(v)) for k, v in zip(chiavi, parti[1::2]))
        elif nome == "san" and len(parti) == 2:
            vale = (parti[0], _utf8(unquote_to_bytes(parti[1]))) in san
        elif nome == "san" and len(parti) == 3 and parti[0] == "othername":
            vale = (*parti[:2], _utf8(unquote_to_bytes(parti[2]))) in san
        elif nome == "fulcio-issuer" and len(parti) == 1:
            v = _estensione_fulcio(catena[0], _ARCO_FULCIO + "1")
            vale = v is not None and _utf8(v) == "https://" + _utf8(unquote_to_bytes(valore))
        elif nome == "fulcio" and len(parti) == 2 and parti[0] in _FULCIO:
            v = _estensione_fulcio(catena[0], _FULCIO[parti[0]])
            vale = v is not None and _utf8_der(v) == _utf8(unquote_to_bytes(parti[1]))
        elif nome == "eku":
            e = timestamp._estensione(catena[0], ExtensionOID.EXTENDED_KEY_USAGE)
            vale = e is not None and valore in {o.dotted_string for o in e.value}
        else:
            raise _no_did("predicate %s: not one of did:x509 version 0" % nome)
        if not vale:
            raise _no_did("the leaf certificate does not satisfy %s" % nome)


_CRITICHE = timestamp.CRITICHE_AMMESSE | {ExtensionOID.SUBJECT_ALTERNATIVE_NAME}


def _problema_certificato(c: x509.Certificate, quando: int, giorno: str, ultimo: bool, lavoro: List[int]) -> Optional[str]:
    """Rule 10 for one certificate, apart from what makes it an issuer."""
    if not c.not_valid_before_utc.timestamp() <= quando <= c.not_valid_after_utc.timestamp():
        return "not valid at the time it is judged at"
    if any(e.critical and e.oid.dotted_string.startswith(_ARCO_FULCIO) for e in c.extensions):
        return "a critical Fulcio extension"
    try:
        pub = c.public_key()
        h = c.signature_hash_algorithm           # None for a signature with no separate hash: Ed25519, ML-DSA
    except (UnsupportedAlgorithm, ValueError):
        return "a key or a signature algorithm not admitted"
    if not ultimo and h is not None and h.name not in timestamp.HASH:
        return "signed with a hash not admitted"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return ed25519_keys.key_problem(pub.public_bytes_raw())
    return None if isinstance(pub, tuple(_MLDSA.values())) else timestamp._problema_chiave(c, giorno, lavoro)


def _catena(valore, quando: int, giorno: str) -> Tuple[List[x509.Certificate], Optional[str]]:
    """x5chain (RFC 9360): leaf first, each certificate signed by the next one, valid at `quando`, every key admitted on
    `giorno`. The last one is not trusted by itself: the fingerprint of the did:x509 decides.
    With them, what this verifier does not apply (rule 10), or None."""
    no = lambda perche: _Rifiuto("x5chain_invalid", perche)   # noqa: E731
    if not isinstance(valore, list) or not 2 <= len(valore) <= MAX_CERTI:
        raise no("an array of 2 to %d certificates" % MAX_CERTI)
    try:
        certi = [timestamp._certificato(c) for c in valore]
    except timestamp.MarcaError as e:
        raise no(e.dettaglio) from None
    lavoro, sotto = [timestamp.LAVORO_RSA], 0
    for i, c in enumerate(certi):
        problema = _problema_certificato(c, quando, giorno, i == len(certi) - 1, lavoro)
        ku = timestamp._estensione(c, ExtensionOID.KEY_USAGE)
        if i == 0:
            if ku is not None and not ku.value.digital_signature:
                problema = "keyUsage without digitalSignature"
        else:
            bc = timestamp._estensione(c, ExtensionOID.BASIC_CONSTRAINTS)
            if bc is None or not bc.value.ca:
                problema = "not a CA"
            elif ku is not None and not ku.value.key_cert_sign:
                problema = "keyUsage without keyCertSign"
            elif bc.value.path_length is not None and sotto > bc.value.path_length:
                problema = "path length exceeded"
            sotto += c.subject != c.issuer      # RFC 5280 §6.1.4 (l)
            try:
                certi[i - 1].verify_directly_issued_by(c)
            except (InvalidSignature,) + timestamp.ERRORI_X509:
                raise no("certificate %d is not signed by certificate %d" % (i - 1, i)) from None
        if problema:
            raise no("certificate %d: %s" % (i, problema))
    return certi, next(("certificate %d: extension %s is not applied by this verifier" % (i, e.oid.dotted_string)
                        for i, c in enumerate(certi) for e in c.extensions
                        if e.oid == ExtensionOID.NAME_CONSTRAINTS or e.critical and e.oid not in _CRITICHE), None)


def _x5t(valore, foglia: x509.Certificate) -> None:
    if (not isinstance(valore, list) or len(valore) != 2 or type(valore[0]) is not int or valore[0] not in HASH_CONTENUTO
            or valore[1] != hashlib.new(HASH_CONTENUTO[valore[0]], foglia.public_bytes(serialization.Encoding.DER)).digest()):
        raise _Rifiuto("x5chain_invalid", "x5t is not the hash of the first certificate of x5chain")


def _emittente(m: _Messaggio, iss: str, messaggio: bytes, did: Optional[str], chiavi, quando: int, giorno: str) -> dict:
    """The signature of the statement: under the leaf of its x5chain, bound to the did:x509 asked for, or under a key
    given by the caller."""
    alg, limite = m.prot[sx.H_ALG], None
    if alg not in NOMI:
        raise _Rifiuto("alg_not_admitted", "statement: alg %d" % alg)
    if did is not None:
        if iss != did:
            raise _Rifiuto("iss_differs", "statement: iss is not the issuer asked for")
        if H_X5CHAIN not in m.prot:
            raise _Rifiuto("x5chain_invalid", "no x5chain in the protected header")
        catena, limite = _catena(m.prot[H_X5CHAIN], quando, giorno)
        risolvi_did_x509(did, catena)
        if H_X5T in m.prot:
            _x5t(m.prot[H_X5T], catena[0])
        pub = catena[0].public_key()
        ammessi, come = _alg_di(pub), {"by": "did:x509", "certificates": len(catena), "valid_at": quando}
    else:
        try:
            chiave = _scegli(chiavi, m.prot, "statement")
        except _NonControllata as e:            # the caller asked for this check: not made = not accepted
            raise _Rifiuto(e.motivo, e.dettaglio) from None
        pub, ammessi, come = chiave.pub, chiave.algoritmi, {"by": "key"}
    if alg not in ammessi:
        raise _Rifiuto("kid_altro_alg", "statement")
    _verifica_firma(alg, pub, m.firma, messaggio, "firma_statement_non_valida", "statement")
    if limite:                                  # after everything that can be proved wrong
        raise _Rifiuto("x5chain_not_supported", limite)
    return come


# ------------------------------------------------------------------ the statement (rule 1)

def _contenuto(m: _Messaggio, esterno: Optional[bytes]) -> Tuple[bytes, dict]:
    """(payload under the signature, what is known of it): RFC 9995 hash envelope, attached or detached payload."""
    if {H_HASH_CONTENUTO, H_TIPO_CONTENUTO, H_LUOGO} & set(m.nonprot):
        raise _Rifiuto("content_malformed", "labels 258, 259 and 260 belong to the protected header (RFC 9995 §4)")
    if H_HASH_CONTENUTO not in m.prot:
        if m.contenuto is None and esterno is None:
            raise _Rifiuto("content_missing", "a detached payload: --payload is needed")
        if None not in (m.contenuto, esterno) and m.contenuto != esterno:
            raise _Rifiuto("content_differs", "the payload given is not the one in the statement")
        return (esterno if m.contenuto is None else m.contenuto), {"form": "attached" if esterno is None else "compared"}
    alg = m.prot[H_HASH_CONTENUTO]
    if type(alg) is not int or alg not in HASH_CONTENUTO:
        raise _Rifiuto("content_malformed", "payload-hash-alg: SHA-256, SHA-384 or SHA-512")
    if sx.H_CTY in m.prot or sx.H_CTY in m.nonprot:
        raise _Rifiuto("content_malformed", "a content type (3) in a hash envelope (RFC 9995 §4)")
    h = hashlib.new(HASH_CONTENUTO[alg], esterno or b"")
    if m.contenuto is not None and len(m.contenuto) != h.digest_size:
        raise _Rifiuto("content_malformed", "the payload has not the length of its hash")
    if esterno is None and m.contenuto is None:
        raise _Rifiuto("content_missing", "a detached digest: --payload, the content, is needed")
    if None not in (m.contenuto, esterno) and h.digest() != m.contenuto:
        raise _Rifiuto("content_differs", "the content given has another hash")
    return (h.digest() if m.contenuto is None else m.contenuto), {
        "form": "hash, content not given" if esterno is None else "hash, compared", "hash": HASH_CONTENUTO[alg]}


def _verifica(dati, chiavi_ts, did, chiavi_issuer, receipt_staccate, contenuto, voce, iss_ts, adesso, radici_tenute=None) -> dict:
    if voce not in VOCI or (did is not None and chiavi_issuer is not None):
        raise ValueError("voce: %s; did or chiavi_issuer, not both" % ", ".join(VOCI))
    if radici_tenute is not None and (not radici_tenute or any(not _h32(r) for r in radici_tenute)):
        raise ValueError("radici_tenute: one or more roots of 32 bytes")
    adesso = int(time.time()) if adesso is None else adesso
    giorno = timestamp._giorno(adesso)
    m = _apri(dati, "statement")
    if sx.H_RECEIPTS in m.prot:
        raise _Rifiuto("forma_cose", "statement: receipts in the protected header")
    cwt = _cwt(m.prot, "statement", True)
    payload, detto = _contenuto(m, contenuto)
    lista = m.nonprot.get(sx.H_RECEIPTS, [])
    if not isinstance(lista, list) or sx.H_RECEIPTS in m.nonprot and not lista or any(not isinstance(r, bytes) for r in lista):
        raise _Rifiuto("forma_cose", "statement: receipts is an array of bstr")
    lista = lista + list(receipt_staccate)
    if len(lista) > MAX_RECEIPT:
        raise _Rifiuto("troppe_receipt", str(len(lista)))
    esiti, mancate = [], []
    for n, r in enumerate(lista, 1):
        cosa = "receipt %d" % n
        try:
            esiti.append(_receipt(r, m.foglia, chiavi_ts, voce, iss_ts, cosa))
        except _Rifiuto as e:                   # rule 5: the detail names the receipt that is wrong
            raise _Rifiuto(e.motivo, e.dettaglio if e.dettaglio.startswith(cosa)
                           else (cosa + " " + e.dettaglio).strip()) from None
        except _NonControllata as e:
            mancate.append(e)
            esiti.append({"result": "not_checked", "reason": e.motivo, "detail": e.dettaglio})
    provate = [e for e in esiti if e["result"] == "verified"]
    # rule 10: the certificates are judged at the earliest time a verified receipt states, else now. The time of a receipt
    # of consistency is not one: it does not say that the log had this statement then
    tempi = [e["iat"] for e in provate if e["iat"] is not None]
    come = {"by": "not_checked"}
    if did is not None or chiavi_issuer is not None:
        come = _emittente(m, cwt[sx.CWT_ISS], sx.sig_structure(m.prot_b, payload), did, chiavi_issuer,
                          min(tempi) if tempi else adesso, giorno)
    if not provate:                             # after everything that can be proved wrong (rule 5)
        if mancate:
            raise _Rifiuto(mancate[0].motivo, "no receipt verified: " + mancate[0].dettaglio)
        if esiti:
            raise _Rifiuto("inclusion_missing", "no receipt verified: a receipt of consistency (here %d) does not prove "
                           "that the log has this statement" % len(esiti))
        raise _Rifiuto("receipt_assente", "no receipt")
    if radici_tenute is not None:               # rule 7a: the comparison of §7.3, asked by the caller: not made = not accepted
        for e in esiti:
            if "older_roots" in e:
                e["older_roots_held"] = [v for v in e["older_roots"] if bytes.fromhex(v) in radici_tenute]
        if not any(e.get("older_roots_held") for e in esiti):
            raise _Rifiuto("older_root_not_found", "no receipt that holds has a consistency proof from a root given")
    alg = m.prot[sx.H_ALG]
    return {"verdict": "RECEIPT_ONLY" if come["by"] == "not_checked" else "PASS",
            "statement": {"sha256": hashlib.sha256(m.foglia).hexdigest(), "iss": cwt[sx.CWT_ISS], "sub": cwt[sx.CWT_SUB],
                          "alg": NOMI.get(alg, alg), "signature": come, "payload": detto,
                          "not_applied": _non_applicate(m, {sx.H_RECEIPTS})},
            "receipts": esiti}


def verifica_statement(dati, *, chiavi_ts: List[Chiave], did: Optional[str] = None,
                       chiavi_issuer: Optional[List[Chiave]] = None, receipt_staccate=(), contenuto: Optional[bytes] = None,
                       voce: str = "statement", iss_ts: Optional[str] = None, adesso: Optional[int] = None,
                       radici_tenute: Optional[List[bytes]] = None) -> Esito:
    """Esito(ok, motivo); campi is the answer that `pq-scitt verify-statement` prints. chiavi_ts: the trusted keys of
    the transparency services (carica_chiavi). The issuer is checked with `did`, the did:x509 trusted, or with
    `chiavi_issuer`; without either, campi["verdict"] is RECEIPT_ONLY and the statement's signature was not checked.
    radici_tenute: roots of the log that the caller has verified before; then a receipt that holds must have a
    consistency proof from one of them, or the statement is refused, older_root_not_found (rule 7a)."""
    try:
        return Esito(True, campi=_verifica(dati, chiavi_ts, did, chiavi_issuer, receipt_staccate, contenuto, voce, iss_ts,
                                           adesso, radici_tenute))
    except _Rifiuto as r:
        return Esito(False, r.motivo, r.dettaglio)


# ------------------------------------------------------------------ command line

def _file(percorso: str) -> bytes:
    dati = sv._leggi_file(os.path.dirname(percorso) or ".", os.path.basename(percorso))
    if isinstance(dati, Esito):
        raise ValueError("%s %s" % (dati.motivo, dati.dettaglio))
    return dati


def _main(argv=None) -> int:
    p = Parser(prog="pq-scitt verify-statement", description="Verify a Transparent Statement made by others: its COSE "
               "receipts (RFC 9942, RFC9162_SHA256 and the CCF ledger) and the signature of its issuer. JSON on "
               "standard output. Exit code: 0 PASS or RECEIPT_ONLY, 1 REFUSED, 2 usage. A receipt whose result is 'consistency' "
               "says nothing of the statement, and of the log only once its older_roots are compared with a root already held. "
               "No network. docs/FOREIGN.md.")
    p.add_argument("statement", help="the COSE_Sign1 file")
    p.add_argument("--ts-keys", required=True, metavar="FILE",
                   help="trusted keys of the transparency service: the COSE Key Set of /.well-known/scitt-keys, or PEM")
    chi = p.add_mutually_exclusive_group(required=True)
    chi.add_argument("--issuer", metavar="DID", help="the did:x509 you trust as issuer; it must be the iss of the statement")
    chi.add_argument("--issuer-keys", metavar="FILE", help="trusted keys of the issuer: a COSE Key Set, or PEM")
    chi.add_argument("--receipt-only", action="store_true", help="do not check the signature of the issuer, and say so")
    p.add_argument("--ts-iss", metavar="NAME", help="every receipt that holds must name this service as its iss")
    p.add_argument("--receipt", action="append", default=[], metavar="FILE", help="a receipt outside the statement (repeatable)")
    p.add_argument("--older-root", action="append", default=[], metavar="HEX",
                   help="a root of the log that you verified before, 64 hexadecimal digits as in older_roots (repeatable): "
                        "a receipt must have a consistency proof from one of them, or the answer is REFUSED. Without this "
                        "option a receipt of consistency is not compared with anything")
    p.add_argument("--payload", metavar="FILE", help="the content: detached, or of a hash envelope (RFC 9995)")
    p.add_argument("--entry", choices=VOCI, default=VOCI[0],
                   help="what an RFC9162_SHA256 log hashes as its entry: the statement (default) or its SHA-256")
    a = p.parse_args(argv)
    if any(len(x) != 64 or set(x) - set("0123456789abcdef") for x in a.older_root):
        p.error("--older-root: 64 hexadecimal digits, 0-9 and a-f")
    try:
        ts, issuer = carica_chiavi(_file(a.ts_keys)), None if a.issuer_keys is None else carica_chiavi(_file(a.issuer_keys))
        dati, staccate = _file(a.statement), [_file(r) for r in a.receipt]
        contenuto = None if a.payload is None else _file(a.payload)
    except ValueError as e:                     # an input that cannot be read: nothing was verified
        print(json.dumps({"verdict": "REFUSED", "reason": str(e).partition(" ")[0], "detail": str(e).partition(" ")[2]}))
        return 2
    e = verifica_statement(dati, chiavi_ts=ts, did=a.issuer, chiavi_issuer=issuer, receipt_staccate=staccate,
                           contenuto=contenuto, voce=a.entry, iss_ts=a.ts_iss,
                           radici_tenute=[bytes.fromhex(x) for x in a.older_root] or None)
    print(json.dumps(e.campi if e.ok else {"verdict": "REFUSED", "reason": e.motivo, "detail": e.dettaglio}, indent=1))
    return 0 if e.ok else 1


if __name__ == "__main__":
    sys.exit(_main())
