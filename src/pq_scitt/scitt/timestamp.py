# SPDX-License-Identifier: Apache-2.0
"""pq_scitt/scitt/timestamp.py — RFC 3161 time-stamp token over a COSE signature (RFC 9921, mode CTT), closed verifier.

Rules: docs/TIMESTAMP.md. The DER reader and the checks of the token come from `war_verify.py` of
work-acceptance-check-omega (same author, Apache-2.0 OR MIT), cut to what this profile admits. No network, no openssl.
On bytes input the functions raise only MarcaError.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import shutil
import sys
import time
from datetime import date, datetime, timedelta, timezone
from fractions import Fraction
from typing import List, NamedTuple, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtensionOID, NameOID

from pq_scitt._nucleo import longterm, openssl as nucleo_openssl, registry as nucleo_registry
from pq_scitt.ledger.standalone import Parser   # the closed command line
from pq_scitt.scitt import cbor

MAX_TOKEN = 1 << 20
MAX_CATENA = 8
MAX_CERTIFICATI = 32
# the RSA keys one token has tested, counted as RSA_WORK of the core counts them: two of 8192 bits, sixteen of 4096.
# The certificates of a token are under no signature: whoever holds the token can add some
LAVORO_RSA = nucleo_openssl.RSA_WORK // 8
HASH_OID = {"2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}
HASH = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
FIRMA_RSA = {"1.2.840.113549.1.1.1": None, "1.2.840.113549.1.1.11": "sha256", "1.2.840.113549.1.1.12": "sha384",
             "1.2.840.113549.1.1.13": "sha512"}
FIRMA_EC = {"1.2.840.10045.4.3.2": "sha256", "1.2.840.10045.4.3.3": "sha384", "1.2.840.10045.4.3.4": "sha512"}
CURVE = ("secp256r1", "secp384r1", "secp521r1")
OID_SIGNED_DATA, OID_TSTINFO = "1.2.840.113549.1.7.2", "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE, OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4"
OID_ESS_1, OID_ESS_2 = "1.2.840.113549.1.9.16.2.12", "1.2.840.113549.1.9.16.2.47"
OID_EKU_TEMPO, OID_EKU_OGNI = "1.3.6.1.5.5.7.3.8", "2.5.29.37.0"
CRITICHE_AMMESSE = {ExtensionOID.BASIC_CONSTRAINTS, ExtensionOID.KEY_USAGE, ExtensionOID.EXTENDED_KEY_USAGE}
ERRORI_X509 = (ValueError, TypeError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType, UnsupportedAlgorithm)
RE_GENTIME = re.compile(r"(\d{14})(?:\.(\d*[1-9]))?Z", re.ASCII)


class MarcaError(ValueError):
    """motivo: marca_fuori_forma, marca_impronta, marca_non_valida, marca_assente or rinnovo_non_valido
    (pq_scitt.scitt.verify.MOTIVI)."""

    def __init__(self, motivo: str, dettaglio: str):
        super().__init__(dettaglio)
        self.motivo, self.dettaglio = motivo, dettaglio


class Marca(NamedTuple):
    istante: Fraction              # genTime, seconds since the epoch
    accuratezza: Optional[Fraction]   # None = not stated
    hash: str
    tsa: str                       # O and CN of the signer's certificate (a subject can hold a person's e-mail)

    @property
    def entro(self) -> int:
        """T of docs/TIMESTAMP.md, rule 7."""
        return math.ceil(self.istante + (self.accuratezza or 0))


def _forma(dettaglio: str) -> MarcaError:
    return MarcaError("marca_fuori_forma", dettaglio)


def _no(dettaglio: str) -> MarcaError:
    return MarcaError("marca_non_valida", dettaglio)


# ------------------------------------------------------------------ DER

class _Nodo:
    __slots__ = ("tag", "grezzo", "valore")

    def __init__(self, tag: int, grezzo: bytes, valore: bytes):
        self.tag, self.grezzo, self.valore = tag, grezzo, valore

    def figli(self) -> List["_Nodo"]:
        if not self.tag & 0x20:
            raise _forma("DER: a primitive value where a constructed one is needed")
        out, i = [], 0
        while i < len(self.valore):
            n, i = _leggi(self.valore, i)
            out.append(n)
        return out


def _leggi(b: bytes, i: int):
    if i + 2 > len(b) or b[i] & 0x1F == 0x1F:
        raise _forma("DER: truncated, or a tag no structure here uses")
    n, inizio = b[i + 1], i + 2
    if n >= 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4 or inizio + k > len(b):
            raise _forma("DER: length")
        n = int.from_bytes(b[inizio:inizio + k], "big")
        if n < 0x80 or n >> (8 * (k - 1)) == 0:
            raise _forma("DER: length not in its shortest form")
        inizio += k
    if inizio + n > len(b):
        raise _forma("DER: truncated")
    return _Nodo(b[i], b[i:inizio + n], b[inizio:inizio + n]), inizio + n


def _uno(b: bytes, cosa: str) -> _Nodo:
    n, fine = _leggi(b, 0)
    if fine != len(b):
        raise _forma("%s: trailing bytes" % cosa)
    return n


def _di_tipo(n: _Nodo, tag: int, cosa: str) -> _Nodo:
    if n.tag != tag:
        raise _forma("%s: tag 0x%02x, expected 0x%02x" % (cosa, n.tag, tag))
    return n


def _seq(n: _Nodo, cosa: str, minimo: int, massimo: int) -> List[_Nodo]:
    f = _di_tipo(n, 0x30, cosa).figli()
    if not minimo <= len(f) <= massimo:
        raise _forma("%s: %d members" % (cosa, len(f)))
    return f


def _set(n: _Nodo, tag: int, cosa: str) -> List[_Nodo]:
    f = _di_tipo(n, tag, cosa).figli()
    g = [x.grezzo for x in f]
    if g != sorted(g):
        raise _forma("%s: SET OF not in DER order" % cosa)
    return f


def _intero(n: _Nodo, cosa: str, tag: int = 0x02) -> int:
    v = _di_tipo(n, tag, cosa).valore
    if not v or (len(v) > 1 and ((v[0] == 0 and v[1] < 0x80) or (v[0] == 0xFF and v[1] >= 0x80))):
        raise _forma("%s: INTEGER not in its shortest form" % cosa)
    return int.from_bytes(v, "big", signed=True)


def _ottetti(n: _Nodo, cosa: str) -> bytes:
    return _di_tipo(n, 0x04, cosa).valore


def _oid(n: _Nodo, cosa: str) -> str:
    v = _di_tipo(n, 0x06, cosa).valore
    if not v or v[-1] & 0x80:
        raise _forma("%s: OBJECT IDENTIFIER" % cosa)
    archi, x, primo = [], 0, True
    for c in v:
        if primo and c == 0x80:
            raise _forma("%s: OBJECT IDENTIFIER not in its shortest form" % cosa)
        x, primo = (x << 7) | (c & 0x7F), not c & 0x80
        if primo:
            archi.append(x)
            x = 0
    t = min(archi[0] // 40, 2)
    return ".".join(map(str, [t, archi[0] - 40 * t] + archi[1:]))


def _algoritmo(n: _Nodo, cosa: str, nullo: bool = True) -> str:
    """AlgorithmIdentifier whose parameters are absent or (nullo) NULL: no algorithm admitted here has others."""
    f = _seq(n, cosa, 1, 2)
    if len(f) == 2 and not (nullo and f[1].grezzo == b"\x05\x00"):
        raise _forma("%s: algorithm parameters" % cosa)
    return _oid(f[0], cosa)


def _hash(n: _Nodo, cosa: str) -> str:
    o = _algoritmo(n, cosa)
    if o not in HASH_OID:
        raise _no("%s: hash %s not admitted (SHA-256, SHA-384, SHA-512)" % (cosa, o))
    return HASH_OID[o]


def _tlv(tag: int, v: bytes) -> bytes:
    n = len(v)
    k = b"" if n < 0x80 else n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(k) if k else n]) + k + v


# ------------------------------------------------------------------ request and reply

def impronta(firma: bytes, nome: str) -> bytes:
    """RFC 9921 §3.1.1: the hash of the CBOR-encoded signature field, its heading bytes included."""
    return hashlib.new(nome, cbor.dumps(firma)).digest()


def richiesta(firma: bytes) -> bytes:
    """TimeStampReq (RFC 3161 §2.4.1): version 1, SHA-512 imprint, certReq TRUE. No nonce: the imprint is over a
    signature made for this export, so an old reply to it is still a true statement about it."""
    return _richiesta("sha512", impronta(firma, "sha512"))


def _richiesta(nome: str, digest: bytes) -> bytes:
    algoritmo = _tlv(0x30, _tlv(0x06, {"sha384": bytes.fromhex("608648016503040202"),
                                       "sha512": bytes.fromhex("608648016503040203")}[nome]) + b"\x05\x00")
    return _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x30, algoritmo + _tlv(0x04, digest)) + _tlv(0x01, b"\xff"))


def token_da_risposta(dati: bytes) -> bytes:
    """The token of a granted TimeStampResp (RFC 3161 §2.4.2)."""
    f = _seq(_uno(_limite(dati), "TimeStampResp"), "TimeStampResp", 1, 2)
    stato = _intero(_seq(f[0], "PKIStatusInfo", 1, 3)[0], "PKIStatus")
    if stato not in (0, 1) or len(f) != 2:
        raise _no("the TSA did not grant the request (PKIStatus %d)" % stato)
    return f[1].grezzo


def _limite(dati) -> bytes:
    if not isinstance(dati, bytes) or len(dati) > MAX_TOKEN:
        raise _forma("token: not bytes, or over %d bytes" % MAX_TOKEN)
    return dati


# ------------------------------------------------------------------ TSTInfo

def _tempo(v: bytes) -> Fraction:
    m = RE_GENTIME.fullmatch(v.decode("latin-1"))
    try:
        base = datetime.strptime(m.group(1), "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    except (AttributeError, ValueError):
        raise _forma("genTime: not YYYYMMDDhhmmss[.s]Z") from None
    delta = base - datetime(1970, 1, 1, tzinfo=timezone.utc)
    frazione = m.group(2) or ""
    return delta.days * 86400 + delta.seconds + Fraction(int(frazione or 0), 10 ** len(frazione))


def _accuratezza(n: _Nodo) -> Fraction:
    totale, prima = Fraction(0), -1
    for f in n.figli():
        posto = {0x02: 0, 0x80: 1, 0x81: 2}.get(f.tag, -1)
        if posto <= prima:
            raise _forma("accuracy")
        x, prima = _intero(f, "accuracy", f.tag), posto
        if not (0 <= x < 1 << 31 if posto == 0 else 1 <= x <= 999):   # 68 years: beyond it, no time to print
            raise _forma("accuracy out of range")
        totale += Fraction(x, 1000 ** posto)
    return totale


def _tstinfo(dati: bytes):
    """→ (hash name, hashed message, genTime, accuracy, [tsa GeneralName] or None)."""
    f = _seq(_uno(dati, "TSTInfo"), "TSTInfo", 5, 10)
    if _intero(f[0], "TSTInfo.version") != 1:
        raise _forma("TSTInfo.version")
    _oid(f[1], "TSTInfo.policy")
    mi = _seq(f[2], "messageImprint", 2, 2)
    nome, atteso = _hash(mi[0], "messageImprint"), _ottetti(mi[1], "hashedMessage")
    _intero(f[3], "TSTInfo.serialNumber")
    quando = _tempo(_di_tipo(f[4], 0x18, "genTime").valore)
    resto, accuratezza, tsa = f[5:], None, None
    if resto and resto[0].tag == 0x30:
        accuratezza = _accuratezza(resto.pop(0))
    if resto and resto[0].tag == 0x01:
        if resto.pop(0).valore != b"\xff":   # FALSE is the DEFAULT: DER leaves it out
            raise _forma("TSTInfo.ordering")
    if resto and resto[0].tag == 0x02:
        _intero(resto.pop(0), "nonce")
    if resto and resto[0].tag == 0xA0:
        tsa = resto.pop(0).figli()
    if resto and resto[0].tag == 0xA1:
        for e in resto.pop(0).figli():
            x = _seq(e, "TSTInfo extension", 2, 3)
            if len(x) == 3:   # only critical = TRUE is written in DER, and no extension is understood here
                raise _no("TSTInfo: critical extension %s" % _oid(x[0], "extension"))
    if resto:
        raise _forma("TSTInfo: unexpected members")
    return nome, atteso, quando, accuratezza, tsa


# ------------------------------------------------------------------ certificates

def _certificato(der: bytes) -> x509.Certificate:
    try:
        c = x509.load_der_x509_certificate(der)
        list(c.extensions)          # parsed on first access: here, once
        c.subject.public_bytes(), c.issuer.public_bytes()
    except Exception as e:   # bytes of others: whatever the reader raises (InvalidVersion is no ValueError) is a refusal
        raise _forma("a certificate cannot be read (%s)" % type(e).__name__) from None
    return c


def carica_radici(pem: bytes) -> List[x509.Certificate]:
    """The trust anchors, PEM. No certificate = MarcaError."""
    try:
        certi = x509.load_pem_x509_certificates(pem)
    except ERRORI_X509:
        raise _forma("TSA trust anchors: no readable PEM certificate") from None
    return [_certificato(c.public_bytes(Encoding.DER)) for c in certi]


def _estensione(c: x509.Certificate, oid):
    try:
        return c.extensions.get_extension_for_oid(oid)
    except x509.ExtensionNotFound:   # classe-ok: C9 absent, not unreadable: _certificato has parsed them all
        return None


def _giorno(t) -> str:
    """The UTC day "YYYY-MM-DD" of `t`, seconds since 1970 up to the end of 9999 (not fromtimestamp: Windows stops at
    the year 3000)."""
    if type(t) is not int or not 0 <= t <= longterm.MAX_TIME:
        raise _no("adesso: an integer of seconds from 1970 to 9999")
    return (date(1970, 1, 1) + timedelta(days=t // 86400)).isoformat()


def _problema_chiave(c: x509.Certificate, giorno: str, lavoro: List[int]) -> Optional[str]:
    """Rule 6 for the key of every certificate of the path, the signer's and the anchor's included (0.4.0; until then
    only the TSA's own key, in _firma_tsa, was held to it), judged on the day `giorno`: RSA of 2048 bits or more, or
    ECDSA on a curve of CURVE (what _firma_tsa and _nome_firma read), AND admitted on that day by path_key_problem of
    omega-nucleo-comune 0.10.0 (RSA of 3000 bits or more, of 1900 to 2999 bits before 2029-01-01, exponent odd with
    2^16 < e < 2^256; and on every day an RSA key that passes NIST SP 800-89 5.3.3 tests 3 to 5). `lavoro`: what is
    left of LAVORO_RSA."""
    try:
        pub = c.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return "key not admitted"
    if not (isinstance(pub, rsa.RSAPublicKey) and pub.key_size >= 2048
            or isinstance(pub, ec.EllipticCurvePublicKey) and pub.curve.name in CURVE):
        return "key not admitted (RSA of 2048 bits or more, or ECDSA on P-256, P-384 or P-521)"
    if isinstance(pub, rsa.RSAPublicKey) and pub.key_size <= nucleo_openssl.RSA_MAX_BITS:   # over it: refused, not tested
        lavoro[0] -= (-(-pub.key_size // 1024)) ** 3
        if lavoro[0] < 0:
            return "key not admitted: more RSA keys than one token has tested"
    p = nucleo_openssl.path_key_problem([c.public_bytes(Encoding.DER)], at=giorno)
    return None if p is None else "key not admitted on %s (%s)" % (giorno, p[0])


def _fine_chiavi(certi) -> Optional[str]:
    """The first day on which a key of `certi` is no longer admitted (registry.key_size_until of the core), None when
    none has an end. Of the keys _problema_chiave takes, only RSA has a day."""
    fini = [nucleo_registry.key_size_until("RSA", pub.key_size) for pub in (c.public_key() for c in certi)
            if isinstance(pub, rsa.RSAPublicKey)]
    fini = [f for f in fini if f is not None]
    return min(fini) if fini else None


def _problema_cert(c: x509.Certificate, quando: Fraction, ancora: bool) -> Optional[str]:
    """Rule 6 for a certificate of the path, the anchor included. The anchor's own signature is not verified, so its
    hash is not read."""
    dal, fino = (x.timestamp() for x in (c.not_valid_before_utc, c.not_valid_after_utc))
    if not dal <= quando <= fino:
        return "not valid at the time of the token"
    for e in c.extensions:
        if e.oid == ExtensionOID.NAME_CONSTRAINTS or (e.critical and e.oid not in CRITICHE_AMMESSE):
            return "extension %s is not applied by this verifier" % e.oid.dotted_string
    if ancora:
        return None
    try:
        h = c.signature_hash_algorithm
    except UnsupportedAlgorithm:   # a signature algorithm the library does not know: read only here
        h = None
    if h is None or h.name not in HASH:
        return "signed with a hash not admitted"
    return None


def _problema_ca(c: x509.Certificate, quando: Fraction, ancora: bool, giorno: str, lavoro: List[int]) -> Optional[str]:
    """Rule 6 for an issuer, whatever is below it (its path length: _catena)."""
    bc, ku, eku = (_estensione(c, o) for o in (ExtensionOID.BASIC_CONSTRAINTS, ExtensionOID.KEY_USAGE,
                                               ExtensionOID.EXTENDED_KEY_USAGE))
    if bc is None or not bc.value.ca:
        return "not a CA"
    if ku is not None and not ku.value.key_cert_sign:
        return "keyUsage without keyCertSign"
    if eku is not None and not {OID_EKU_TEMPO, OID_EKU_OGNI} & {o.dotted_string for o in eku.value}:
        return "extKeyUsage without time-stamping"
    return _problema_cert(c, quando, ancora) or _problema_chiave(c, giorno, lavoro)


def _catena(firmatario, certi, radici, quando: Fraction, giorno: str) -> list:
    """The shortest path from the signer to an anchor, at most MAX_CATENA issuers, as pairs (certificate, its issuer)
    from the one the anchor signed down to the signer's; none = MarcaError with the first defect met. An issuer whose
    key is not admitted on `giorno` is skipped, so that a weak twin of an issuer is not chosen.

    Breadth first. An issuer met again is taken again only with fewer intermediate certificates counted below it:
    everything else rule 6 asks of it does not depend on the path, so no path within the bounds is missed. Each issuer
    is taken at most MAX_CATENA times, each signature verified and each key tested once."""
    lavoro = [LAVORO_RSA]
    p = _problema_chiave(firmatario, giorno, lavoro) or _problema_cert(firmatario, quando, False)
    if p:
        raise _no("the TSA's certificate: " + p)
    ancore = {c.public_bytes(Encoding.DER) for c in radici}
    per_nome: dict = {}               # subject → {DER: certificate}, the anchors first
    for e in radici + certi:
        per_nome.setdefault(e.subject, {})[e.public_bytes(Encoding.DER)] = e
    firme: dict = {}                  # (DER, DER of an issuer) → the issuer's key verifies the signature
    problemi: dict = {}               # DER of an issuer → _problema_ca
    minimo = {firmatario.public_bytes(Encoding.DER): -1}   # DER → fewest certificates counted below it; never the signer
    difetti: List[str] = []
    livello = [(firmatario, 0, [])]   # (certificate, intermediates counted below its issuer, path up to it)
    for _ in range(MAX_CATENA):
        sopra = []
        for c, sotto, percorso in livello:
            for der, e in per_nome.get(c.issuer, {}).items():
                if der in minimo and minimo[der] <= sotto:
                    continue
                coppia = (c.public_bytes(Encoding.DER), der)
                if coppia not in firme:
                    try:
                        c.verify_directly_issued_by(e)
                        firme[coppia] = True
                    except (InvalidSignature,) + ERRORI_X509:
                        firme[coppia] = False
                if not firme[coppia]:
                    continue
                if der not in problemi:
                    problemi[der] = _problema_ca(e, quando, der in ancore, giorno, lavoro)
                p = problemi[der]
                if p is None:
                    massimo = _estensione(e, ExtensionOID.BASIC_CONSTRAINTS).value.path_length
                    p = "path length exceeded" if massimo is not None and sotto > massimo else None
                if p:
                    difetti.append("issuer certificate %x: %s" % (e.serial_number, p))
                    continue
                if der in ancore:
                    return [(c, e)] + percorso
                minimo[der] = sotto
                # RFC 5280 6.1.4 (l): a self-issued certificate is not counted
                sopra.append((e, sotto + (e.subject != e.issuer), [(c, e)] + percorso))
        livello = sopra
    raise _no(difetti[0] if difetti else "no chain from the signer's certificate to a trust anchor")


def _nome_firma(oid: str, pub, h: Optional[str] = None) -> Optional[str]:
    """The name of a signature in the registry of omega-nucleo-comune (JOSE names), or None when it has none:
    RSA of 2048 bits or more with the hash of `oid` (or `h`, for rsaEncryption); ECDSA only on the curve of its hash."""
    if oid in FIRMA_RSA and isinstance(pub, rsa.RSAPublicKey) and pub.key_size >= 2048:
        return {"sha256": "RS256", "sha384": "RS384", "sha512": "RS512"}.get(FIRMA_RSA[oid] or h)
    if oid in FIRMA_EC and isinstance(pub, ec.EllipticCurvePublicKey):
        return {("sha256", "secp256r1"): "ES256", ("sha384", "secp384r1"): "ES384",
                ("sha512", "secp521r1"): "ES512"}.get((FIRMA_EC[oid], pub.curve.name))
    return None


# ------------------------------------------------------------------ token

def _attributi(n: _Nodo) -> dict:
    out = {}
    for a in _set(n, 0xA0, "signedAttrs"):
        f = _seq(a, "Attribute", 2, 2)
        o = _oid(f[0], "attrType")
        if o in out:
            raise _forma("attribute %s twice" % o)
        out[o] = _set(f[1], 0x31, "attrValues")
    return out


def _singolo(attributi: dict, o: str, cosa: str) -> _Nodo:
    v = attributi.get(o, [])
    if len(v) != 1:
        raise _no("attribute %s: one value is needed" % cosa)
    return v[0]


def _ess_nomina(nodo: _Nodo, oid: str, c: x509.Certificate) -> Optional[str]:
    """None when this ESSCertID (RFC 5035 §6) or ESSCertIDv2 (RFC 5035 §4) names `c`, otherwise what differs."""
    f = _seq(nodo, "ESSCertID", 1, 3)
    nome = "sha256" if oid == OID_ESS_2 else "sha1"     # RFC 2634: the hash of ESSCertID is SHA-1 by definition
    if oid == OID_ESS_2 and f[0].tag == 0x30:
        nome = _hash(f.pop(0), "ESSCertIDv2")
    if not f or _ottetti(f[0], "certHash") != hashlib.new(nome, c.public_bytes(Encoding.DER)).digest():
        return "certificate"
    if len(f) > 2:
        raise _forma("ESSCertID: members")
    if len(f) == 2:
        s = _seq(f[1], "issuerSerial", 2, 2)
        nomi = _di_tipo(s[0], 0x30, "issuerSerial.issuer").figli()
        if (not any(g.tag == 0xA4 and g.valore == c.issuer.public_bytes() for g in nomi)
                or _intero(s[1], "issuerSerial.serial") != c.serial_number):
            return "issuer or serial"
    return None


def _ess(attributi: dict, firmatario) -> list:
    """RFC 5816 / RFC 5035: the first certificate id names the signer's certificate. → the ids after the first, as
    (attribute, node): they limit the path (_ess_percorso). Both attributes, when both are there, are read."""
    presenti = [o for o in (OID_ESS_2, OID_ESS_1) if o in attributi] or [OID_ESS_1]
    altri = []
    for oid in presenti:
        v = _seq(_singolo(attributi, oid, "signing-certificate"), "SigningCertificate", 1, 2)
        ids = _di_tipo(v[0], 0x30, "ESSCertIDs").figli()
        if not ids:
            raise _forma("ESSCertIDs: empty")
        differisce = _ess_nomina(ids[0], oid, firmatario)
        if differisce:
            raise _no("the signing-certificate attribute names another " + differisce)
        altri += [(oid, n) for n in ids[1:]]
    return altri


def _ess_percorso(altri: list, emittenti: list, ancore: set) -> None:
    """Rule 6c. RFC 5035 §3 (and §5 for version 1): «subsequent certificates limit the set of certificates that are
    used during validation»: each certificate of the path that is not an anchor is named, in each attribute that has
    ids after the first. And each such id names a certificate of the path: this half is not in the RFC, it is its
    erratum 6566 (held for document update) and what OpenSSL 3 does."""
    for oid, n in altri:
        if all(_ess_nomina(n, oid, e) for e in emittenti):
            raise _no("the signing-certificate attribute names a certificate that is not in the path")
    for oid in {o for o, _ in altri}:
        for e in emittenti:
            if e.public_bytes(Encoding.DER) not in ancore and all(_ess_nomina(n, o, e) for o, n in altri if o == oid):
                raise _no("the signing-certificate attribute limits the path and does not name certificate %x of it"
                          % e.serial_number)


def _firma_tsa(firmatario, oid: str, hash_attributi: str, firma: bytes, dati: bytes) -> None:
    try:
        pub = firmatario.public_key()
        if oid in FIRMA_RSA and isinstance(pub, rsa.RSAPublicKey) and pub.key_size >= 2048:
            pub.verify(firma, dati, padding.PKCS1v15(), HASH[FIRMA_RSA[oid] or hash_attributi]())
        elif oid in FIRMA_EC and isinstance(pub, ec.EllipticCurvePublicKey) and pub.curve.name in CURVE:
            pub.verify(firma, dati, ec.ECDSA(HASH[FIRMA_EC[oid]]()))
        else:
            raise _no("signature algorithm %s or key of the TSA not admitted" % oid)
    except InvalidSignature:
        raise _no("the TSA's signature does not verify") from None
    except (ValueError, TypeError, UnsupportedAlgorithm) as e:
        if isinstance(e, MarcaError):
            raise
        raise _no("the TSA's key cannot be read (%s)" % type(e).__name__) from None


GIORNO_DEL_TOKEN = object()   # adesso for verify.verifica_cartella: a renewal judges the keys of its link 0


def verifica_token(token: bytes, firma: bytes, radici, adesso: Optional[int] = None) -> Marca:
    """The token stamps `firma` (the raw COSE signature) and comes from a TSA under `radici` (rules 2 and 6); the keys
    of its path are judged on the day of `adesso` (seconds; default: the clock; GIORNO_DEL_TOKEN: the token's own day,
    only where a renewal whose link 0 is this token judges it on the day of its link 1)."""
    giorno = None if adesso is GIORNO_DEL_TOKEN else _giorno(int(time.time()) if adesso is None else adesso)
    return _verifica(token, lambda nome: impronta(firma, nome), radici, giorno)[0]


def _apri(token: bytes):
    """→ (TSTInfo bytes, digestAlgorithms, certificate nodes, [SignerInfos node]) of a token, read, not verified."""
    f = _seq(_uno(_limite(token), "ContentInfo"), "ContentInfo", 2, 2)
    if _oid(f[0], "contentType") != OID_SIGNED_DATA:
        raise _forma("contentType is not signedData")
    dentro = _di_tipo(f[1], 0xA0, "content").figli()
    if len(dentro) != 1:
        raise _forma("ContentInfo.content")
    sd = _seq(dentro[0], "SignedData", 4, 6)
    if _intero(sd[0], "SignedData.version") != 3:
        raise _forma("SignedData.version")
    elenco = [_algoritmo(a, "digestAlgorithms") for a in _set(sd[1], 0x31, "digestAlgorithms")]
    eci = _seq(sd[2], "encapContentInfo", 2, 2)
    if _oid(eci[0], "eContentType") != OID_TSTINFO:
        raise _forma("eContentType is not TSTInfo")
    contenuto = _di_tipo(eci[1], 0xA0, "eContent").figli()
    if len(contenuto) != 1:
        raise _forma("eContent")
    tst = _ottetti(contenuto[0], "eContent")
    resto = sd[3:]
    certi_nodi = resto.pop(0).figli() if resto[0].tag == 0xA0 else []
    if resto and resto[0].tag == 0xA1:
        raise _forma("SignedData.crls: not read by this verifier")
    if len(resto) != 1:
        raise _forma("SignedData: members")
    return tst, elenco, certi_nodi, resto


def _verifica(token: bytes, impronta_di, radici, giorno: Optional[str]):
    """→ (Marca, registry names of the token's signature and of every certificate up to the anchor, None for a
    signature the registry does not name, the certificates whose keys rule 6 judged). `impronta_di(hash name)`: the
    imprint the token must carry. `giorno`: the day the keys are judged on; None = the day of the token's time."""
    tst, elenco, certi_nodi, resto = _apri(token)
    nome, atteso, quando, accuratezza, tsa = _tstinfo(tst)
    if giorno is None:
        giorno = _giorno(max(0, min(math.floor(quando), longterm.MAX_TIME)))
    if atteso != impronta_di(nome):
        raise MarcaError("marca_impronta", "the token stamps something else (imprint of the receipt's signature)")

    if len(certi_nodi) > MAX_CERTIFICATI:
        raise _forma("more than %d certificates" % MAX_CERTIFICATI)
    certi = [_certificato(_di_tipo(c, 0x30, "certificate").grezzo) for c in certi_nodi]
    firme = _set(resto[0], 0x31, "signerInfos")
    if len(firme) != 1:
        raise _no("%d signers, one is needed" % len(firme))
    si = _seq(firme[0], "SignerInfo", 6, 7)
    if len(si) == 7:
        _di_tipo(si[6], 0xA1, "unsignedAttrs")     # not signed, nothing here reads them
    versione = _intero(si[0], "SignerInfo.version")
    if versione == 1:
        s = _seq(si[1], "issuerAndSerialNumber", 2, 2)
        serie = _intero(s[1], "serialNumber")
        scelti = [c for c in certi if c.serial_number == serie and c.issuer.public_bytes() == s[0].grezzo]
    elif versione == 3:
        ski = _di_tipo(si[1], 0x80, "subjectKeyIdentifier").valore
        scelti = [c for c in certi for e in [_estensione(c, ExtensionOID.SUBJECT_KEY_IDENTIFIER)]
                  if e is not None and e.value.digest == ski]
    else:
        raise _forma("SignerInfo.version")
    if not scelti:
        raise _no("the token does not hold its signer's certificate")
    firmatario = scelti[0]
    h = _hash(si[2], "SignerInfo.digestAlgorithm")
    if HASH_OID.get(_oid(si[2].figli()[0], "digestAlgorithm")) not in [HASH_OID.get(o) for o in elenco]:
        raise _forma("the signer's hash is not in digestAlgorithms")
    attributi = _attributi(si[3])
    if _oid(_singolo(attributi, OID_CONTENT_TYPE, "content-type"), "content-type") != OID_TSTINFO:
        raise _no("content-type attribute")
    if _ottetti(_singolo(attributi, OID_MESSAGE_DIGEST, "message-digest"), "message-digest") != \
            hashlib.new(h, tst).digest():
        raise _no("message-digest attribute: the token was changed")
    altri = _ess(attributi, firmatario)
    oid_firma = _algoritmo(si[4], "signatureAlgorithm")
    _firma_tsa(firmatario, oid_firma, h, _ottetti(si[5], "signature"), b"\x31" + si[3].grezzo[1:])   # RFC 5652 §5.4

    uso = _estensione(firmatario, ExtensionOID.EXTENDED_KEY_USAGE)
    if uso is None or not uso.critical or [o.dotted_string for o in uso.value] != [OID_EKU_TEMPO]:
        raise _no("the signer's certificate is not for time-stamping only (RFC 3161 §2.3)")
    ku = _estensione(firmatario, ExtensionOID.KEY_USAGE)
    if ku is not None and not (ku.value.digital_signature or ku.value.content_commitment):
        raise _no("the signer's keyUsage does not admit signatures")
    if tsa is not None and (len(tsa) != 1 or tsa[0].tag != 0xA4
                            or tsa[0].valore != firmatario.subject.public_bytes()):
        raise _no("TSTInfo.tsa is not the signer (RFC 3161 §2.4.2)")
    percorso = _catena(firmatario, certi, list(radici), quando, giorno)
    _ess_percorso(altri, [e for _, e in percorso], {c.public_bytes(Encoding.DER) for c in radici})
    nomi = [str(v.value) for o in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME)
            for v in firmatario.subject.get_attributes_for_oid(o)]
    algoritmi = [_nome_firma(oid_firma, firmatario.public_key(), h)] + [
        _nome_firma(c.signature_algorithm_oid.dotted_string, e.public_key()) for c, e in percorso]
    return Marca(quando, accuratezza, nome, ", ".join(nomi)), algoritmi, [firmatario] + [e for _, e in percorso]


# ------------------------------------------------------------------ renewal (omega-renewal/1 of omega-nucleo-comune)

RINNOVO = "renewal.json"
KIND = "rfc3161"


def controlla_marca(radici):
    """The `check_stamp` of longterm.verify_renewal: a token of a TSA under `radici` over `imprint` with the hash of
    its link → (T of rule 7, registry names of its signatures), or None when it does not hold or a name is missing.
    `radici`: a list (carica_radici). The keys of the path are judged on the day of the token's own time."""
    return _controllo(radici, None, [])


def _controllo(radici, giorni, visti: list):
    """check_stamp; `giorni[n]`: the day the keys of the n-th call are judged on (None: the token's own day). `visti`
    gets one entry per call, in order: (T, certificates whose keys were judged), or None when the token did not hold."""

    def check_stamp(kind, token, nome, imprint):
        n = len(visti)
        visti.append(None)
        if kind != KIND:
            return None
        try:
            m, algoritmi, certi = _verifica(token, lambda h: imprint if h == nome else None, radici,
                                            None if giorni is None else giorni[n])
        except MarcaError:   # classe-ok: C9 None is the contract: verify_renewal refuses the link (bad_stamp)
            return None
        visti[n] = (m.entro, certi)
        return None if None in algoritmi else (m.entro, tuple(algoritmi))
    return check_stamp


def verifica_rinnovo(dati: bytes, firma: bytes, radici, adesso: Optional[int] = None) -> dict:
    """The renewal document `dati` over `firma` (its link 0 stamps it as rule 2 does), at the time `adesso` (default:
    the clock) → the dict of longterm.verify_renewal; refused = MarcaError rinnovo_non_valido.

    Rule 6 on a renewal (0.4.0): the keys of the path of link n are judged on the day of the time of link n+1 (its proof
    of existence), those of the last link on the day of `adesso`. longterm.verify_renewal does not give check_stamp
    that day, so the document is verified twice: first with each link's keys judged on its own day (a key not
    admitted then is admitted on no later day), which gives the times; then with the days those times give, so that the
    path chosen is one admitted on its day. `renew_by` is no later than the last year in which every key of the last
    link's path is admitted."""
    adesso = int(time.time()) if adesso is None else adesso
    try:
        testo, digest = dati.decode("utf-8"), longterm.digest_of_bytes(cbor.dumps(firma))
        visti: list = []
        longterm.verify_renewal(testo, digest, _controllo(radici, None, visti), adesso)
        giorni = [_giorno(t) for t, _ in visti[1:]] + [_giorno(adesso)]
        visti = []
        try:
            r = longterm.verify_renewal(testo, digest, _controllo(radici, giorni, visti), adesso)
        except longterm.RenewalRefused:
            n = visti.index(None) if None in visti else -1
            if n < 0:
                raise
            raise MarcaError("rinnovo_non_valido", "%s: links[%d]" % (
                "expired" if n == len(giorni) - 1 else "renewed_too_late", n)) from None
    except UnicodeDecodeError:
        raise MarcaError("rinnovo_non_valido", "json: document") from None
    except longterm.RenewalRefused as e:
        raise MarcaError("rinnovo_non_valido", str(e)) from None
    fine = _fine_chiavi(visti[-1][1])
    if fine is not None:
        anno = (date.fromisoformat(fine) - timedelta(days=1)).year   # classe-ok: C13 a constant of the core's registry
        r["renew_by"] = anno if r["renew_by"] is None else min(r["renew_by"], anno)
    return r


def anello_0(dati: bytes) -> bytes:
    """The token of link 0 of the renewal document `dati`, already verified by verifica_rinnovo."""
    return longterm._links(dati.decode("utf-8"), longterm.DEFAULT)[0][2]


def _rinnovo_di(cartella: str):
    """(signature of the receipt of leaf 0, renewal document so far): the folder's renewal.json or, when there is none,
    a document whose link 0 is the token of the receipt. An export with no token = MarcaError marca_assente."""
    from pq_scitt.scitt import export as sx, verify as sv
    r = _foglia_0(cartella)[1]
    if os.path.lexists(os.path.join(cartella, RINNOVO)):
        dati = sv._leggi_file(cartella, RINNOVO)
        if isinstance(dati, sv.Esito):
            raise MarcaError("rinnovo_non_valido", sv.dettaglio_rinnovo(dati))
        try:
            return r.value[3], dati.decode("utf-8")
        except UnicodeDecodeError:
            raise MarcaError("rinnovo_non_valido", "json: document") from None
    if sx.H_CTT not in r.value[1]:
        raise MarcaError("marca_assente", "the receipt of leaf 0 carries no time-stamp token to renew")
    token = r.value[1][sx.H_CTT]
    return r.value[3], _link(None, token)


def _link(testo, token) -> str:
    """The document with one more link: the token's own hash, kind rfc3161. A token that is not bytes: _apri refuses."""
    try:
        return longterm.append_link(testo, _tstinfo(_apri(token)[0])[0], KIND, token)
    except longterm.RenewalRefused as e:
        raise MarcaError("rinnovo_non_valido", str(e)) from None


def richiesta_rinnovo(cartella: str, nome: str = "sha512") -> bytes:
    """TimeStampReq over the next link of the export's renewal (longterm.next_imprint, `nome` sha384 or sha512)."""
    firma, testo = _rinnovo_di(cartella)
    try:
        digest = longterm.next_imprint(testo, longterm.digest_of_bytes(cbor.dumps(firma)), nome)
    except longterm.RenewalRefused as e:
        raise MarcaError("rinnovo_non_valido", str(e)) from None
    return _richiesta(nome, digest)


def rinnova(cartella: str, token: bytes, radici, adesso: Optional[int] = None) -> dict:
    """Adds `token` as the next link of the export's renewal and writes renewal.json in the folder, only if the whole
    document verifies (verifica_rinnovo); refused = MarcaError and the folder as it was."""
    firma, testo = _rinnovo_di(cartella)
    nuovo = _link(testo, token).encode("ascii")
    if len(nuovo) > cbor.MAX_BYTES:            # what verify reads (_leggi_file): never write what it then refuses
        raise MarcaError("rinnovo_non_valido", "%s: larger than %d bytes" % (RINNOVO, cbor.MAX_BYTES))
    esito = verifica_rinnovo(nuovo, firma, radici, adesso)
    temporaneo = os.path.join(cartella, RINNOVO + ".new")
    try:
        f = open(temporaneo, "xb")             # never through a link or over a file left there
    except FileExistsError:
        raise MarcaError("rinnovo_non_valido", "%s.new exists: another renewal is being written, or one was "
                         "interrupted (remove it)" % RINNOVO) from None
    try:
        with f:
            f.write(nuovo)
        os.replace(temporaneo, os.path.join(cartella, RINNOVO))
    except BaseException:
        os.unlink(temporaneo)
        raise
    return esito


def descrivi_rinnovo(r) -> str:
    """One line for the dict of verifica_rinnovo, None = no renewal."""
    if r is None:
        return ""
    giorno = lambda t: (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=t)).strftime(   # noqa: E731
        "%Y-%m-%dT%H:%M:%SZ")                  # not fromtimestamp: Windows stops at the year 3000
    return "; renewal of %d links holds: upper bound %s, last stamp %s, %s%s" % (
        r["links"], giorno(r["not_after"]), giorno(r["last_stamp"]),
        "no end year in the registry" if r["renew_by"] is None else "renew by the end of %d" % r["renew_by"],
        ", deprecated now: " + " ".join(r["deprecated"]) if r["deprecated"] else "")


# ------------------------------------------------------------------ command line

FOGLIA_0 = "ts_000000.cose"


def _foglia_0(cartella: str):
    """(statement, receipt) of leaf 0 as CBOR values; not an export = MarcaError. Only read here, not verified."""
    from pq_scitt.scitt import export as sx, verify as sv
    dati = sv._leggi_file(cartella, FOGLIA_0)
    if isinstance(dati, sv.Esito):
        raise _forma(dati.dettaglio)
    try:
        _, _, nonprot, _, _ = sv._sign1(dati, FOGLIA_0)
        r = nonprot[sx.H_RECEIPTS][0]
        sv._sign1(r, "receipt")
    except (sv._Rifiuto, KeyError, IndexError, TypeError):
        raise _forma(FOGLIA_0 + ": not a Transparent Statement") from None
    return cbor.loads(dati), cbor.loads(r)


def allega(cartella: str, token: bytes, uscita: str, **verifica) -> Marca:
    """Writes in the NEW folder `uscita` the export of `cartella` with `token` on the receipt of leaf 0, after verifying
    it as verifica_cartella(uscita, **verifica) does; refused = MarcaError and no `uscita`. Every entry of `cartella`
    is copied through the verifier's reader: a folder, a link to a device, a pipe or a file over 4 MiB is a refusal."""
    from pq_scitt.scitt import export as sx, verify as sv
    statement, r = _foglia_0(cartella)
    if sx.H_CTT in r.value[1]:
        raise _forma("the export already carries a time-stamp token")
    r.value[1][sx.H_CTT] = token
    statement.value[1][sx.H_RECEIPTS][0] = cbor.dumps(r)
    nuova = cbor.dumps(statement)
    nomi = os.listdir(cartella)
    os.mkdir(uscita)                           # FileExistsError: never over another export
    try:
        for n in nomi:                         # regular files of bounded size only, as the verifier reads them
            dati = nuova if n == FOGLIA_0 else sv._leggi_file(cartella, n)
            if isinstance(dati, sv.Esito):
                raise _forma("%s: not a file of an export" % n)
            with open(os.path.join(uscita, n), "xb") as f:
                f.write(dati)
        e = sv.verifica_cartella(uscita, **verifica)
        if not e.ok:
            raise MarcaError(e.motivo, e.dettaglio)
    except BaseException:
        shutil.rmtree(uscita, ignore_errors=True)
        raise
    return e.campi["marca"]


def _main(argv=None) -> int:
    from pq_scitt.scitt import export as sx, verify as sv
    p = Parser(prog="pq-scitt timestamp", description="RFC 3161 time-stamp of an export (RFC 9921, "
               "CTT). No TSA is contacted: you send the request and bring the reply.")
    s = p.add_subparsers(dest="comando", required=True)
    q = s.add_parser("request", help="write the request for the TSA (application/timestamp-query)")
    q.add_argument("cartella", metavar="folder")
    q.add_argument("richiesta", metavar="request", help="NEW file, DER")
    q = s.add_parser("attach", help="check the reply and write the stamped export")
    q.add_argument("cartella", metavar="folder")
    q.add_argument("risposta", metavar="reply", help="the TSA's reply (TimeStampResp, DER)")
    q.add_argument("uscita", metavar="output", help="NEW folder")
    q.add_argument("--tsa-ca", required=True, metavar="PEM", help="trust anchors of the TSA")   # classe-ok: C19 leggi_radici reads it first (exit 2)
    q.add_argument("--alg", type=int, required=True, choices=sx.ALG_AMMESSI)   # classe-ok: C173 the choices close the list
    q.add_argument("--ts-pub", required=True)
    q.add_argument("--politica-pub", required=True)
    q = s.add_parser("renew-request", help="write the request for the next link of the renewal (%s)" % RINNOVO)
    q.add_argument("cartella", metavar="folder", help="a stamped export")
    q.add_argument("richiesta", metavar="request", help="NEW file, DER")
    q.add_argument("--hash", choices=("sha384", "sha512"), default="sha512")
    q = s.add_parser("renew-attach", help="check the reply and add it to %s in the export's folder" % RINNOVO)
    q.add_argument("cartella", metavar="folder")
    q.add_argument("risposta", metavar="reply", help="the TSA's reply (TimeStampResp, DER)")
    q.add_argument("--tsa-ca", required=True, metavar="PEM", help="trust anchors of every link")   # classe-ok: C19 leggi_radici reads it first (exit 2)
    a = p.parse_args(argv)
    try:
        if a.comando in ("request", "renew-request"):
            if a.comando == "request":
                dati, cosa = richiesta(_foglia_0(a.cartella)[1].value[3]), "SHA-512 imprint of the signature of the receipt of leaf 0"
            else:
                dati, cosa = richiesta_rinnovo(a.cartella, a.hash), "%s imprint of the next link of the renewal" % a.hash
            with open(a.richiesta, "xb") as f:
                f.write(dati)
            sx.stampa("request written: %s (%s)" % (a.richiesta, cosa))
            return 0
        if a.comando == "renew-attach":
            radici = sv.leggi_radici(a.tsa_ca)
            risposta = sv._leggi_file(os.path.dirname(a.risposta) or ".", os.path.basename(a.risposta))
            if isinstance(risposta, sv.Esito):
                raise _forma(risposta.dettaglio)
            r = rinnova(a.cartella, token_da_risposta(risposta), radici)
            sx.stampa("%s written in %s%s" % (RINNOVO, a.cartella, descrivi_rinnovo(r)))
            return 0
        ts, pol = bytes.fromhex(a.ts_pub), bytes.fromhex(a.politica_pub)
        radici = sv.leggi_radici(a.tsa_ca)
        risposta = sv._leggi_file(os.path.dirname(a.risposta) or ".", os.path.basename(a.risposta))
        if isinstance(risposta, sv.Esito):
            raise _forma(risposta.dettaglio)
        m = allega(a.cartella, token_da_risposta(risposta), a.uscita, alg_statement=a.alg, alg_receipt=a.alg,
                   chiave_ts=(a.alg, ts), chiave_politica=(a.alg, pol), radici_tsa=radici)
    except MarcaError as e:
        sx.stampa("REFUSED %s %s" % (e.motivo, e.dettaglio))
        return 1
    except OSError as e:
        sx.stampa("REFUSED %s" % type(e).__name__)
        return 1
    except ValueError as e:
        sx.stampa("REFUSED %s" % e)
        return 2
    sx.stampa("stamped export written: %s%s" % (a.uscita, sv.descrivi_marca(m)))
    return 0


if __name__ == "__main__":
    sys.exit(_main())
