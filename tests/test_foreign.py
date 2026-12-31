"""Statements and receipts of others (docs/FOREIGN.md): real files of other projects (NOTICE), then statements made here
with every algorithm, altered in every byte and in pairs. No reader or writer of the package makes the expected value of
a root: the trees are computed here with hashlib."""
import base64
import contextlib
import datetime
import functools
import hashlib
import io
import itertools
import json
import os
import random
import struct
import tempfile
import unittest
from unittest import mock

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pq_scitt.scitt import cbor, foreign as fo, verify as sv

DATI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
DID_VETTORI = os.environ.get("PQ_DIDX509")
DID_SHA256 = "696972b1f67f79fa7d3e2808506c689f8e9fffba5cde53c95c4c09ddadde9d4a"   # test-vectors.json at 38405b99, 227 cases
# files of others that are not in this repository (docs/FOREIGN.md, "Measured"): the CI job `foreign` fetches them by commit
CCF_ESEMPI = os.environ.get("PQ_CCF_SAMPLES")         # samples/ of ietf-wg-scitt/draft-ietf-scitt-receipts-ccf-profile, 1e95a8fb
VCP_RICEVUTE = os.environ.get("PQ_VCP_RECEIPTS")      # experiments/scitt-ccf08-receipt-context of veritaschain/vcp-spec, 8b6c14cc
MS_DID = ("did:x509:0:sha256:Y4_kPLadzPjZJlolSprOX2KUrSHotslPfI-zZz6dXyM::eku:1.3.6.1.4.1.311.76.59.1.1",
          "did:x509:0:sha256:XpiSJY-5_W2eFtxKzzlTDLi2-t53VuWW8UkfwtbhnQE::subject:CN:proofbundle-n53-es256")
ORA = 1798500000                                      # 2026-12-29
h = lambda b: hashlib.sha256(b).digest()              # noqa: E731


def dati_di(nome):
    with open(os.path.join(DATI, nome), encoding="ascii") as f:
        return {k: base64.b64decode(v) for k, v in json.load(f)["files"].items()}


def firma(chiave, alg, m):
    if isinstance(chiave, ec.EllipticCurvePrivateKey):
        n = (chiave.key_size + 7) // 8
        r, s = decode_dss_signature(chiave.sign(m, ec.ECDSA({32: hashes.SHA256, 48: hashes.SHA384, 66: hashes.SHA512}[n]())))
        return r.to_bytes(n, "big") + s.to_bytes(n, "big")
    if isinstance(chiave, rsa.RSAPrivateKey):
        a = {-37: hashes.SHA256, -38: hashes.SHA384, -39: hashes.SHA512}[alg]()
        return chiave.sign(m, padding.PSS(padding.MGF1(a), a.digest_size), a)
    return chiave.sign(m)


def pem(chiave):
    return chiave.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def sign1(chiave, prot, nonprot, payload, sotto=None):
    """COSE_Sign1; `sotto`: the detached payload under the signature."""
    p = cbor.dumps(prot)
    m = cbor.dumps(["Signature1", p, b"", payload if sotto is None else sotto])
    return cbor.Tag(18, [p, nonprot, payload, firma(chiave, prot[1], m)])


TS, EMITTENTE = ec.derive_private_key(7, ec.SECP384R1()), ec.derive_private_key(9, ec.SECP256R1())
CWT_TS = {1: "https://log.example", 2: "log", 6: ORA}


def voce_di(statement):
    v = cbor.loads_largo(statement).value
    return cbor.dumps(cbor.Tag(18, [v[0], {}, v[2], v[3]]))


def receipt1(voce, prot=None, vdp=None, chiave=TS):
    """RFC9162_SHA256: leaf 2 of 3, whose path is the root of the first two leaves."""
    altro = h(b"\1" + h(b"\0a") + h(b"\0b"))
    radice = h(b"\1" + altro + h(b"\0" + voce))
    prot = {1: -35, 4: b"log-key", 15: CWT_TS, 395: 1} if prot is None else prot
    return cbor.dumps(sign1(chiave, prot, {396: {-1: [cbor.dumps([3, 2, [altro]])]} if vdp is None else vdp}, None, radice))


def receipt2(voce, prove=None, radice=None, prot=None):
    a, b, interno = h(b"a"), h(b"b"), h(b"i")
    foglia = h(interno + h(b"ce:1.2:ff") + h(voce))
    radice = radice or h(a + h(foglia + b))
    prove = {-1: [cbor.dumps({1: [interno, "ce:1.2:ff", h(voce)], 2: [[False, b], [True, a]]})]} if prove is None else prove
    return cbor.dumps(sign1(TS, prot or {1: -35, 4: b"log-key", 15: CWT_TS, 395: 2}, {396: prove}, None, radice))


def mth(d):
    """Merkle Tree Hash of ccf-profile-08 §2.1 over the serialized transactions."""
    if len(d) == 1:
        return h(d[0])
    k = 1 << (len(d) - 1).bit_length() - 1
    return h(mth(d[:k]) + mth(d[k:]))


def prova_ccf(d, m):
    """The consistency proof of §4 from the first m transactions to all of d, from the definition: the anchor covers
    T[m - 2^t] to T[m - 1], the path is found from the root down."""
    def fratelli(lo, hi):
        if (lo, hi) == (m - (m & -m), m):
            return []
        k = lo + (1 << (hi - lo - 1).bit_length() - 1)
        return [*fratelli(lo, k), [False, mth(d[k:hi])]] if m <= k else [*fratelli(k, hi), [True, mth(d[lo:k])]]
    return {1: mth(d[m - (m & -m):m]), 2: fratelli(0, len(d))}


REGISTRO = [bytes([i]) * 96 for i in range(24)]       # transactions of an invented log


def receiptC(voce=None, prove=None, radice=None, prot=None, payload=None, m=(3,), n=5):
    """A receipt of consistency and nothing else, from the trees of m transactions to the one of n."""
    prove = [cbor.dumps(prova_ccf(REGISTRO[:n], x)) for x in m] if prove is None else prove
    return cbor.dumps(sign1(TS, prot or {1: -35, 4: b"log-key", 15: CWT_TS, 395: 2}, {396: {-2: prove}}, payload,
                            radice or mth(REGISTRO[:n])))


def statement(chiave=EMITTENTE, prot=None, payload=b"hello", receipt=(receipt1,), nonprot=None, sotto=None):
    prot = {1: -7, 3: "text/plain", 15: {1: "issuer.example", 2: "item"}} if prot is None else prot
    s = sign1(chiave, prot, {}, payload, sotto)
    voce = cbor.dumps(s)
    s.value[1].update(nonprot or {})
    if receipt:
        s.value[1][394] = [r(voce) for r in receipt]
    return cbor.dumps(s)


def chiavi(*k, kid=b"log-key"):
    return [fo.carica_chiavi(pem(x))[0]._replace(kid=kid) for x in k]


def esito(dati, **kw):
    kw = {"chiavi_ts": chiavi(TS), "chiavi_issuer": chiavi(EMITTENTE, kid=None), "adesso": ORA, **kw}
    e = sv.Esito(False, "mai") if dati is None else fo.verifica_statement(dati, **kw)
    return e.campi["verdict"] if e.ok else e.motivo


class TestFilesOfOthers(unittest.TestCase):
    def test_microsoft_ledger(self):
        d = dati_di("foreign_scitt_ccf_ledger.json")
        ts = fo.carica_chiavi(d["esrp-cts-cp/1227.572226.cose-public-set.cbor"])
        s = d["esrp-cts-cp/1227.572226.cose"]
        e = fo.verifica_statement(s, chiavi_ts=ts, did=MS_DID[0], adesso=ORA)
        self.assertEqual((e.motivo, e.campi["verdict"], e.campi["receipts"][0]["vds"]), (None, "PASS", "CCF_LEDGER_SHA256"))
        self.assertEqual(e.campi["statement"]["payload"], {"form": "hash, content not given", "hash": "sha384"})
        self.assertEqual(e.campi["receipts"][0]["not_applied"], ["ccf.v1"])
        for did, perche in ((MS_DID[0][:-1] + "2", "iss_differs"), (MS_DID[1], "iss_differs")):
            self.assertEqual(esito(s, chiavi_ts=ts, did=did, chiavi_issuer=None), perche)
        self.assertEqual(esito(s, chiavi_ts=ts, chiavi_issuer=None), "RECEIPT_ONLY")
        self.assertEqual(esito(s, chiavi_ts=ts, did=MS_DID[0], chiavi_issuer=None, contenuto=b"x"), "content_differs")

    def test_microsoft_altered_copies(self):
        d = {k[len("proofbundle/"):]: v for k, v in dati_di("foreign_scitt_ccf_ledger.json").items() if k.startswith("proofb")}
        ts = fo.carica_chiavi(d.pop("trusted-service-public-keys.cbor"))
        self.assertEqual({k[:-16]: esito(v, chiavi_ts=ts, did=MS_DID[1], chiavi_issuer=None) for k, v in d.items()}, {
            "valid-original-receipt": "PASS", "invalid-consistency-root-mismatch": "roots_differ",
            "invalid-duplicate-leaf-label": "cbor_chiave_ripetuta", "invalid-duplicate-proof-label": "cbor_chiave_ripetuta",
            "invalid-trailing-proof-data": "cbor_byte_in_coda", "invalid-trailing-receipt-data": "cbor_byte_in_coda"})

    def test_scitt_cose(self):
        d, avuti = dati_di("foreign_scitt_cose.json"), {}
        for caso in sorted({k.split("/")[0] for k in d}):
            f = lambda n: d[caso + "/" + n]   # noqa: B023,E731
            kw = {"chiavi_ts": fo.carica_chiavi(f("log-key.pub")), "chiavi_issuer": fo.carica_chiavi(f("issuer-key.pub")),
                  "receipt_staccate": [f("receipt.cose")], "contenuto": f("payload.bin")}
            avuti[caso] = esito(f("statement.cose"), voce="statement-sha256", **kw)
            self.assertEqual(avuti[caso] == "PASS", json.loads(f("expected.json"))["result"] == "VALID", caso)
            self.assertNotEqual(esito(f("statement.cose"), **kw), "PASS", caso)     # the entry the log does not use
        self.assertEqual(avuti, {"valid-eddsa": "PASS", "valid-es256": "PASS", "fail-tampered-path": "firma_receipt_non_valida",
                                 "fail-bad-statement-sig": "firma_statement_non_valida",
                                 "fail-unsupported-vds": "prova_fuori_profilo"})

    @unittest.skipUnless(DID_VETTORI, "PQ_DIDX509 does not name test-vectors.json: it is not kept in this repository")
    def test_did_x509_vectors(self):
        with open(DID_VETTORI, "rb") as f:
            dati = f.read()
        self.assertEqual(hashlib.sha256(dati).hexdigest(), DID_SHA256)
        conta, altri = {}, {}
        for v in json.loads(dati):
            valido, i = "document" in v["output"], v["input"]
            try:
                catena = [base64.urlsafe_b64decode(c + "==") for c in i["chain"]]
                quando = max(int(fo.timestamp._certificato(c).not_valid_before_utc.timestamp()) for c in catena) + 1
                certi, limite = fo._catena(catena, quando, "2026-12-29")
                fo.risolvi_did_x509(i["did"], certi)
                nostro = "ok" if limite is None else "x5chain_not_supported"
            except (sv._Rifiuto, fo.timestamp.MarcaError) as e:
                nostro = e.motivo
            conta[valido, nostro == "ok"] = conta.get((valido, nostro == "ok"), 0) + 1
            if valido and nostro != "ok":
                altri[v["id"]] = nostro
        self.assertEqual(altri, {
            "critical-certificate-policies-extension-is-accepted": "x5chain_not_supported",
            "san-within-permitted-subtree": "x5chain_not_supported",
            "key-agreement-only-leaf": "x5chain_invalid",                       # the leaf signs the statement
            "did-url-fragment-is-removed-from-document-id": "did_x509_invalid",     # a DID URL is not an iss
            "fulcio-selector-lowercase-percent-escapes-preserve-document-id": "did_x509_invalid"})
        self.assertEqual(conta, {(False, False): 120, (True, True): 102, (True, False): 5})


class TestStatement(unittest.TestCase):
    def test_every_algorithm(self):
        rsa_k = rsa.generate_private_key(65537, 3072)
        casi = [(ec.derive_private_key(5, ec.SECP256R1()), (-7, -9)), (TS, (-35, -51)),
                (ec.derive_private_key(5, ec.SECP521R1()), (-36, -52)), (rsa_k, (-37, -38, -39)),
                (ed25519.Ed25519PrivateKey.from_private_bytes(b"\1" * 32), (-8, -19)),
                (mldsa.MLDSA44PrivateKey.from_seed_bytes(b"\1" * 32), (-48,)),
                (mldsa.MLDSA65PrivateKey.from_seed_bytes(b"\1" * 32), (-49,)),
                (mldsa.MLDSA87PrivateKey.from_seed_bytes(b"\1" * 32), (-50,))]
        tutti = {a for _, x in casi for a in x}
        self.assertEqual(tutti, set(fo.NOMI))
        for k, ammessi in casi:
            for alg in sorted(tutti):
                prot = {1: alg, 15: {1: "issuer.example", 2: "item"}}
                try:
                    s = statement(k, prot)
                except (KeyError, TypeError):      # RSA with a number of another key: nothing to sign with
                    continue
                self.assertEqual(esito(s, chiavi_issuer=chiavi(k, kid=None)), "PASS" if alg in ammessi else "kid_altro_alg", alg)
            for r in (receipt1,):
                prot = {1: ammessi[0], 4: b"log-key", 395: 1}
                s = statement(receipt=(lambda v: r(v, prot, chiave=k),))   # noqa: B023
                self.assertEqual(esito(s, chiavi_ts=chiavi(k)), "PASS")
                self.assertEqual(esito(s, chiavi_ts=chiavi(k), iss_ts="x"), "cwt_fuori_profilo")

    def test_signatures_out_of_form(self):
        s = cbor.loads(statement())
        for firma_, atteso in ((s.value[3][:-1], "firma_lunghezza"), (s.value[3] + b"\0", "firma_lunghezza"), (bytes(64), "firma_statement_non_valida")):
            st = cbor.dumps(cbor.Tag(18, [s.value[0], {}, s.value[2], firma_]))
            self.assertEqual(esito(st, receipt_staccate=[receipt1(st)]), atteso)
        k = ed25519.Ed25519PrivateKey.from_private_bytes(b"\1" * 32)
        s = cbor.loads(statement(k, {1: -8, 15: {1: "i", 2: "s"}}))
        st = cbor.dumps(cbor.Tag(18, [s.value[0], {}, s.value[2], b"\1" + bytes(63)]))      # R the neutral point
        self.assertEqual(esito(st, receipt_staccate=[receipt1(st)], chiavi_issuer=chiavi(k, kid=None)), "chiave_ed25519_rifiutata")
        manca = mock.Mock(**{"verify.side_effect": UnsupportedAlgorithm("no")})
        self.assertEqual(esito(statement(prot={1: -49, 15: {1: "i", 2: "s"}}), chiavi_issuer=[fo.Chiave((-49,), manca, None)]),
                         "mldsa_non_disponibile")

    def test_every_byte_counts(self):
        """One bit of any byte: never PASS with other signed content. The unprotected header is not signed: what is left
        PASS there must still hold a verified receipt."""
        for r in (receipt1, receipt2):
            buono = statement(receipt=(r,))
            self.assertEqual(esito(buono), "PASS")
            voce, passati = voce_di(buono), 0
            for i in range(len(buono)):
                for bit in (0, 5):
                    m = bytearray(buono)
                    m[i] ^= 1 << bit
                    if esito(bytes(m)) == "PASS":
                        passati += 1
                        self.assertEqual(voce_di(bytes(m)), voce, i)
            self.assertLessEqual(passati, 4, r.__name__)

    def test_the_encoding_of_others(self):
        """Another order of the keys and long lengths are read, and the hash is over the bytes received."""
        prot = b"\xa3\x0f\xa2\x02\x64item\x01\x61i\x03\x61t\x01\x38\x06"           # {15: {2, 1}, 3, 1: -7}
        prot = prot.replace(b"\x01\x38\x06", b"\x01\x39\x00\x06")                    # -7 in two bytes
        f = firma(EMITTENTE, -7, cbor.dumps(["Signature1", prot, b"", b"hello"]))
        pezzi = lambda u: b"\xd8\x12\x84\x59\x00" + bytes([len(prot)]) + prot + u + b"\x45hello\x58\x40" + f  # noqa: E731
        for r in (receipt1, receipt2):
            buono = pezzi(b"\xa1\x19\x01\x8a" + cbor.dumps([r(pezzi(b"\xa0"))]))
            self.assertEqual(esito(buono), "PASS")
            self.assertEqual(esito(pezzi(b"\xa1\x19\x01\x8a" + cbor.dumps([r(voce_di(buono))]))),
                             "firma_receipt_non_valida" if r is receipt1 else "leaf_differs")
        with self.assertRaises(cbor.CBORError):
            cbor.loads(prot)                       # the closed reader stays closed
        for b, atteso in ((b"\xfb\x3f\xf8\0\0\0\0\0\0", 1.5), (b"\xc1\x01", cbor.Tag(1, 1)), (b"\x18\x01", 1)):
            self.assertEqual(cbor.loads_largo(b), atteso)
            self.assertRaises(cbor.CBORError, cbor.loads, b)
        self.assertEqual([cbor.loads_largo(bytes.fromhex(x)) for x in ("f93e00", "fa3fc00000", "fb3ff8000000000000")], [1.5] * 3)
        for b, perche in ((b"\xa2\x01\x01\x18\x01\x02", "cbor_chiave_ripetuta"), (b"\x9f\xff", "cbor_indefinito"), (b"\xf8\x20", "cbor_float_o_simple"),
                          (b"\xfc", "cbor_float_o_simple"),
                          (b"\x01\x01", "cbor_byte_in_coda"), (b"\x81" * 40 + b"\x01", "cbor_troppo_profondo")):
            with self.assertRaises(cbor.CBORError) as e:
                cbor.loads_largo(b)
            self.assertEqual(e.exception.motivo, perche)

    def test_headers(self):
        base = {1: -7, 15: {1: "i", 2: "s"}}
        for prot, nonprot, atteso in (
                ({**base, 2: [15]}, None, "PASS"), ({**base, 2: [77], 77: 1}, None, "crit_not_understood"),
                ({**base, 2: ["x"], "x": 1}, None, "crit_not_understood"), ({**base, 2: [15, 77]}, None, "crit_not_understood"),
                ({**base, 2: [258]}, None, "crit_not_understood"),   # a label this verifier applies, and not there
                ({**base, 2: []}, None, "crit_not_understood"), ({**base, 2: 15}, None, "crit_not_understood"),
                ({**base, 2: [[1]]}, None, "crit_not_understood"), (base, {2: [15]}, "crit_not_understood"),
                ({**base, 77: 1, "x": 2}, {78: 1}, "PASS"), ({**base, 77: 1}, {77: 1}, "label_repeated"),
                (base, {1: -7}, "label_repeated"), ({**base, 4: "k"}, None, "forma_cose"),
                ({**base, 1: -99}, None, "alg_not_admitted"), ({**base, 1: "ES256"}, None, "alg_not_admitted"),
                ({1: -7}, None, "cwt_fuori_profilo"), ({1: -7, 15: {1: "i"}}, None, "cwt_fuori_profilo"),
                ({1: -7, 15: {2: "s"}}, None, "cwt_fuori_profilo"), ({1: -7, 15: {1: 1, 2: "s"}}, None, "cwt_fuori_profilo"),
                ({**base, 394: []}, None, "label_repeated")):
            self.assertEqual(esito(statement(prot=prot, nonprot=nonprot)), atteso, (prot, nonprot))
        self.assertEqual(esito(statement(prot={**base, 394: [receipt1(b"")]}, receipt=())), "forma_cose")
        e = fo.verifica_statement(statement(prot={**base, 77: 1}, nonprot={"y": 1}), chiavi_ts=chiavi(TS), adesso=ORA)
        self.assertEqual(e.campi["statement"]["not_applied"], [77, "y"])
        e = fo.verifica_statement(statement(prot={**base, 2: [15], 34: 1}), chiavi_ts=chiavi(TS), adesso=ORA)
        self.assertEqual(e.campi["statement"]["not_applied"], [])
        for n, atteso in ((1, "PASS"), (8192, "PASS"), (8193, "cwt_fuori_profilo"), (0, "cwt_fuori_profilo")):
            self.assertEqual(esito(statement(prot={1: -7, 15: {1: "i" * n, 2: "s"}})), atteso)
        s = cbor.loads(statement())
        for v, atteso in ((s.value, "non_cose_sign1"), (cbor.Tag(18, [s.value[0].hex(), *s.value[1:]]), "forma_cose"),
                          (cbor.Tag(18, [*s.value[:2], "hello", s.value[3]]), "forma_cose"),
                          (cbor.Tag(18, [s.value[0], {394: [7]}, *s.value[2:]]), "forma_cose"), (cbor.Tag(18, s.value[:3]), "non_cose_sign1"), (7, "non_cose_sign1"),
                          (cbor.Tag(18, [s.value[0], [], *s.value[2:]]), "forma_cose"),
                          (cbor.Tag(18, [cbor.dumps([1]), *s.value[1:]]), "forma_cose"),
                          (cbor.Tag(18, [s.value[0], {394: []}, *s.value[2:]]), "forma_cose"),
                          (cbor.Tag(18, [s.value[0], {394: b""}, *s.value[2:]]), "forma_cose"),
                          (cbor.Tag(18, [s.value[0], {394: [b""] * 17}, *s.value[2:]]), "troppe_receipt")):
            self.assertEqual(esito(cbor.dumps(v)), atteso)
        self.assertEqual(esito(b"\xd8\x62" + statement()[1:]), "non_cose_sign1")         # tag 98, COSE_Sign
        self.assertEqual(esito(statement()[1:]), "non_cose_sign1")
        self.assertEqual(esito(statement(receipt=(receipt1,) * 16)), "PASS")

    def test_receipts_together(self):
        """Verified, not checked, wrong: every pair, both orders. A wrong one always refuses, a verified one is needed."""
        altro_kid = {1: -35, 4: b"other", 395: 1}
        buone = {"r1": receipt1, "r2": receipt2}
        ignote = {"vds": lambda v: receipt1(v, {1: -35, 4: b"log-key", 395: 3}), "kid": lambda v: receipt1(v, altro_kid),
                  "alg": lambda v: receipt1(v, {1: -99, 4: b"log-key", 395: 1})}
        no = {"entry": (lambda v: receipt1(v + b"x"), "firma_receipt_non_valida"),
              "ccf entry": (lambda v: receipt2(v + b"x"), "leaf_differs"),
              "alg of another key": (lambda v: receipt1(v, {1: -7, 4: b"log-key", 395: 1}), "kid_altro_alg"),
              "no vds": (lambda v: receipt1(v, {1: -35, 4: b"log-key"}), "vds_non_ammesso"),
              "unknown kid, two roots": (lambda v: receipt1(v, altro_kid, {-1: [cbor.dumps([1, 0, []]), cbor.dumps(
                  [3, 2, [b"\0" * 32]])]}), "roots_differ"),
              "crit": (lambda v: receipt1(v, {1: -35, 2: [9], 9: 0, 395: 1}), "crit_not_understood"),
              "not CBOR": (lambda v: b"\xff", "cbor_indefinito")}
        for b in buone.values():
            self.assertEqual(esito(statement(receipt=(b,))), "PASS")
            for x in [*buone.values(), *ignote.values()]:
                self.assertEqual({esito(statement(receipt=p)) for p in ((b, x), (x, b))}, {"PASS"})
        for x in [*buone.values(), *ignote.values(), None]:
            for nome, (n, perche) in no.items():
                for p in ((n, x), (x, n)) if x else ((n,),):
                    self.assertEqual(esito(statement(receipt=p)), perche, nome)
        for x, perche in zip(ignote.values(), ("vds_non_ammesso", "kid_ignoto", "alg_not_admitted")):
            self.assertEqual(esito(statement(receipt=(x,))), perche)
            self.assertEqual(esito(statement(receipt=(x, x)), chiavi_issuer=chiavi(TS, kid=None)), "kid_altro_alg")
            self.assertEqual(esito(statement(prot={1: -7, 15: {1: "i", 2: "s"}}, receipt=(x,)), contenuto=b"no"),
                             "content_differs")
        self.assertEqual(esito(statement(receipt=())), "receipt_assente")
        s = statement(receipt=())
        self.assertEqual(esito(s, receipt_staccate=[receipt1(s)]), "PASS")
        self.assertEqual(esito(statement(), iss_ts="https://log.example"), "PASS")
        self.assertEqual(esito(statement(), iss_ts="https://other.example"), "iss_differs")
        self.assertEqual(esito(statement(), chiavi_ts=chiavi(EMITTENTE, TS)[1:] + chiavi(EMITTENTE, kid=b"z")), "PASS")
        e = fo.verifica_statement(statement(receipt=(ignote["kid"], receipt2)), chiavi_ts=chiavi(TS), adesso=ORA)
        self.assertEqual([(x["result"], x.get("detail"), x.get("iat"), x.get("kid")) for x in e.campi["receipts"]],
                         [("not_checked", "receipt 1: no key given with kid " + b"other".hex(), None, None),
                          ("verified", None, ORA, b"log-key".hex())])
        e = fo.verifica_statement(statement(receipt=(ignote["kid"],)), chiavi_ts=chiavi(TS), adesso=ORA)
        self.assertEqual(e.dettaglio, "no receipt verified: receipt 1: no key given with kid " + b"other".hex())
        for t, atteso in ((0, 0), (-1, "cwt_fuori_profilo"), ("x", "cwt_fuori_profilo")):
            e = fo.verifica_statement(statement(receipt=(lambda v: receipt1(v, {1: -35, 395: 1, 15: {1: "l", 2: "s", 6: t}}),)),   # noqa: B023
                                      chiavi_ts=chiavi(TS), adesso=ORA)
            if atteso == 0:
                self.assertEqual((e.campi["receipts"][0]["iat"], e.campi["receipts"][0]["kid"]), (0, None))
            else:                        # up to c00b0df an iat that is not a time was read as no iat
                self.assertEqual((e.ok, e.motivo), (False, atteso))
        nullo = statement(receipt=(lambda v: receipt1(v, {1: -35, 395: 1, 15: None}),))
        self.assertEqual(esito(nullo), "cwt_fuori_profilo")
        # the key of the issuer: by kid, or the only one; two keys without a kid and a message without one = no choice
        self.assertEqual(esito(statement(), chiavi_issuer=chiavi(EMITTENTE, TS, kid=None)), "kid_ignoto")
        self.assertEqual(esito(statement(prot={1: -7, 4: b"z", 15: {1: "i", 2: "s"}}), chiavi_issuer=chiavi(EMITTENTE, kid=b"y")), "kid_ignoto")
        for kw in ({"voce": "x"}, {"did": "did:x509:0:x"}):
            self.assertRaises(ValueError, esito, statement(), **kw)
        senza_kid = statement(receipt=(lambda v: receipt1(v, {1: -35, 395: 1}),))
        self.assertEqual(esito(senza_kid), "PASS")
        self.assertEqual(esito(senza_kid, chiavi_ts=chiavi(TS) + chiavi(EMITTENTE, kid=b"z")), "kid_ignoto")

    def test_proofs_out_of_form(self):
        c = cbor.dumps
        for vdp, perche in (({}, "vdp_fuori_profilo"), ({-1: []}, "vdp_fuori_profilo"), ({-1: [[1]]}, "vdp_fuori_profilo"),
                            ({-1: [c([1, 0, []])] * 17}, "vdp_fuori_profilo"), ({-1: [c([1, 0, []])], -2: []}, "vdp_fuori_profilo"),
                            (7, "vdp_fuori_profilo"), ({-1: [c([1, 0])]}, "prova_fuori_profilo"), ({-1: [c([1, 1, []])]}, None),
                            ({-1: [c([0, 0, []])]}, "prova_fuori_profilo"), ({-1: [c([1, -1, []])]}, "prova_fuori_profilo"),
                            ({-1: [c([True, 0, []])]}, "prova_fuori_profilo"), ({-1: [c([3, 2, [b"x"]])]}, "prova_fuori_profilo"),
                            ({-1: [c([3, 2, [b"\0" * 32] * 65])]}, "prova_fuori_profilo"),
                            ({-1: [c([2 ** 64 - 1, 0, [b"\0" * 32] * 64])]}, "firma_receipt_non_valida"),
                            ({-1: [c([3, 2, [h(b"\1" + h(b"\0a") + h(b"\0b"))]])] * 16}, "PASS"), ({-1: [b"\x01\x01"]}, "cbor_byte_in_coda"),
                            ({-1: [c([4, 2, [b"\0" * 32]])]}, None), ({-1: [c([1, 0, []])]}, "firma_receipt_non_valida")):
            avuto = esito(statement(receipt=(lambda v: receipt1(v, vdp=vdp),)))   # noqa: B023
            self.assertEqual(avuto, perche) if perche else self.assertNotEqual(avuto, "PASS")
        uno = lambda v: cbor.dumps(sign1(TS, {1: -35, 395: 1}, {396: {-1: [c([1, 0, []])]}}, None, h(b"\0" + v)))   # noqa: E731
        self.assertEqual(esito(statement(receipt=(uno,))), "PASS")                 # one leaf: RFC 9942, erratum 9386

        i, a, b = h(b"i"), h(b"a"), h(b"b")
        f = lambda v: h(i + h(b"e") + h(v))   # noqa: E731
        buona = lambda v: {1: [i, "e", h(v)], 2: [[False, b]]}   # noqa: E731
        for prove, radice, perche in (
                (lambda v: {-1: [c(buona(v))]}, lambda v: h(f(v) + b), "PASS"),
                (lambda v: {-1: [c({**buona(v), 2: []})]}, f, "PASS"),
                (lambda v: {-1: [c(buona(v))]}, lambda v: h(b + f(v)), "firma_receipt_non_valida"),
                (lambda v: {-1: [c(buona(v))], -2: [c({1: f(v), 2: [[False, b]]})]}, lambda v: h(f(v) + b), "PASS"),
                (lambda v: {-1: [c(buona(v))], -2: [c({1: f(v), 2: [[True, b]]})]}, lambda v: h(f(v) + b), "prova_fuori_profilo"),
                (lambda v: {-1: [c(buona(v))], -2: [c({1: f(v), 2: []})]}, lambda v: h(f(v) + b), "prova_fuori_profilo"),
                (lambda v: {-1: [c({**buona(v), 2: [[False, b], [False, a], [True, a]]})], -2: [c({1: h(f(v) + b), 2: [[False, a], [True, a]]})]},
                 lambda v: h(a + h(h(f(v) + b) + a)), "PASS"),
                (lambda v: {-1: [c(buona(v))], -2: [c(7)]}, f, "prova_fuori_profilo"),
                (lambda v: {-1: [c(buona(v))], -2: [c({1: f(v), 2: [[False, b]], 3: 1})]}, lambda v: h(f(v) + b), "prova_fuori_profilo"),
                (lambda v: {-1: [c(buona(v))], -2: [c({1: f(v)[:31], 2: [[False, b]]})]}, lambda v: h(f(v) + b), "prova_fuori_profilo"),
                (lambda v: {-1: [c({**buona(v), 1: [i, "e", h(v)[:31]]})]}, f, "prova_fuori_profilo"),
                (lambda v: {-1: [c({1: [i, "e" * 1024, h(v)], 2: []})]}, lambda v: h(i + h(b"e" * 1024) + h(v)), "PASS"),
                (lambda v: {-1: [c({**buona(v), 2: [[False, b]] * 65})]}, f, "prova_fuori_profilo"),
                (lambda v: {-1: [c({**buona(v), 2: [[False, b]] * 64})]}, f, "firma_receipt_non_valida"),
                (lambda v: {-1: [c(buona(v))], -2: [c({1: a, 2: [[False, b]]})]}, lambda v: h(f(v) + b), "roots_differ"),
                (lambda v: {-1: [c(buona(v))], -3: []}, f, "vdp_fuori_profilo"), (lambda v: {-2: []}, f, "vdp_fuori_profilo"),
                (lambda v: {-1: []}, f, "vdp_fuori_profilo"), (lambda v: {}, f, "vdp_fuori_profilo"),
                (lambda v: {-1: [c({**buona(v), 3: 1})]}, f, "prova_fuori_profilo"),
                (lambda v: {-1: [c({**buona(v), 1: [i, "", h(v)]})]}, f, "prova_fuori_profilo"),
                (lambda v: {-1: [c({**buona(v), 1: [i, "e" * 1025, h(v)]})]}, f, "prova_fuori_profilo"),
                (lambda v: {-1: [c({**buona(v), 1: [i[:31], "e", h(v)]})]}, f, "prova_fuori_profilo"),
                (lambda v: {-1: [c({**buona(v), 1: [i, "e", h(v), 1]})]}, f, "prova_fuori_profilo"),
                (lambda v: {-1: [c({**buona(v), 2: [[0, b]]})]}, f, "prova_fuori_profilo"),
                (lambda v: {-1: [c({**buona(v), 2: [[False, b, 1]]})]}, f, "prova_fuori_profilo"),
                (lambda v: {-1: [c(buona(v)), c({**buona(v), 2: []})]}, f, "roots_differ")):
            s = statement(receipt=(lambda v: receipt2(v, prove(v), radice(v)),))   # noqa: B023
            self.assertEqual(esito(s), perche)

        def attaccato(vds, giusta):
            def r(v):
                radice = h(b"\0" + v) if vds == 1 else f(v)
                prove = {-1: [c([1, 0, []]) if vds == 1 else c({**buona(v), 2: []})]}
                return c(sign1(TS, {1: -35, 395: vds}, {396: prove}, radice if giusta else a))
            return esito(statement(receipt=(r,)))
        self.assertEqual([attaccato(*x) for x in ((1, True), (1, False), (2, True))],
                         ["PASS", "payload_receipt_attaccato", "payload_receipt_attaccato"])

    def test_content(self):
        cwt = {15: {1: "i", 2: "s"}}
        d = hashlib.sha384(b"doc").digest()
        for prot, payload, dato, atteso in (
                ({1: -7, 258: -43, **cwt}, d, None, "PASS"), ({1: -7, 258: -43, **cwt}, d, b"doc", "PASS"),
                ({1: -7, 258: -43, **cwt}, d, b"no", "content_differs"), ({1: -7, 258: -43, **cwt}, d[:47], None, "content_malformed"),
                ({1: -7, 258: -16, **cwt}, d, None, "content_malformed"), ({1: -7, 258: -99, **cwt}, d, None, "content_malformed"),
                ({1: -7, 258: -43, 3: "t", **cwt}, d, None, "content_malformed"), ({1: -7, **cwt}, b"doc", b"doc", "PASS"),
                ({1: -7, **cwt}, b"doc", b"dox", "content_differs")):
            self.assertEqual(esito(statement(prot=prot, payload=payload), contenuto=dato), atteso, prot)
        self.assertEqual(esito(statement(prot={1: -7, 258: [], **cwt}, payload=d)), "content_malformed")
        self.assertEqual(esito(statement(prot={1: -7, 258: -44, **cwt}, payload=hashlib.sha512(b"doc").digest()), contenuto=b"doc"), "PASS")
        forme = []
        for prot, payload in (({1: -7, **cwt}, b"doc"), ({1: -7, 258: -43, **cwt}, d)):
            for dato in (None, b"doc"):
                forme.append(fo.verifica_statement(statement(prot=prot, payload=payload), chiavi_ts=chiavi(TS), contenuto=dato,
                                                   adesso=ORA).campi["statement"]["payload"]["form"])
        self.assertEqual(forme, ["attached", "compared", "hash, content not given", "hash, compared"])
        for x in ({258: -43}, {259: "t"}, {260: "u"}):
            self.assertEqual(esito(statement(nonprot=x)), "content_malformed")
        self.assertEqual(esito(statement(prot={1: -7, 258: -43, **cwt}, payload=d, nonprot={3: "t"})), "content_malformed")
        staccato = statement(payload=None, sotto=b"doc")
        self.assertEqual([esito(staccato, contenuto=x) for x in (None, b"doc", b"no")],
                         ["content_missing", "PASS", "firma_statement_non_valida"])
        busta = statement(prot={1: -7, 258: -43, **cwt}, payload=None, sotto=d)
        self.assertEqual([esito(busta, contenuto=x) for x in (None, b"doc", b"no")],
                         ["content_missing", "PASS", "firma_statement_non_valida"])


class TestKeys(unittest.TestCase):
    def test_key_files(self):
        n = lambda v, x: v.to_bytes(x, "big")   # noqa: E731
        p = EMITTENTE.public_key().public_numbers()
        ec2 = {1: 2, 2: b"k", -1: 1, -2: n(p.x, 32), -3: n(p.y, 32)}
        ed = {1: 1, -1: 6, -2: ed25519.Ed25519PrivateKey.from_private_bytes(b"\1" * 32).public_key().public_bytes_raw()}
        q = rsa.generate_private_key(65537, 2048).public_key().public_numbers()
        rsa_k = {1: 3, -1: n(q.n, 256), -2: n(q.e, 3)}
        akp = {1: 7, 3: -48, -1: mldsa.MLDSA44PrivateKey.from_seed_bytes(b"\1" * 32).public_key().public_bytes_raw()}
        for k, alg in ((ec2, (-7, -9)), ({**ec2, -3: bool(p.y & 1)}, (-7, -9)), ({**ec2, 3: -9}, (-9,)), (ed, (-8, -19)),
                       (rsa_k, (-37, -38, -39)), (akp, (-48,)), ({**ec2, 4: [2]}, (-7, -9)), ({**ec2, "x5c": 1}, (-7, -9))):
            for file in (cbor.dumps(k), cbor.dumps([k])):
                self.assertEqual([c.algoritmi for c in fo.carica_chiavi(file)], [alg])
        self.assertEqual(fo.carica_chiavi(cbor.dumps(ec2))[0].pub.public_numbers(), p)
        self.assertEqual(fo.carica_chiavi(cbor.dumps({**ec2, -3: bool(p.y & 1)}))[0].pub.public_numbers(), p)
        self.assertEqual(len(fo.carica_chiavi(pem(TS) + pem(EMITTENTE))), 2)
        piccola = rsa.RSAPublicNumbers(65537, (1 << 2047) + 1)
        for k in ([], [ec2, ec2], [ec2] * 65, 7, {}, {**ec2, -4: b"x"}, {**ec2, 1: 4}, {**ec2, 1: True}, {**ec2, -1: 8},
                  {**ec2, -1: True}, {**ec2, -2: b"\0" * 32}, {**ec2, -2: b"\0" * 31}, {**ec2, -3: 1}, {**ec2, 3: -35},
                  {**ec2, 3: "ES256"}, {**ec2, 2: "k"}, {**ec2, 4: [1]}, {**ed, -2: b"\1" + b"\0" * 31}, {**ed, -1: 4},
                  {**ed, -4: b"x"}, {**rsa_k, -1: n(q.n >> 8, 255)}, {**rsa_k, -3: b"d"}, {**rsa_k, -2: b"\1"},
                  {1: 3, -1: n(piccola.n, 256), -2: b"\1\0\1"}, {**akp, 3: -49}, {**akp, -2: b"s"}, {1: 7, -1: akp[-1]},
                  {**akp, -1: b"x"}):
            with self.assertRaisesRegex(ValueError, "^keys_malformed ", msg=repr(k)[:80]):
                fo.carica_chiavi(cbor.dumps(k))
        def rsa_di(bit):
            q = rsa.generate_private_key(65537, bit).public_key()
            return q.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertRaisesRegex(ValueError, "under 2048", fo.carica_chiavi, rsa_di(2040))
        fo.carica_chiavi(rsa_di(2048), "2028-12-31")
        self.assertRaisesRegex(ValueError, "RSA key", fo.carica_chiavi, rsa_di(2048), "2029-01-01")
        self.assertEqual(len(fo.carica_chiavi(cbor.dumps([{**ec2, 2: b"%d" % i} for i in range(64)]))), 64)
        self.assertRaisesRegex(ValueError, "1 to 64", fo.carica_chiavi, cbor.dumps([{**ec2, 2: b"%d" % i} for i in range(65)]))
        ns, es = rsa_k[-1], rsa_k[-2]
        for k in ({1: 3, -1: list(ns), -2: es}, {1: 3, -1: ns, -2: list(es)}, {1: 3, -1: b"\0" * 769 + ns, -2: es},
                  {1: 3, -1: ns, -2: b"\0" * 30 + es}, {**ec2, -2: ec2[-2] + ec2[-3][:1], -3: ec2[-3][1:]}, {**ed, 1: True},
                  {**ec2, -3: list(ec2[-3])}, {**akp, -1: list(akp[-1][:9])}, {**ec2, -1: 8}, {**ec2, -2: "a" * 32},
                  {**ec2, -2: list(ec2[-2])}):
            with self.assertRaisesRegex(ValueError, "out of form|outside the list|without an ML-DSA", msg=repr(k)[:60]):
                fo.carica_chiavi(cbor.dumps(k))
        self.assertEqual(len(fo.carica_chiavi(cbor.dumps({1: 3, -1: b"\0" * 768 + ns, -2: b"\0" * 29 + es}))), 1)   # the bounds
        for d in range(-12, -2):
            self.assertRaisesRegex(ValueError, "private part", fo.carica_chiavi, cbor.dumps({**rsa_k, d: b"d"}))
        g = ec.derive_private_key(9, ec.SECP521R1()).public_key().public_numbers()
        self.assertEqual(fo.carica_chiavi(cbor.dumps({1: 2, -1: 3, -2: n(g.x, 66), -3: n(g.y, 66)}))[0].algoritmi, (-36, -52))
        self.assertRaises(ValueError, fo.carica_chiavi, cbor.dumps({**ec2, 4: {2: 2}}))
        con_alg = cbor.dumps({**ec2, 3: -9})
        self.assertEqual(con_alg.count(b"\x03\x28"), 1)
        self.assertRaises(ValueError, fo.carica_chiavi, con_alg.replace(b"\x03\x28", b"\x03\xf9\xc8\x80"))      # alg -9.0
        privata = EMITTENTE.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        ignota = b"0\x0a0\x05\x06\x03\x2a\x03\x04\x03\x01\0"             # a key of type 1.2.3.4
        ignota = b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(ignota) + b"-----END PUBLIC KEY-----\n"
        self.assertRaisesRegex(ValueError, "^keys_malformed a key this library does not support$", fo.carica_chiavi, pem(TS) + ignota)
        for file in (b"", b"x", privata, pem(TS) + b"x", pem(TS) + privata, b"\n-----BEGIN PUBLIC KEY-----\nAA\n-----END PUBLIC KEY-----"):
            with self.assertRaisesRegex(ValueError, "^keys_malformed "):
                fo.carica_chiavi(file)


class Catena:
    """Root, intermediate, leaf made here; each argument alters one thing."""
    def __init__(self, chiave=None, ca_leaf_ku=None, inter=None, fino=ORA + 10 ** 7, san=None, estranea=None, lunghezza=None,
                 inter_ku=None, vincoli=False, ancora=None, ca=None, eku=True, firme=("SHA256",) * 3, nome_foglia=(), estensioni=()):
        self.k = [chiave or ec.derive_private_key(21, ec.SECP256R1()), ec.derive_private_key(22, ec.SECP384R1()),
                  ec.derive_private_key(23, ec.SECP384R1())]
        if ca:                                           # the CA keys, and with them the hash of the signatures (None: Ed25519)
            self.k[1:] = ca
        nomi = [x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Acme: 1")])
                for n in ("Leaf", "Inter", "Root")]
        nomi[0] = x509.Name([*nomi[0], *(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, n) for n in nome_foglia)])
        t = lambda s: datetime.datetime.fromtimestamp(s, datetime.timezone.utc)   # noqa: E731
        self.certi = []
        for i in range(3):
            b = (x509.CertificateBuilder().subject_name(nomi[i]).issuer_name(nomi[min(i + 1, 2)]).serial_number(5 + i)
                 .public_key(self.k[i].public_key()).not_valid_before(t(ORA - 10 ** 7)).not_valid_after(t(fino if i == 0 else ORA + 10 ** 8)))
            if i and not (i == 1 and inter == "nothing"):
                b = b.add_extension(x509.BasicConstraints(inter is not False or i == 2, lunghezza if i == 2 and inter is not False
                                                          else None), critical=True)
            elif not i:
                if eku:
                    b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
                b = b.add_extension(x509.SubjectAlternativeName(san or [x509.DNSName("a.example")]), critical=True)
                for e in estensioni:                     # (oid, value, critical)
                    b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(e[0]), e[1]), critical=e[2])
                if estranea:
                    b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4"), b"\5\0"), critical=True)
            ku = ca_leaf_ku if i == 0 else inter_ku if i == 1 else None
            if ku is not None:
                b = b.add_extension(x509.KeyUsage(ku == "sign", False, False, False, False, ku == "cert", False, False, False), critical=True)
            if vincoli and i == 1:
                b = b.add_extension(x509.NameConstraints([x509.DNSName("example")], None), critical=False)
            self.certi.append(b.sign((ancora or self.k[2]) if i == 1 else self.k[min(i + 1, 2)], firme[i] and getattr(hashes, firme[i])()))
        self.der = [c.public_bytes(serialization.Encoding.DER) for c in self.certi]

    def did(self, predicati="::subject:CN:Leaf", i=2, h_nome="sha256"):
        d = hashlib.new(h_nome, self.der[i]).digest()
        return "did:x509:0:%s:%s%s" % (h_nome, base64.urlsafe_b64encode(d).rstrip(b"=").decode(), predicati)

    def esito(self, did=None, catena=None, alg=-7, x5t=None, receipt=receipt1, adesso=ORA, **kw):
        did = did or self.did()
        prot = {1: alg, 15: {1: did, 2: "s"}, 33: self.der if catena is None else catena}
        if x5t is not None:
            prot[34] = x5t
        return esito(statement(self.k[0], prot, receipt=(receipt,)), did=did, chiavi_issuer=None, adesso=adesso, **kw)


class TestDidX509(unittest.TestCase):
    def test_predicates(self):
        c = Catena(san=[x509.DNSName("a.example"), x509.RFC822Name("a@example.com"), x509.UniformResourceIdentifier("https://a.example/x")])
        for p, buono in (("::subject:CN:Leaf", 1), ("::subject:CN:Leaf:O:Acme%3A%201", 1), ("::subject:2.5.4.3:Leaf", 0),
                         ("::subject:CN:leaf", 0), ("::subject:CN:Leaf:O:x", 0), ("::subject:CN:Leaf:CN:Leaf", 0), ("::subject:CN", 0), ("::subject:XX:Leaf", 0),
                         ("::san:dns:a.example", 1), ("::san:email:a%40example.com", 1), ("::san:uri:https%3A%2F%2Fa.example%2Fx", 1),
                         ("::san:dns:b.example", 0), ("::san:uri:a.example", 0), ("::san:othername:1.2:x", 0), ("::san:dns", 0),
                         ("::eku:1.3.6.1.5.5.7.3.3", 1), ("::eku:1.3.6.1.5.5.7.3.1", 0), ("::eku:x", 0), ("", 0), ("::", 0),
                         ("::subject:CN:Leaf::eku:1.3.6.1.5.5.7.3.3", 1), ("::subject:CN:Leaf::eku:1.3.6.1.5.5.7.3.1", 0),
                         ("::fulcio-issuer:x", 0), ("::subject:CN:Leaf#k", 0), ("::subject:CN:Leaf?a=1", 0),
                         ("::subject:CN:%FF", 0), ("::subject:CN:Leaf\n", 0), ("::issuer:CN:Leaf", 0),
                         ("::subject:cn:Leaf", 0), ("::name:dns:a.example", 0), ("::use:1.3.6.1.5.5.7.3.3", 0),
                         ("::eku:1.3.6.1.5.5.7.3.3:1", 0), ("::san:dns:a.example:b", 0)):
            self.assertEqual(c.esito(c.did(p)), "PASS" if buono else "did_x509_invalid", p)
        for i, nome, atteso in ((1, "sha256", "PASS"), (2, "sha384", "PASS"), (2, "sha512", "PASS"), (0, "sha256", "did_x509_invalid"),
                                (2, "sha1", "did_x509_invalid")):
            self.assertEqual(c.esito(c.did(i=i, h_nome=nome)), atteso)
        self.assertEqual(c.esito(c.did() .replace(":0:", ":1:")), "did_x509_invalid")
        senza = Catena(eku=False)
        self.assertEqual((senza.esito(), senza.esito(senza.did("::eku:1.3.6.1.5.5.7.3.3"))), ("PASS", "did_x509_invalid"))
        import ipaddress
        dn = x509.DirectoryName(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")] * 2))
        for kw, atteso in (({"san": [x509.DirectoryName(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))]}, "PASS"),
                           ({"san": [dn]}, "did_x509_invalid"), ({"nome_foglia": ("a",)}, "PASS"),
                           ({"nome_foglia": ("a", "b")}, "did_x509_invalid"),
                           ({"san": [x509.IPAddress(ipaddress.ip_address("10.0.0.1"))]}, "did_x509_invalid")):
            self.assertEqual(Catena(**kw).esito(), atteso, kw)       # what a certificate says and is not read is no PASS

    def test_fulcio(self):
        """The certificates of the vectors are others'; here one thing changes at a time, up to the answer."""
        arco, s8 = "1.3.6.1.4.1.57264.1.", lambda b: b"\x0c" + bytes([len(b)]) + b
        self.assertEqual(list(fo._FULCIO.values()), [arco + str(i) for i in range(8, 25)])
        utente = lambda v, oid=arco + "7": x509.OtherName(x509.ObjectIdentifier(oid), v)   # noqa: E731
        c = Catena(san=[utente(s8(b"al!x")), x509.DNSName("a.example")], estensioni=[
            (arco + "1", b"https://old.example", False), (arco + "8", s8(b"https://new.example"), False),
            (arco + "9", b"raw", False), (arco + "10", b"\x0c\x81\x80" + b"a" * 128, False), (arco + "11", b"\x0c\x81\x7f" + b"a" * 127, False),
            (arco + "12", b"\x0c\x82\x01\x00" + b"b" * 256, False), (arco + "13", b"\x0c\x82\x00\x80" + b"a" * 128, False),
            (arco + "14", s8(b"x") + b"\0", False), (arco + "15", b"\x0c", False), (arco + "16", b"", False), (arco + "17", s8(b""), False),
            (arco + "18", s8(b"\xff"), False), (arco + "19", b"\x0c\xff", False), (arco + "20", b"\x16\x01x", False),
            (arco + "21", b"\x0c\x80x\0\0", False), (arco + "22", s8(b"a%2F"), False)])
        for p, buono in (("fulcio-issuer:old.example", 1), ("fulcio-issuer:https%3A%2F%2Fold.example", 0), ("fulcio-issuer:new.example", 0),
                         ("fulcio-issuer:old.example:x", 0), ("fulcio:issuer:https%3A%2F%2Fnew.example", 1), ("fulcio:issuer:new.example", 0),
                         ("fulcio:issuer", 0), ("fulcio:issuer:x:y", 0), ("fulcio:Issuer:x", 0), ("fulcio:build-signer-uri:raw", 0),
                         ("fulcio:build-signer-digest:" + "a" * 128, 1), ("fulcio:runner-environment:" + "a" * 127, 0),
                         ("fulcio:source-repository-uri:" + "b" * 256, 1), ("fulcio:source-repository-digest:" + "a" * 128, 0),
                         ("fulcio:source-repository-ref:x", 0), ("fulcio:source-repository-identifier:x", 0),
                         ("fulcio:source-repository-owner-uri:x", 0), ("fulcio:source-repository-owner-identifier:x", 0),
                         ("fulcio:build-config-uri:%FF", 0), ("fulcio:build-config-uri:%EF%BF%BD", 0), ("fulcio:build-config-digest:x", 0),
                         ("fulcio:build-trigger:x", 0), ("fulcio:run-invocation-uri:x", 0),
                         ("fulcio:source-repository-visibility-at-signing:a%252F", 1),
                         ("fulcio:source-repository-visibility-at-signing:a%2F", 0), ("fulcio:deployment-environment:x", 0),
                         ("san:othername:" + arco + "7:al%21x", 1), ("san:othername:" + arco + "7:al", 0), ("san:othername:al%21x", 0),
                         ("san:dns:" + arco + "7:al%21x", 0), ("san:othername:" + arco + "07:al%21x", 0), ("san:dns:a.example", 1),
                         ("san:othername:" + arco + "7:al%21x:x", 0), ("fulcio:othername:" + arco + "7:al%21x", 0),
                         ("fulcio-san:issuer:https%3A%2F%2Fnew.example", 0),
                         ("fulcio:issuer:https%3A%2F%2Fnew.example::fulcio-issuer:old.example", 1),
                         ("fulcio:issuer:https%3A%2F%2Fnew.example::fulcio-issuer:new.example", 0)):
            self.assertEqual(c.esito(c.did("::" + p)), "PASS" if buono else "did_x509_invalid", p)
        porta = Catena(estensioni=[(arco + "1", b"https://a.example:8", False)])
        for p, buono in (("a.example%3A8", 1), ("a.example:8", 0)):
            self.assertEqual(porta.esito(porta.did("::fulcio-issuer:" + p)), "PASS" if buono else "did_x509_invalid", p)
        senza = Catena()
        for p in ("fulcio-issuer:x", "fulcio:issuer:x"):
            self.assertEqual(senza.esito(senza.did("::" + p)), "did_x509_invalid")
        for san in (utente(b"\x16\x04al!x"), utente(s8(b"\xff")), utente(s8(b"x"), arco + "8"), utente(s8(b"x"), "1.2.3")):
            self.assertEqual(Catena(san=[san, x509.DNSName("a.example")]).esito(), "did_x509_invalid")
        for oid in (arco + "1", arco + "8", arco + "24"):
            self.assertEqual(Catena(estensioni=[(oid, s8(b"x"), True)]).esito(), "x5chain_invalid")

    def test_what_is_not_applied(self):
        """Not supported is not invalid, and what can be proved wrong is said first."""
        for kw in ({"estranea": True}, {"vincoli": True}):
            c = Catena(**kw)
            self.assertEqual(c.esito(), "x5chain_not_supported")
            self.assertEqual(c.esito(c.did("::subject:CN:x")), "did_x509_invalid")
            self.assertEqual(c.esito(adesso=ORA + 10 ** 9, receipt=lambda v: receipt1(v, {1: -35, 395: 1})), "x5chain_invalid")
            self.assertEqual(c.esito(x5t=7), "x5chain_invalid")
            c.k[0] = ec.derive_private_key(41, ec.SECP256R1())
            self.assertEqual(c.esito(), "firma_statement_non_valida")

    def test_chain(self):
        c, altra = Catena(), Catena(chiave=ec.derive_private_key(31, ec.SECP256R1()))
        no = "x5chain_invalid"
        for catena, atteso in ((c.der, "PASS"), (c.der[:1], no), (c.der[0], no), ([], no), ([c.der[0], c.der[2]], no),
                               (c.der[::-1], no), (c.der + [b"x"], no), ([*c.der[:2], c.der[1]], no), (c.der[:2] + [7], no), (7, no),
                               (c.der + c.der[2:] * 8, no), (c.der + c.der[2:] * 7, "PASS")):
            self.assertEqual(c.esito(catena=catena), atteso)
        self.assertEqual(c.esito(did=c.did(i=1), catena=c.der[:2]), "PASS")
        self.assertEqual(c.esito(catena=[altra.der[0]] + c.der[1:]), "firma_statement_non_valida")
        for kw, atteso in (({"ca_leaf_ku": "sign"}, "PASS"), ({"ca_leaf_ku": "cert"}, no), ({"inter": False}, no),
                           ({"inter_ku": "cert"}, "PASS"), ({"inter_ku": "sign"}, no), ({"lunghezza": 1}, "PASS"), ({"lunghezza": 0}, no),
                           ({"inter": "nothing"}, no), ({"firme": ("SHA3_256", "SHA256", "SHA256")}, no),
                           ({"firme": ("SHA256", "SHA3_256", "SHA256")}, no), ({"firme": ("SHA512", "SHA384", "SHA3_256")}, "PASS"),
                           ({"ca": [ed25519.Ed25519PrivateKey.from_private_bytes(bytes([i]) * 32) for i in (1, 2)], "firme": (None,) * 3}, "PASS"),
                           ({"ancora": ec.derive_private_key(40, ec.SECP384R1())}, no)):
            self.assertEqual(Catena(**kw).esito(), atteso, kw)
        for k, alg in ((ed25519.Ed25519PrivateKey.from_private_bytes(b"\1" * 32), -19), (mldsa.MLDSA65PrivateKey.from_seed_bytes(b"\1" * 32), -49),
                       (rsa.generate_private_key(65537, 2048), -37)):
            self.assertEqual(Catena(chiave=k).esito(alg=alg), "PASS")
        self.assertEqual(Catena(chiave=ec.derive_private_key(3, ec.SECP256K1())).esito(), no)
        self.assertEqual(c.esito(alg=-9), "PASS")
        x = hashlib.sha256(c.der[0]).digest()
        for x5t, atteso in (([-16, x], "PASS"), ([-16, x[:31] + b"x"], no), ([-15, x[:8]], no), (["SHA-256", x], no), (x, no), ([-16], no), (7, no), ([[], x], no), ([-16, x, x], no)):
            self.assertEqual(c.esito(x5t=x5t), atteso)
        self.assertEqual(esito(statement(c.k[0], {1: -7, 15: {1: c.did(), 2: "s"}}), did=c.did(), chiavi_issuer=None), no)

    def test_the_time_of_the_certificates(self):
        """Judged when the log says it registered the statement, else now (rule 10)."""
        scaduta = Catena(fino=ORA + 100)
        dopo = lambda t: lambda v: receipt1(v, {1: -35, 395: 1, 15: {1: "l", 2: "s", 6: t}})   # noqa: E731
        senza = lambda v: receipt1(v, {1: -35, 395: 1})   # noqa: E731
        for t, atteso in ((ORA + 100, "PASS"), (ORA + 101, "x5chain_invalid"), (ORA - 10 ** 7, "PASS")):
            self.assertEqual(scaduta.esito(receipt=dopo(t)), atteso)
        for r, adesso, atteso in ((receipt1, ORA + 10 ** 6, "PASS"), (dopo(ORA + 101), ORA, "x5chain_invalid"),
                                  (dopo(ORA - 10 ** 7 - 1), ORA, "x5chain_invalid"),
                                  (senza, ORA, "PASS"), (senza, ORA + 101, "x5chain_invalid")):
            self.assertEqual(scaduta.esito(receipt=r, adesso=adesso), atteso)
        # an iat that is not a time is not read as «no time» (RFC 8392 §2: an integer or a floating-point number)
        for iat in ("x", True, -1, [ORA], None, 253402300800, {}):
            self.assertEqual(scaduta.esito(receipt=dopo(iat)), "cwt_fuori_profilo", iat)

        def virgola(t):                                   # the same receipt with iat as a float of 64 bits
            def r(voce):
                altro = h(b"\1" + h(b"\0a") + h(b"\0b"))
                p = cbor.dumps({1: -35, 395: 1, 15: {1: "l", 2: "s", 6: 0}})
                p = p.replace(b"\x02\x61s\x06\x00", b"\x02\x61s\x06\xfb" + struct.pack(">d", t))
                m = cbor.dumps(["Signature1", p, b"", h(b"\1" + altro + h(b"\0" + voce))])
                return cbor.dumps(cbor.Tag(18, [p, {396: {-1: [cbor.dumps([3, 2, [altro]])]}}, None, firma(TS, -35, m)]))
            return r
        for t, atteso in ((ORA + 100.0, "PASS"), (ORA + 100.9, "PASS"), (ORA + 101.0, "x5chain_invalid"), (ORA - 1e7 - 0.5, "x5chain_invalid"),
                          (-0.5, "cwt_fuori_profilo"), (float("nan"), "cwt_fuori_profilo"), (float("inf"), "cwt_fuori_profilo"),
                          (253402300800.0, "cwt_fuori_profilo")):
            self.assertEqual(scaduta.esito(receipt=virgola(t)), atteso, t)
        # the time of a receipt that was not checked is nobody's
        kid = lambda v: receipt1(v, {1: -35, 4: b"other", 395: 1, 15: {1: "l", 2: "s", 6: ORA}})   # noqa: E731
        did = scaduta.did()
        s = statement(scaduta.k[0], {1: -7, 15: {1: did, 2: "s"}, 33: scaduta.der}, receipt=(kid, dopo(ORA + 101)))
        self.assertEqual(esito(s, did=did, chiavi_issuer=None), "x5chain_invalid")


class TestConsistency(unittest.TestCase):
    """docs/FOREIGN.md, rule 7a. The roots expected are computed here, from the definitions of the draft."""
    def risposta(self, *receipt, **kw):
        e = fo.verifica_statement(statement(receipt=receipt), chiavi_ts=chiavi(TS), adesso=ORA, **kw)
        return e.campi["receipts"] if e.ok else (e.motivo, e.dettaglio)

    def test_every_pair_of_sizes(self):
        """The older root is the root of the first m transactions, the newer one that of all n: 276 pairs, and all the m
        of one n in one receipt, in both orders."""
        visti = set()
        for n in range(2, 25):
            radici = [mth(REGISTRO[:m]).hex() for m in range(1, n + 1)]
            for m in [(x,) for x in range(1, n)] + [tuple(range(1, n))[-16:], tuple(range(1, n))[-16:][::-1]]:
                r = self.risposta(receipt2, lambda v: receiptC(m=m, n=n))[1]   # noqa: B023
                self.assertEqual((r["result"], r["older_roots"], r["newer_root"]),
                                 ("consistency", [radici[x - 1] for x in m], radici[-1]), (m, n))
                visti.add((m, n))
        self.assertGreater(len(visti), 276)

    def test_it_never_proves_the_statement(self):
        """Alone it is a refusal with its own reason; beside an inclusion the inclusion stands, and the word is another."""
        uno, due = lambda v: receiptC(), lambda v: receiptC(m=(7, 8), n=11)   # noqa: E731
        for r in ((uno,), (uno, due), (due,) * 16):
            self.assertEqual(self.risposta(*r), ("inclusion_missing", "no receipt verified: a receipt of consistency (here %d) "
                                                 "does not prove that the log has this statement" % len(r)))
            self.assertEqual(esito(statement(receipt=r)), "inclusion_missing")
        for buona in (receipt1, receipt2):
            for r in ((buona, uno), (uno, buona), (uno, buona, due), (uno, uno, buona)):
                self.assertEqual(esito(statement(receipt=r)), "PASS")
                self.assertEqual(esito(statement(receipt=r), chiavi_issuer=None), "RECEIPT_ONLY")
                self.assertEqual([x["result"] for x in self.risposta(*r)],
                                 ["verified" if x is buona else "consistency" for x in r])
        self.assertEqual(self.risposta(receipt2, uno)[1], {
            "result": "consistency", "vds": "CCF_LEDGER_SHA256", "alg": "ES384", "kid": b"log-key".hex(), "iss": "https://log.example",
            "sub": "log", "iat": ORA, "newer_root": mth(REGISTRO[:5]).hex(), "older_roots": [mth(REGISTRO[:3]).hex()], "not_applied": []})
        self.assertEqual(set(self.risposta(receipt2)[0]) & {"older_roots", "newer_root"}, set())
        # the leaf of this very statement as anchor, in the tree that has it: still a consistency
        foglia = lambda v: h(h(b"i") + h(b"ce:1.2:ff") + h(v))   # noqa: E731
        sua = lambda v: receiptC(prove=[cbor.dumps({1: foglia(v), 2: [[False, h(b"b")], [True, h(b"a")]]})],   # noqa: E731
                                 radice=h(h(b"a") + h(foglia(v) + h(b"b"))))
        self.assertEqual(self.risposta(sua)[0], "inclusion_missing")
        # an issuer that is wrong is said first, and a statement without receipts keeps its reason
        self.assertEqual(esito(statement(receipt=(uno,)), chiavi_issuer=chiavi(TS, kid=None)), "kid_altro_alg")
        self.assertEqual(esito(statement(receipt=())), "receipt_assente")

    def test_an_empty_list_beside_the_other_kind(self):
        """Rule 7, «never an empty list»: a kind of proof that holds does not cover the other kind when that one is empty or
        not a list. Without this test a verifier that skipped an empty list of inclusion proofs called the receipt `verified`."""
        def mista(v, **prove):
            d = [*REGISTRO[:4], h(b"i") + h(b"e") + h(v)]
            return receipt2(v, {-1: [cbor.dumps({1: [h(b"i"), "e", h(v)], 2: [[True, mth(d[:4])]]})],
                                -2: [cbor.dumps(prova_ccf(d, 3))], **{{"i": -1, "c": -2}[k]: x for k, x in prove.items()}}, mth(d))
        self.assertEqual(self.risposta(mista)[0]["result"], "verified")
        for prove in ({"i": []}, {"c": []}, {"i": 7}, {"c": 7}, {"i": {}}, {"c": b""}, {"i": [], "c": []}):
            for accanto in ((), (receipt1,), (lambda v: receiptC(),)):
                r = lambda v: mista(v, **prove)   # noqa: B023,E731
                self.assertEqual(self.risposta(*accanto, r), ("vdp_fuori_profilo", "receipt %d an array of 1 to 16 bstr" % (len(accanto) + 1)), prove)

    def test_what_the_answer_keeps(self):
        """One older root for each proof, in the order of the proofs, equal ones too; of several receipts not checked the
        reason is that of the first."""
        r = self.risposta(receipt2, lambda v: receiptC(m=(3, 3, 2), n=5))[1]
        self.assertEqual(r["older_roots"], [mth(REGISTRO[:x]).hex() for x in (3, 3, 2)])
        prot = {1: -35, 4: b"log-key", 15: CWT_TS, 395: 2}
        ignota, alg = (lambda v: receiptC(prot={**prot, 4: b"other"})), (lambda v: receiptC(prot={**prot, 1: -99}))   # noqa: E731
        for r, perche in (((ignota, alg), "kid_ignoto"), ((alg, ignota), "alg_not_admitted"), ((lambda v: receiptC(), alg, ignota), "alg_not_admitted")):
            self.assertEqual(esito(statement(receipt=r)), perche)

    def test_the_older_root_asked_for(self):
        """Rule 7a with radici_tenute (--older-root): the comparison of §7.3 is made here, and its absence refuses."""
        R = lambda m: mth(REGISTRO[:m])   # noqa: E731
        cons = lambda v: receiptC(m=(3, 4), n=7)   # noqa: E731
        no = ("older_root_not_found", "no receipt that holds has a consistency proof from a root given")
        r = self.risposta(receipt2, cons, radici_tenute=[R(4)])
        self.assertEqual((r[1]["result"], r[1]["older_roots_held"], "older_roots_held" in r[0]), ("consistency", [R(4).hex()], False))
        self.assertEqual(self.risposta(cons, receipt1, radici_tenute=[R(5), R(4), R(3)])[0]["older_roots_held"], [R(3).hex(), R(4).hex()])
        for x in (R(7), R(5), R(2), REGISTRO[2][:32], bytes(32)):               # the newer root, other roots, a leaf
            self.assertEqual(self.risposta(receipt2, cons, radici_tenute=[x]), no, x.hex())
        self.assertEqual(self.risposta(receipt2, radici_tenute=[R(3)]), no)     # no receipt of consistency at all
        self.assertEqual(self.risposta(receipt2, receipt1, radici_tenute=[R(3)]), no)
        self.assertEqual(self.risposta(cons, radici_tenute=[R(3)])[0], "inclusion_missing")        # what is missing of the statement first
        prot = {1: -35, 4: b"other", 15: CWT_TS, 395: 2}
        self.assertEqual(self.risposta(receipt2, lambda v: receiptC(prot=prot), radici_tenute=[R(3)]), no)   # not checked: it does not count
        self.assertEqual(self.risposta(receipt2, lambda v: receiptC(radice=R(6)), radici_tenute=[R(3)])[0], "firma_receipt_non_valida")

        def mista(v):                                                           # both kinds in one receipt: it counts
            d = [*REGISTRO[:4], h(b"i") + h(b"e") + h(v)]
            return receipt2(v, {-1: [cbor.dumps({1: [h(b"i"), "e", h(v)], 2: [[True, mth(d[:4])]]})], -2: [cbor.dumps(prova_ccf(d, 3))]}, mth(d))
        r = self.risposta(mista, radici_tenute=[R(3)])[0]
        self.assertEqual((r["result"], r["older_roots_held"]), ("verified", [R(3).hex()]))
        self.assertEqual(self.risposta(mista, radici_tenute=[R(4)]), no)

        def aggiunta(v):          # made by anybody from the receipt of inclusion, without a key: same signature, its leaf as anchor
            foglia = h(h(b"i") + h(b"ce:1.2:ff") + h(v))
            vera = cbor.loads_largo(receipt2(v))
            return cbor.dumps(cbor.Tag(18, [vera.value[0], {396: {-2: [cbor.dumps({1: foglia, 2: [[False, h(b"b")], [True, h(b"a")]]})]}}, None, vera.value[3]]))
        r = self.risposta(receipt2, aggiunta)
        self.assertEqual((r[1]["result"], r[1]["newer_root"]), ("consistency", r[0]["root"]))       # without the comparison it is in the answer
        self.assertEqual(self.risposta(receipt2, aggiunta, radici_tenute=[R(3)]), no)
        self.assertNotIn("older_roots_held", self.risposta(receipt2, cons)[1])                      # not asked: not there
        for x in ([], [b""], [R(3)[:31]], [R(3) + b"\0"], [R(3).hex()], [R(3), None]):
            with self.assertRaises(ValueError):
                fo.verifica_statement(statement(), chiavi_ts=chiavi(TS), radici_tenute=x)

    def test_both_kinds_in_one_receipt(self):
        def mista(v, m=(2, 3), altra=False):
            d = [*REGISTRO[:4], h(b"i") + h(b"e") + h(v)]                       # the statement is the last of 5
            prove = {-1: [cbor.dumps({1: [h(b"i"), "e", h(v)], 2: [[True, mth(d[:4])]]})],
                     -2: [cbor.dumps(prova_ccf(d, x)) for x in m]}
            if altra:
                prove[-2].append(cbor.dumps(prova_ccf(REGISTRO[:6], 3)))
            return receipt2(v, prove, mth(d))
        r = self.risposta(mista)[0]
        self.assertEqual((r["result"], r["older_roots"]), ("verified", [mth(REGISTRO[:2]).hex(), mth(REGISTRO[:3]).hex()]))
        self.assertEqual(set(r) & {"newer_root"}, set())
        self.assertEqual(self.risposta(receipt1, lambda v: mista(v, altra=True)), ("roots_differ", "receipt 2"))

    def test_what_is_wrong_is_seen(self):
        """A receipt of consistency that does not hold refuses, beside any other and in any order, and the detail names it;
        one that cannot be judged is in the answer."""
        p, c = prova_ccf(REGISTRO[:5], 3), cbor.dumps
        prot = {1: -35, 4: b"log-key", 15: CWT_TS, 395: 2}
        fuori, vdp = "prova_fuori_profilo", "vdp_fuori_profilo"
        x = b"\1" * 32
        no = [({"prove": q}, perche) for q, perche in (
            ([], vdp), ([p], vdp), (c(p), vdp), ([c(p)] * 17, vdp), ({1: c(p)}, vdp), ([c(p) + b"\0"], "cbor_byte_in_coda"),
            ([b""], "cbor_troncato"), ([c(c(p))], fuori), ([c([p[1], p[2]])], fuori), ([c({1: p[1]})], fuori), ([c({2: p[2]})], fuori),
            ([c({**p, 3: 0})], fuori), ([c({"1": p[1], "2": p[2]})], fuori), ([c({**p, 1: p[1][:31]})], fuori),
            ([c({**p, 1: p[1] + b"\0"})], fuori), ([c({**p, 1: "a" * 32})], fuori), ([c({**p, 1: None})], fuori), ([c({**p, 2: []})], fuori),
            ([c({**p, 2: {0: p[2][0]}})], fuori), ([c({**p, 2: [[0, x]]})], fuori), ([c({**p, 2: [[None, x]]})], fuori),
            ([c({**p, 2: [[False, x, 1]]})], fuori), ([c({**p, 2: [[False]]})], fuori), ([c({**p, 2: [[False, x[:31]]]})], fuori),
            ([c({**p, 2: [{0: False, 1: x}]})], fuori), ([c({**p, 2: [[False, x]] * 65})], fuori),
            ([c({**p, 2: [[False, x]] * 64})], "firma_receipt_non_valida"),
            ([c({**p, 2: [[True, p[2][0][1]], *p[2][1:]]})], fuori),                                      # the first a left one
            ([c({1: mth(REGISTRO[4:5]), 2: [[True, mth(REGISTRO[:4])]]})], fuori),                        # m == n
            ([c({**p, 2: p[2][::-1]})], "firma_receipt_non_valida"), ([c({**p, 2: p[2][:-1]})], "firma_receipt_non_valida"),
            ([c({**p, 1: x})], "firma_receipt_non_valida"), ([c({**p, 2: [*p[2], [False, x]]})], "firma_receipt_non_valida"),
            ([c(p), c(prova_ccf(REGISTRO[:6], 3))], "roots_differ"), ([c(prova_ccf(REGISTRO[:6], 3)), c(p)], "roots_differ"),
            ([b"\xa3\x01\x58\x20" + x + b"\x01\x58\x20" + p[1] + b"\x02" + c(p[2])], "cbor_chiave_ripetuta"))]
        no += [({"payload": mth(REGISTRO[:5])}, "payload_receipt_attaccato"), ({"radice": x}, "firma_receipt_non_valida"),
               ({"radice": mth(REGISTRO[:3])}, "firma_receipt_non_valida"), ({"prot": {**prot, 1: -7}}, "kid_altro_alg"),
               ({"prot": {**prot, 2: [9], 9: 0}}, "crit_not_understood"), ({"prot": {**prot, 15: {1: "l"}}}, "cwt_fuori_profilo"),
               ({"prot": {**prot, 15: {**CWT_TS, 6: "x"}}}, "cwt_fuori_profilo"), ({"prot": {**prot, 395: "2"}}, "vds_non_ammesso")]
        buona, sana = lambda v: receiptC(), lambda v: receiptC(m=(4,), n=9)   # noqa: E731
        for kw, perche in no:
            r = lambda v: receiptC(**kw)   # noqa: B023,E731
            for insieme in ((r,), (receipt1, r), (r, receipt1), (receipt2, r), (r, receipt2), (buona, r), (r, sana), (receipt2, buona, r)):
                motivo, dettaglio = self.risposta(*insieme)
                self.assertEqual((motivo, dettaglio.partition(":")[0].split()[:2]),
                                 (perche, ["receipt", str(insieme.index(r) + 1)]), (kw, dettaglio))
                self.assertEqual(dettaglio.count("receipt %d" % (insieme.index(r) + 1)), 1, dettaglio)
        s = statement(receipt=())
        fatte = [receipt2(s)] + [receiptC(**kw) for kw, _ in no]
        for a, b in itertools.permutations(range(1, len(fatte)), 2):            # two wrong ones: the first in the order given
            self.assertEqual(esito(s, receipt_staccate=[fatte[0], fatte[a], fatte[b]]), no[a - 1][1], (no[a - 1], no[b - 1]))
        unito = {**prot, 4: b"other"}
        for r, perche in ((lambda v: receiptC(prot=unito), "kid_ignoto"), (lambda v: receiptC(prot={**prot, 1: -99}), "alg_not_admitted"),
                          (lambda v: receiptC(prot={**prot, 395: 3}), "vds_non_ammesso"),
                          (lambda v: receipt1(v, vdp={-2: [c([1, 3, [x]])]}), "consistency_not_supported")):
            self.assertEqual(esito(statement(receipt=(r,))), perche)
            self.assertEqual(esito(statement(receipt=(buona, r))), perche)
            for insieme in ((receipt1, r), (r, receipt2), (r, buona, receipt2)):
                detto = self.risposta(*insieme)[insieme.index(r)]
                self.assertEqual((detto["result"], detto["reason"]), ("not_checked", perche))   # classe-ok: C115 the state is «result»
        for v1, perche in (([], vdp), ([7], vdp), ([b"\xff"], "cbor_indefinito")):
            self.assertEqual(esito(statement(receipt=(receipt1, lambda v: receipt1(v, vdp={-2: v1})))), perche)   # noqa: B023
        self.assertEqual(esito(statement(receipt=(lambda v: receipt1(v, vdp={-1: [c([1, 0, []])], -2: [c([1, 3, [x]])]}),))), vdp)
        for r, nome, atteso in ((buona, "https://log.example", "PASS"), (buona, "x", "iss_differs"),
                                (lambda v: receiptC(prot={**prot, 15: {1: "other", 2: "log"}}), "https://log.example", "iss_differs"),
                                (lambda v: receiptC(prot={1: -35, 395: 2}), "https://log.example", "cwt_fuori_profilo")):
            self.assertEqual(esito(statement(receipt=(receipt2, r)), iss_ts=nome), atteso)

    def test_its_time_is_not_a_registration(self):
        """Rule 10: an old and true receipt of consistency must not take the certificates back to when they were valid."""
        c = Catena(fino=ORA + 100)
        a = lambda t: {1: "l", 2: "s", 6: t}   # noqa: E731
        cons = lambda t: lambda v: receiptC(prot={1: -35, 395: 2, 15: a(t)})   # noqa: E731
        incl = lambda t: lambda v: receipt1(v, {1: -35, 395: 1, **({} if t is None else {15: a(t)})})   # noqa: E731
        prot = {1: -7, 15: {1: c.did(), 2: "s"}, 33: c.der}
        for ti, tc, adesso, atteso in ((None, ORA, ORA + 101, "x5chain_invalid"), (None, ORA + 101, ORA, "PASS"),
                                       (ORA + 101, ORA, ORA, "x5chain_invalid"), (ORA, ORA + 101, ORA + 101, "PASS"),
                                       (ORA, ORA - 10 ** 7 - 1, ORA, "PASS")):
            for r in ((incl(ti), cons(tc)), (cons(tc), incl(ti))):
                self.assertEqual(esito(statement(c.k[0], prot, receipt=r), did=c.did(), chiavi_issuer=None, adesso=adesso), atteso, (ti, tc))

        def mista(t):                          # both kinds of proof: it is `verified`, and its time counts
            def f(v):
                d = [*REGISTRO[:4], h(b"i") + h(b"e") + h(v)]
                return receipt2(v, {-1: [cbor.dumps({1: [h(b"i"), "e", h(v)], 2: [[True, mth(d[:4])]]})], -2: [cbor.dumps(prova_ccf(d, 3))]},
                                mth(d), {1: -35, 395: 2, 15: a(t)})
            return f
        for t, adesso, atteso in ((ORA, ORA + 101, "PASS"), (ORA + 101, ORA, "x5chain_invalid")):
            self.assertEqual(esito(statement(c.k[0], prot, receipt=(mista(t),)), did=c.did(), chiavi_issuer=None, adesso=adesso), atteso, t)

    def test_every_bit_counts(self):
        """Any bit of a receipt of consistency changed: it never holds."""
        giusta = receiptC(m=(3, 4), n=7)
        s = statement(receipt=())
        kw = {"chiavi_ts": chiavi(TS), "adesso": ORA}
        self.assertEqual(fo.verifica_statement(s, receipt_staccate=[giusta], **kw).motivo, "inclusion_missing")
        visti = {}
        for i in range(8 * len(giusta)):
            m = bytearray(giusta)
            m[i // 8] ^= 1 << i % 8
            e = fo.verifica_statement(s, receipt_staccate=[bytes(m)], **kw)
            self.assertFalse(e.ok)
            visti[e.motivo] = visti.get(e.motivo, 0) + 1
        self.assertNotIn("inclusion_missing", visti)        # the reason of a receipt that holds
        self.assertGreater(visti["firma_receipt_non_valida"] + visti["roots_differ"], sum(visti.values()) // 2)

    @unittest.skipUnless(CCF_ESEMPI, "PQ_CCF_SAMPLES does not name the samples of the draft: they are not kept in this repository")
    def test_samples_of_the_draft(self):
        """The 39 proofs and the 4 receipts of the working group. The leaves are those its README describes."""
        def leggi(*nome):
            with open(os.path.join(CCF_ESEMPI, *nome), "rb") as f:
                return f.read()
        d = [h(bytes(56) + struct.pack(">Q", i)) for i in range(70000)]

        @functools.lru_cache(None)
        def radice(lo, hi):                    # their leaf(i) is already the hash of the transaction
            k = lo + (1 << (hi - lo - 1).bit_length() - 1) if hi - lo > 1 else 0
            return h(radice(lo, k) + radice(k, hi)) if k else d[lo]
        conta = {}
        for tipo in ("valid", "invalid"):
            for nome in sorted(os.listdir(os.path.join(CCF_ESEMPI, "consistency-proofs", tipo))):
                m, n = map(int, nome[:-5].split("-")[-2:]) if tipo == "valid" else (23, 68)
                try:
                    nuova, (vecchia,) = fo._radice_ccf({-2: [cbor.loads_largo(leggi("consistency-proofs", tipo, nome))]}, b"")
                    detto = vecchia == radice(0, m), nuova == radice(0, n)
                except (sv._Rifiuto, cbor.CBORError) as e:
                    detto = e.motivo
                k = tipo if tipo == "valid" else "-".join(nome.split("-")[:1 + (nome[0] in "on")])
                conta[k, detto] = conta.get((k, detto), 0) + 1
        self.assertEqual(conta, {
            ("valid", (True, True)): 15, ("cddl", "prova_fuori_profilo"): 14, ("cddl", "vdp_fuori_profilo"): 1,
            ("older-root", (False, False)): 4, ("older-root", "prova_fuori_profilo"): 1,
            ("newer-root", (True, False)): 3, ("anchor", "prova_fuori_profilo"): 1})
        ts, s, no = fo.carica_chiavi(leggi("consistency-receipts", "keys.cbor")), statement(receipt=()), {}
        for nome in os.listdir(os.path.join(CCF_ESEMPI, "consistency-receipts", "invalid")):
            no[nome[:13]] = no.get(nome[:13], []) + [esito(s, chiavi_ts=ts, receipt_staccate=[leggi("consistency-receipts", "invalid", nome)])]
        self.assertEqual(no, {"newer-root-se": ["roots_differ"] * 2, "first-sibling": ["prova_fuori_profilo"] * 2})

    @unittest.skipUnless(VCP_RICEVUTE, "PQ_VCP_RECEIPTS does not name the receipts of vcp-spec: they are not kept in this repository")
    def test_receipts_of_veritaschain(self):
        """The 12 cases of veritaschain/vcp-spec #60 (invented data, say its authors) against their expected.json: this verifier
        decides `digest` and `signature_math`; `key`, `inclusion`, `continuity`, `checkpoint` are policies of theirs."""
        def leggi(*nome):
            with open(os.path.join(VCP_RICEVUTE, *nome), "rb") as f:
                return f.read()
        dato = lambda n: leggi("data", n + ".cbor")   # noqa: E731
        casi, attesi, locale, radici = (json.loads(leggi(*n)) for n in (("cases.json",), ("expected.json",), ("data", "local.json"), ("data", "tree.json")))
        ed = lambda x: ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(x))   # noqa: E731
        servizio = json.loads(bytes.fromhex(json.loads(leggi("data", "presented.json"))["service"]["body"]))
        kw = {"chiavi_ts": [fo.Chiave((-8, -19), ed(servizio["public"]), servizio["kid"].encode())], "adesso": ORA,
              "chiavi_issuer": [fo.Chiave((-8, -19), ed(locale["issuer_public"]), None)], "iss_ts": locale["service"]}
        uguali = {"digest": 0, "signature_math": 0, "link": 0}
        for caso in casi:
            suo, nomi = attesi[caso["id"]], [x for x in (caso["receipt"], caso["bridge"]) if x]
            if not caso["statement"]:                       # M3: this command does not run without the statement
                self.assertEqual(suo["digest"], "missing_statement")
                continue
            e = fo.verifica_statement(dato("candidate"), receipt_staccate=[dato(n) for n in nomi], **kw)
            if suo["digest"] == "mismatch":                 # M5: refused before the signature
                self.assertEqual((e.motivo, caso["receipt"]), ("leaf_differs", "Mtwo"))
                uguali["digest"] += 1
                continue
            self.assertEqual((e.motivo, e.campi["verdict"], suo["digest"], suo["signature_math"]), (None, "PASS", "pass", "pass"), caso["id"])
            uguali["digest"] += 1
            uguali["signature_math"] += 1
            r = e.campi["receipts"]
            self.assertEqual([x["result"] for x in r], ["verified", "consistency"][:len(r)])
            # the comparison left to the caller (rule 7a), here with the root their local.json holds and I or M as target
            prove = [x for x in r if "older_roots" in x]
            legame = ("no_proof" if not prove else "different_target" if prove[0].get("newer_root", r[0]["root"]) != r[0]["root"]
                      else "pass" if locale["latest_preverified_root"] in prove[0]["older_roots"] else "no_match")
            self.assertEqual(r[0]["root"], radici["R4"])
            if caso["prior"] == "pinned":                   # M2: they do not trust that root, a policy
                self.assertEqual(legame, suo["link"], caso["id"])
                uguali["link"] += 1
        self.assertEqual(uguali, {"digest": 11, "signature_math": 10, "link": 9})
        for nome, vecchia, nuova in (("C14", "R1", "R4"), ("C34", "R3", "R4"), ("C35", "R3", "R5")):
            self.assertEqual(esito(dato("candidate"), **{**kw, "receipt_staccate": [dato(nome)]}), "inclusion_missing")
            r = fo.verifica_statement(dato("candidate"), receipt_staccate=[dato(nome), dato("I")], **kw).campi["receipts"][0]
            self.assertEqual((r["older_roots"], r["newer_root"]), ([radici[vecchia]], radici[nuova]))


class TestCommandLine(unittest.TestCase):
    def _esegui(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            try:
                rc = fo._main(list(args))
            except SystemExit as e:
                return e.code, None
        return rc, json.loads(out.getvalue())

    def test_answers(self):
        with tempfile.TemporaryDirectory() as d:
            def file(nome, dati):
                with open(os.path.join(d, nome), "wb") as f:
                    f.write(dati)
                return os.path.join(d, nome)
            senza = statement(receipt=())
            s, ts, iss = file("s", statement()), file("ts", pem(TS)), file("iss", pem(EMITTENTE))
            cons = file("c", receiptC())
            vecchia, nuova = mth(REGISTRO[:3]).hex(), mth(REGISTRO[:5]).hex()
            nudo, r, vuoto = file("n", senza), file("r", receipt1(senza)), file("v", b"")
            base = (s, "--ts-keys", ts)
            for args, rc, verdetto in ((base + ("--issuer-keys", iss), 0, "PASS"), (base + ("--receipt-only",), 0, "RECEIPT_ONLY"),
                                       (base + ("--issuer-keys", ts), 1, "REFUSED"), (base + ("--issuer", "did:x509:0:x"), 1, "REFUSED"),
                                       (base + ("--receipt-only", "--payload", iss), 1, "REFUSED"),
                                       (base + ("--receipt-only", "--entry", "statement-sha256"), 1, "REFUSED"),
                                       (base + ("--receipt-only", "--ts-iss", "x"), 1, "REFUSED"),
                                       ((nudo, "--ts-keys", ts, "--issuer-keys", iss, "--receipt", r), 0, "PASS"),
                                       ((nudo, "--ts-keys", ts, "--issuer-keys", iss, "--receipt", cons, "--receipt", r), 0, "PASS"),
                                       ((nudo, "--ts-keys", ts, "--issuer-keys", iss, "--receipt", cons), 1, "REFUSED"),
                                       ((nudo, "--ts-keys", ts, "--issuer-keys", iss, "--receipt", cons, "--receipt", r, "--older-root", vecchia), 0, "PASS"),
                                       ((nudo, "--ts-keys", ts, "--issuer-keys", iss, "--receipt", cons, "--receipt", r, "--older-root", nuova, "--older-root", vecchia), 0, "PASS"),
                                       ((nudo, "--ts-keys", ts, "--issuer-keys", iss, "--receipt", cons, "--receipt", r, "--older-root", nuova), 1, "REFUSED"),
                                       (base + ("--issuer-keys", iss, "--older-root", vecchia), 1, "REFUSED"),
                                       (base + ("--issuer-keys", iss, "--older-root", vecchia.upper()), 2, None),
                                       (base + ("--issuer-keys", iss, "--older-root", vecchia[:63]), 2, None),
                                       (base + ("--issuer-keys", iss, "--older-root", vecchia + "0"), 2, None),
                                       (base + ("--issuer-keys", iss, "--older-root", ""), 2, None),
                                       (base + ("--issuer-keys", iss, "--older-root", "\u0661" * 64), 2, None),
                                       (base + ("--issuer-keys", iss, "--older-root"), 2, None),
                                       ((nudo, "--ts-keys", ts, "--issuer-keys", iss), 1, "REFUSED"),
                                       ((s, "--ts-keys", vuoto, "--receipt-only"), 2, "REFUSED"),
                                       ((os.path.join(d, "none"), "--ts-keys", ts, "--receipt-only"), 2, "REFUSED"),
                                       (base, 2, None), (base + ("--receipt-only", "--issuer-keys", iss), 2, None),
                                       (base + ("--receipt-only", "--entry", "x"), 2, None), ((s, "--receipt-only"), 2, None)):
                avuto, detto = self._esegui(*args)
                self.assertEqual((avuto, detto and detto["verdict"]), (rc, verdetto), args)
                if verdetto == "REFUSED":
                    self.assertIn(detto["reason"], sv.MOTIVI)   # classe-ok: C115 the verdict is asserted above
            qui = os.getcwd()
            os.chdir(d)
            try:
                self.assertEqual(self._esegui("s", "--ts-keys", "ts", "--receipt-only")[0], 0)
            finally:
                os.chdir(qui)


class TestGenerative(unittest.TestCase):
    def test_no_exception_and_no_false_pass(self):
        """Values put at random in place of any element of a good statement, at every depth, by pairs too: an answer
        every time, and PASS only when what is signed is unchanged."""
        rng = random.Random(20261229)
        valori = [None, True, False, 0, 1, -1, 2 ** 64 - 1, -2 ** 64, b"", b"\xa0", b"\0" * 32, "", "x", [], {}, [[]], {1: {}},
                  cbor.Tag(18, []), cbor.Tag(18, [b"", {}, b"", b""]), [b"\x40"]]

        def dentro(v, via=()):
            yield via
            if isinstance(v, cbor.Tag):
                yield from dentro(v.value, via + ("tag",))
            elif isinstance(v, (list, dict)):
                for k, x in (enumerate(v) if isinstance(v, list) else v.items()):
                    yield from dentro(x, via + (k,))
            elif isinstance(v, bytes) and v:
                with contextlib.suppress(cbor.CBORError):
                    interno = cbor.loads(v)
                    if isinstance(interno, (dict, list, cbor.Tag)):
                        yield from dentro(interno, via + ("bstr",))

        def cambia(v, via, nuovo):
            if not via:
                return nuovo
            if via[0] == "tag":
                return cbor.Tag(v.tag, cambia(v.value, via[1:], nuovo)) if isinstance(v, cbor.Tag) else v
            if via[0] == "bstr":
                return cbor.dumps(cambia(cbor.loads(v), via[1:], nuovo)) if isinstance(v, bytes) and v else v
            if isinstance(v, dict) and via[0] in v or isinstance(v, list) and type(via[0]) is int and 0 <= via[0] < len(v):
                v = v.copy()
                v[via[0]] = cambia(v[via[0]], via[1:], nuovo)
            return v

        c = Catena()
        did = c.did()
        for r in ((receipt1, receipt1), (receipt2, receipt2), (receipt2, receiptC)):
            s = statement(c.k[0], {1: -7, 15: {1: did, 2: "s"}, 33: c.der, 34: [-16, hashlib.sha256(c.der[0]).digest()]}, receipt=r)
            kw = {"did": did, "chiavi_issuer": None}
            self.assertEqual(esito(s, **kw), "PASS")
            v, visti = cbor.loads(s), {}
            vie = list(dentro(v))
            singoli = [((via, x),) for via, x in itertools.product(vie, valori)]
            coppie = [tuple((rng.choice(vie), rng.choice(valori)) for _ in range(2)) for _ in range(2000)]
            for prova in singoli + coppie:
                m = v
                with contextlib.suppress(cbor.CBORError):       # the first change broke a nested message: one change
                    for via, x in prova:
                        m = cambia(m, via, x)
                dati = cbor.dumps(m)
                e = esito(dati, **kw)
                visti[e] = visti.get(e, 0) + 1
                if e == "PASS":
                    self.assertEqual(voce_di(dati), voce_di(s), prova)
                    for x in fo.verifica_statement(dati, chiavi_ts=chiavi(TS), did=did, adesso=ORA).campi["receipts"]:
                        if x["result"] == "consistency":
                            self.assertEqual((x["older_roots"], x["newer_root"]), ([mth(REGISTRO[:3]).hex()], mth(REGISTRO[:5]).hex()), prova)
            self.assertGreater(len(visti), 15)


if __name__ == "__main__":
    unittest.main()
