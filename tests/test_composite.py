#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests of pq_scitt/composite.py and of alg -65556 in the SCITT export and verifier (docs/COMPOSITE.md).

Vectors not written here: RFC 10073, Appendix E, test case id-MLDSA65-ECDSA-P384-SHA512 (an unmodified portion of
the RFC in tests/data, read at use). The COSE example of draft-ietf-jose-pq-composite-sigs-07 (A.2) is read from
the file PQ_SCITT_DRAFT_COMPOSITE names, when it is set: the draft is not kept in this repository.
"""
import base64
import hashlib
import json
import os
import random
import re
import shutil
import sys
import tempfile
import unittest

RADICE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RADICE)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature  # noqa: E402

from pq_scitt import composite as C  # noqa: E402
from pq_scitt.scitt import cbor  # noqa: E402
from pq_scitt.scitt import export as sx  # noqa: E402
from pq_scitt.scitt import verify as sv  # noqa: E402
import test_scitt as T  # noqa: E402

ALG = sx.ALG_COMPOSITA
N = C.ORDINE_P384
DRAFT07_SHA256 = "a107fdac2cd2bf4e819daaa37604ed5ef418c29663b20059e74e2441a837d563"


def _vettore_rfc():
    with open(os.path.join(RADICE, "tests", "data", "rfc10073_appendix_e_mldsa65_p384.txt"), encoding="utf-8") as f:
        parti = f.read().split("-----\n")
    comune = json.loads("{" + "".join(r.strip() for r in parti[1].split("\n")).rstrip(",") + "}")
    caso = json.loads("".join(r.strip() for r in parti[2].split("\n")).rstrip(","))
    d = base64.b64decode
    return {"m": d(comune["m"]), "ctx": d(comune["ctx"]), "pk": d(caso["pk"]), "sk": d(caso["sk"]), "s": d(caso["s"]),
            "s_ctx": d(caso["sWithContext"]), "tcId": caso["tcId"]}


def _altra_s(firma):
    """The same signature with (r, n - s) in the ECDSA part: valid for RFC 10073, another byte string."""
    r, s = decode_dss_signature(firma[C.MLDSA_FIRMA:])
    return firma[:C.MLDSA_FIRMA] + encode_dss_signature(r, N - s)


class Banco(T.Banco):
    """T.Banco with three composite keys."""

    def __init__(self, n=5, **kw):
        self.privati = [C.genera() for _ in range(3)]
        vecchio = T._firmatario
        fila = [sx.firmatario_composita(p) for p in self.privati]
        T._firmatario = lambda alg: fila.pop(0)
        try:
            super().__init__(ALG, n=n, **kw)
        finally:
            T._firmatario = vecchio


class TestVettoreRFC10073(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = _vettore_rfc()

    def test_le_lunghezze_della_rfc(self):
        v = self.v
        self.assertEqual(v["tcId"], C.NOME)
        self.assertEqual((len(v["pk"]), len(v["sk"])), (2049, 96))        # RFC 10073 Appendix A
        self.assertEqual((C.LUNGHEZZA_PUB, C.LUNGHEZZA_PRIV, C.FIRMA_MIN, C.FIRMA_MAX), (2049, 96, 3317, 3413))
        self.assertEqual(v["m"], b"The quick brown fox jumps over the lazy dog.")

    def test_chiave_pubblica_dalla_privata(self):
        self.assertEqual(C.chiave_pubblica(self.v["sk"]), self.v["pk"])

    def test_le_due_firme_della_rfc(self):
        v = self.v
        self.assertIsNone(C.verifica(v["pk"], v["m"], v["s"]))
        self.assertIsNone(C.verifica(v["pk"], v["m"], v["s_ctx"], v["ctx"]))
        self.assertEqual(C.verifica(v["pk"], v["m"], v["s"], v["ctx"]), "mldsa")        # the context is signed
        self.assertEqual(C.verifica(v["pk"], v["m"], v["s_ctx"]), "mldsa")
        self.assertEqual(C.verifica(v["pk"], v["m"] + b" ", v["s"]), "mldsa")

    def test_ogni_parte_da_sola_non_basta(self):
        v = self.v
        altra = C.genera()
        nostra = C.firma(altra, v["m"])                                    # valid under another key
        solo_ml = v["s"][:C.MLDSA_FIRMA] + nostra[C.MLDSA_FIRMA:]
        solo_ec = nostra[:C.MLDSA_FIRMA] + v["s"][C.MLDSA_FIRMA:]
        self.assertEqual(C.verifica(v["pk"], v["m"], solo_ml), "ecdsa")
        self.assertEqual(C.verifica(v["pk"], v["m"], solo_ec), "mldsa")
        misto = v["pk"][:C.MLDSA_PUB] + C.chiave_pubblica(altra)[C.MLDSA_PUB:]
        self.assertEqual(C.verifica(misto, v["m"], v["s"]), "ecdsa")
        self.assertEqual(C.verifica(misto, v["m"], solo_ml), None)        # the control: that pair of parts is a key

    def test_firma_nostra_con_la_chiave_della_rfc(self):
        v = self.v
        for ctx in (b"", v["ctx"], b"\x00", b"c" * 255):
            f = C.firma(v["sk"], v["m"], ctx)
            self.assertIsNone(C.verifica(v["pk"], v["m"], f, ctx))
            self.assertFalse(C._s_alta(f[C.MLDSA_FIRMA:]))
        with self.assertRaises(C.ErroreComposita):
            C.firma(v["sk"], v["m"], b"c" * 256)
        self.assertEqual(C.verifica(v["pk"], v["m"], v["s"], b"c" * 256), "ctx")

    def test_m_primo_scritto_qui(self):
        m = b"abc"
        self.assertEqual(C.m_primo(m), b"CompositeAlgorithmSignatures2025" + b"COMPSIG-MLDSA65-ECDSA-P384-SHA512"
                         + b"\x00" + hashlib.sha512(m).digest())
        self.assertEqual(C.m_primo(m, b"xy")[65:68], b"\x02xy")

    def test_le_parti_con_le_primitive_direttamente(self):
        """The two parts checked here with `cryptography` alone, without the module under test."""
        v = self.v
        mp = (b"CompositeAlgorithmSignatures2025" + b"COMPSIG-MLDSA65-ECDSA-P384-SHA512" + b"\x00"
              + hashlib.sha512(v["m"]).digest())
        mldsa.MLDSA65PublicKey.from_public_bytes(v["pk"][:1952]).verify(
            v["s"][:3309], mp, b"COMPSIG-MLDSA65-ECDSA-P384-SHA512")
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), v["pk"][1952:]).verify(
            v["s"][3309:], mp, ec.ECDSA(hashes.SHA384()))


class TestChiuso(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = _vettore_rfc()
        cls.priv = C.genera()
        cls.pub = C.chiave_pubblica(cls.priv)
        cls.m = b"message"
        cls.f = C.firma(cls.priv, cls.m)

    def test_s_alta(self):
        alta = _altra_s(self.f)
        self.assertNotEqual(alta, self.f)
        self.assertIsNone(C.verifica(self.pub, self.m, alta))              # RFC 10073 takes both
        self.assertEqual(C.verifica_profilo(self.pub, self.m, alta), "s_alta")
        self.assertIsNone(C.verifica_profilo(self.pub, self.m, self.f))
        for _ in range(12):                                                # a signature made here is always low
            self.assertIsNone(C.verifica_profilo(self.pub, self.m, C.firma(self.priv, self.m)))

    def test_s_alta_al_confine(self):
        r = 5
        meta = N // 2
        for s, alta in ((meta, False), (meta + 1, True), (1, False), (N - 1, True)):
            self.assertEqual(C._s_alta(encode_dss_signature(r, s)), alta, s)

    def test_chiave_fuori_forma(self):
        pub, m, f = self.pub, self.m, self.f
        for k in (b"", pub[:-1], pub + b"\x00", pub[:C.MLDSA_PUB], pub[C.MLDSA_PUB:]):
            self.assertEqual(C.verifica(k, m, f), "chiave")
        x = int.from_bytes(pub[C.MLDSA_PUB + 1:C.MLDSA_PUB + 49], "big")
        fuori = pub[:C.MLDSA_PUB] + b"\x04" + x.to_bytes(48, "big") + (1).to_bytes(48, "big")
        self.assertEqual(C.verifica(fuori, m, f), "chiave")                # not on the curve
        for primo in (0, 2, 3, 5, 6, 7, 255):                              # compressed and hybrid forms, infinity
            self.assertEqual(C.verifica(pub[:C.MLDSA_PUB] + bytes([primo]) + pub[C.MLDSA_PUB + 1:], m, f), "chiave")
        for k in (None, 1, "x", bytearray(pub), memoryview(pub), [pub]):
            self.assertEqual(C.verifica(k, m, f), "tipo")
            self.assertEqual(C.verifica(pub, k, f), "tipo")
            self.assertEqual(C.verifica(pub, m, k), "tipo")
            self.assertEqual(C.verifica(pub, m, f, k), "tipo")

    def test_firma_fuori_forma(self):
        pub, m, f = self.pub, self.m, self.f
        ml, e = f[:C.MLDSA_FIRMA], f[C.MLDSA_FIRMA:]
        r, s = decode_dss_signature(e)
        for g in (b"", ml, ml + b"\x30\x00", ml + e[:7], f + b"\x00" * (C.FIRMA_MAX + 1 - len(f))):
            self.assertEqual(C.verifica(pub, m, g), "firma_lunghezza", len(g))

        def intero(x, zeri=0):
            b = x.to_bytes((x.bit_length() + 8) // 8 or 1, "big")
            b = b"\x00" * zeri + b
            return b"\x02" + bytes([len(b)]) + b

        def seq(corpo, lunga=False):
            return b"\x30" + (b"\x81" if lunga else b"") + bytes([len(corpo)]) + corpo
        self.assertEqual(seq(intero(r) + intero(s)), e)                   # the encoder of this test writes DER
        for nome, g in (("long form length", seq(intero(r) + intero(s), lunga=True)),
                        ("a zero too many", seq(intero(r, 1) + intero(s))),
                        ("a zero too many in s", seq(intero(r) + intero(s, 1))),
                        ("bytes after", e + b"\x00"), ("bytes after inside", seq(intero(r) + intero(s) + b"\x05\x00")),
                        ("one integer", seq(intero(r)) + b"\x00" * 8), ("three integers", seq(intero(r) + intero(s) + intero(1))),
                        ("r = 0", seq(intero(0) + intero(s))), ("s = 0", seq(intero(r) + intero(0))),
                        ("r = n", seq(intero(N) + intero(s))), ("s = n", seq(intero(r) + intero(N))),
                        ("s = n + s", seq(intero(r) + intero(N + s))) if N + s < 1 << 391 else ("r = n", seq(intero(N) + intero(s))),
                        ("not a sequence", b"\x31" + e[1:]), ("octet string", b"\x04" + e[1:]),
                        ("raw r || s", r.to_bytes(48, "big") + s.to_bytes(48, "big")),
                        ("negative r", seq(b"\x02\x01\x80" + intero(s))), ("empty integer", seq(b"\x02\x00" + intero(s)))):
            esito = C.verifica(pub, m, ml + g)
            self.assertIn(esito, ("firma_der", "firma_lunghezza"), nome)
            self.assertIsNotNone(C.verifica_profilo(pub, m, ml + g), nome)

    def test_i_confini_della_lunghezza_arrivano_alla_firma(self):
        """The shortest and the longest ECDSA part are read as signatures (and do not verify): the refusal is of the
        ECDSA part, not of the length."""
        pub, m, ml = self.pub, self.m, self.f[:C.MLDSA_FIRMA]
        corta, lunga = encode_dss_signature(1, 1), encode_dss_signature(N - 1, N - 1)
        self.assertEqual((len(corta), len(lunga)), (C.ECDSA_MIN, C.ECDSA_MAX))
        self.assertEqual(C.verifica(pub, m, ml + corta), "ecdsa")
        self.assertEqual(C.verifica(pub, m, ml + lunga), "ecdsa")
        self.assertEqual(C.verifica(pub, m, ml + corta[:-1]), "firma_lunghezza")
        self.assertEqual(C.verifica(pub, m, ml + lunga + b"\x00"), "firma_lunghezza")

    def test_una_firma_che_non_verifica_non_esce(self):
        """`firma` checks its own value: with a backend whose signature does not verify, or has high s, an error."""
        from unittest import mock
        with mock.patch.object(C, "verifica", return_value="ecdsa"):
            with self.assertRaises(C.ErroreComposita):
                C.firma(self.priv, self.m)
        with mock.patch.object(C, "_s_alta", return_value=True):
            with self.assertRaises(C.ErroreComposita):
                C.firma(self.priv, self.m)
        self.assertIsNone(C.verifica_profilo(self.pub, self.m, C.firma(self.priv, self.m)))

    def test_chiave_privata_fuori_forma(self):
        p = self.priv
        self.assertEqual(p[32:39], bytes.fromhex("303e0201010430"))
        self.assertEqual(p[-9:], bytes.fromhex("a00706052b81040022"))
        zero = p[:39] + bytes(48) + p[-9:]
        ordine = p[:39] + N.to_bytes(48, "big") + p[-9:]
        for k in (b"", p[:-1], p + b"\x00", p[:32], zero, ordine, p[:32] + b"\x31" + p[33:], p[:-1] + b"\x23",
                  p[:38] + b"\x31" + p[39:], None, "x" * 96, bytearray(p)):
            with self.assertRaises(C.ErroreComposita):
                C.chiave_pubblica(k)
            with self.assertRaises(C.ErroreComposita):
                C.firma(k, b"m")
        ultimo = p[:39] + (N - 1).to_bytes(48, "big") + p[-9:]
        self.assertEqual(len(C.chiave_pubblica(ultimo)), 2049)             # n - 1 is a key
        for cattivo in (None, "m", bytearray(b"m")):
            with self.assertRaises(C.ErroreComposita):
                C.firma(p, cattivo)
            with self.assertRaises(C.ErroreComposita):
                C.firma(p, b"m", cattivo)

    def test_chiavi_nuove_ogni_volta(self):
        a, b = C.genera(), C.genera()
        self.assertNotEqual(a[:32], b[:32])
        self.assertNotEqual(a[39:87], b[39:87])

    def test_generativo_nessuna_firma_cambiata_passa(self):
        """Every change of a byte, a cut or an insertion gives a refusal; (r, n - s) is the one other valid form
        for RFC 10073, and the profile refuses it."""
        rnd = random.Random(10073)
        pub, m, f = self.pub, self.m, self.f
        alta = _altra_s(f)
        visti = set()
        for _ in range(4000):
            g = bytearray(f)
            come = rnd.randrange(4)
            # two changes in three fall in the ECDSA part and its DER header, where the form is decided
            i = rnd.randrange(len(g)) if rnd.random() < 0.33 else rnd.randrange(C.MLDSA_FIRMA - 2, len(g))
            if come == 0:
                g[i] ^= 1 << rnd.randrange(8)
            elif come == 1:
                del g[i]
            elif come == 2:
                g.insert(i, rnd.randrange(256))
            else:
                g[i] = rnd.randrange(256)
            g = bytes(g)
            if g == f:
                continue
            esito = C.verifica_profilo(pub, m, g)
            visti.add(esito)
            self.assertIsNotNone(esito, g[C.MLDSA_FIRMA:].hex())
            if C.verifica(pub, m, g) is None:
                self.assertEqual(g, alta)
        self.assertLessEqual({"mldsa", "ecdsa", "firma_der"}, visti)


class TestNelProfilo(unittest.TestCase):
    """alg -65556 in the export and in the verifier."""

    @classmethod
    def setUpClass(cls):
        cls.b = Banco(n=5)

    def test_il_numero_e_di_uso_privato(self):
        self.assertEqual(ALG, -65556)
        self.assertLess(ALG, -65536)                                       # IANA: "less than -65536"
        self.assertEqual(sx.ALG_AMMESSI, (-19, -8, -49, -65556, -48, -50, -51))
        self.assertEqual(sx.TABELLA_ALG, 2)
        self.assertEqual(sx.LUNGHEZZA_CHIAVE[ALG], 2049)
        for n, ammessa in ((3316, False), (3317, True), (3413, True), (3414, False), (3309, False), (64, False)):
            self.assertEqual(sx.lunghezza_firma_ammessa(ALG, n), ammessa, n)
        for alg, n in ((-19, 64), (-8, 64), (-49, 3309), (-48, 2420), (-50, 4627), (-51, 96)):
            self.assertTrue(sx.lunghezza_firma_ammessa(alg, n))
            self.assertFalse(sx.lunghezza_firma_ammessa(alg, n + 1) or sx.lunghezza_firma_ammessa(alg, n - 1))

    def test_andata_e_ritorno(self):
        b = self.b
        for i, ts in enumerate(b.es["transparent"]):
            e = b.verifica(ts, i, radice_attesa=b.es["radice"], tree_size_atteso=6)
            self.assertTrue(e.ok, (i, e))
        t, rc, _ = T._scomponi(b.es["transparent"][1])
        self.assertEqual(cbor.loads(t.value[0])[1], ALG)
        self.assertEqual(cbor.loads(rc.value[0])[1], ALG)
        self.assertEqual(t.value[0][1:7], bytes.fromhex("013a00010013"))       # 1: -65556, an integer on 4 bytes

    def test_un_altro_numero_e_un_altro_algoritmo(self):
        b = self.b
        ts = b.es["transparent"][1]
        for alg in (-49, -19, -8, -56, -65557, None, "x"):
            e = b.verifica(ts, alg_statement=alg)
            self.assertFalse(e.ok)
            self.assertIn(e.motivo, ("alg_non_atteso", "alg_atteso_mancante"), alg)
        # the same key bytes declared under -49: the map kid -> (alg, key) names another algorithm
        e = b.verifica(ts, chiavi_issuer={b.ISS.kid: (-49, b.ISS.pub)})
        self.assertEqual((e.ok, e.motivo), (False, "kid_altro_alg"))
        # a statement signed with ML-DSA-65 alone is not read as composite, nor the reverse
        solo = T.Banco(sx.ALG_MLDSA65, n=5)
        self.assertFalse(solo.verifica(solo.es["transparent"][1], alg_statement=ALG, alg_receipt=ALG).ok)

    def _receipt_con(self, ts, firma=None, alg=None):
        _, rc, _ = T._scomponi(ts)
        v = list(rc.value)
        if firma is not None:
            v[3] = firma
        if alg is not None:
            mappa = cbor.loads(v[0])
            mappa[1] = alg
            v[0] = cbor.dumps(mappa)
        return T._con_receipt(ts, v)

    def test_il_numero_e_sotto_la_firma(self):
        b = self.b
        ts = b.es["transparent"][1]
        e = b.verifica(self._receipt_con(ts, alg=-56), alg_receipt=-56)        # the number the draft asks for
        self.assertEqual((e.ok, e.motivo), (False, "alg_non_atteso"))
        e = b.verifica(self._receipt_con(ts, alg=-49), alg_receipt=-49, chiavi_ts={b.T.kid: (-49, b.T.pub)})
        self.assertEqual((e.ok, e.motivo), (False, "kid_altro_alg"))           # 2049 bytes are not an ML-DSA-65 key
        # the header is in the Sig_structure: the same signature under another number of the header does not verify
        _, rc, _ = T._scomponi(ts)
        prot, _, _, firma = rc.value
        mappa = cbor.loads(prot)
        mappa[1] = -56
        radice = b.es["radice"]
        self.assertIsNone(C.verifica_profilo(b.T.pub, sx.sig_structure(prot, radice), firma))
        self.assertEqual(C.verifica_profilo(b.T.pub, sx.sig_structure(cbor.dumps(mappa), radice), firma), "mldsa")

    def test_s_alta_nella_receipt_e_nello_statement(self):
        b = self.b
        ts = b.es["transparent"][1]
        t, rc, _ = T._scomponi(ts)
        e = b.verifica(self._receipt_con(ts, firma=_altra_s(rc.value[3])))
        self.assertEqual((e.ok, e.motivo), (False, "firma_composita_s_alta"))
        # the statement's signature is checked by the same function, after the receipt
        prot, _, payload, firma = t.value
        m = sx.sig_structure(prot, payload)
        sv._verifica_firma(ALG, b.ISS.pub, firma, m, "firma_statement_non_valida", "statement")
        for g, motivo in ((_altra_s(firma), "firma_composita_s_alta"),
                          (firma[:-1] + bytes([firma[-1] ^ 1]), "firma_statement_non_valida"),
                          (bytes([firma[0] ^ 1]) + firma[1:], "firma_statement_non_valida"),
                          (firma[:3309], "firma_lunghezza")):
            with self.assertRaises(sv._Rifiuto) as c:
                sv._verifica_firma(ALG, b.ISS.pub, g, m, "firma_statement_non_valida", "statement")
            self.assertEqual(c.exception.motivo, motivo)
        with self.assertRaises(sv._Rifiuto) as c:                              # a number of no algorithm here
            sv._verifica_firma(-56, b.ISS.pub, firma, m, "firma_statement_non_valida", "statement")
        self.assertEqual(c.exception.motivo, "firma_lunghezza")
        for alg in (-56, None, True, "x", -65557):
            self.assertFalse(sx.lunghezza_firma_ammessa(alg, len(firma)))
        e = b.verifica(self._con_firma(ts, _altra_s(firma)))                   # end to end: the leaf is another one
        self.assertFalse(e.ok)

    def _con_firma(self, ts, nuova):
        t = cbor.loads(ts)
        prot, nonprot, payload, _ = t.value
        return cbor.dumps(cbor.Tag(18, [prot, nonprot, payload, nuova]))

    def test_ogni_parte_cambiata_nella_receipt(self):
        b = self.b
        ts = b.es["transparent"][2]
        f = T._scomponi(ts)[1].value[3]
        altra = C.firma(C.genera(), b"x")
        for nome, g, motivo in (("ml bit", bytes([f[0] ^ 1]) + f[1:], "firma_receipt_non_valida"),
                                ("ec bit", f[:-1] + bytes([f[-1] ^ 1]), "firma_receipt_non_valida"),
                                ("ml of another key", altra[:3309] + f[3309:], "firma_receipt_non_valida"),
                                ("ec of another key", f[:3309] + altra[3309:], "firma_receipt_non_valida"),
                                ("ml alone", f[:3309], "firma_lunghezza"),
                                ("too long", f + b"\x00" * 110, "firma_lunghezza"),
                                ("ed25519 length", f[:64], "firma_lunghezza")):
            e = b.verifica(self._receipt_con(ts, firma=g))
            self.assertEqual((e.ok, e.motivo), (False, motivo), nome)

    def test_cartella_versione_2(self):
        priv = [C.genera() for _ in range(3)]
        iss, ts, pol = (sx.firmatario_composita(p) for p in priv)
        es = sx.esporta(T._righe_ops(4), nome="prova", formato="ops", issuer=iss, ts=ts, politica=pol,
                        iss_issuer="omega.issuer", iss_ts="omega.ts", payload="chiaro", versione=2,
                        validita={r: T.ANNO for r in sx.RUOLI}, revocate=[], adesso=T.ADESSO)
        d = T._cartella_di(self, es)
        e = sv.verifica_cartella(d, alg_statement=ALG, alg_receipt=ALG, chiave_ts=(ALG, ts.pub),
                                 chiave_politica=(ALG, pol.pub))
        self.assertTrue(e.ok, e)
        e = sv.verifica_cartella(d, alg_statement=-49, alg_receipt=-49, chiave_ts=(-49, ts.pub),
                                 chiave_politica=(-49, pol.pub))
        self.assertFalse(e.ok)

    def test_firmatario_che_firma_con_un_altra_chiave(self):
        """Amendment 7 holds for the composite too: a signature that does not verify with the declared key, or with
        high s, makes no export."""
        buono = sx.firmatario_composita(C.genera())
        altro = C.genera()
        for nome, firma in (("another key", lambda m: C.firma(altro, m)),
                            ("high s", lambda m: _altra_s(buono.firma(m))),
                            ("ml alone", lambda m: buono.firma(m)[:3309]),
                            ("not bytes", lambda m: bytearray(buono.firma(m)))):
            f = sx.Firmatario(ALG, buono.pub, firma)
            with self.assertRaises(sx.ExportError, msg=nome):
                sx.signed_statement(f, "i", "omega-ledger:a", sx.CTY_RIGA_OPS, b"{}")
        sx.signed_statement(buono, "i", "omega-ledger:a", sx.CTY_RIGA_OPS, b"{}")


class TestChiaviECLI(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.reg = os.path.join(self.d, "reg.jsonl")
        with open(self.reg, "wb") as f:
            for r in T._righe_ops(4):
                f.write(sx.json_canonico(r) + b"\n")

    def _verifica(self, uscita, alg):
        with open(os.path.join(uscita, "manifest.json")) as f:
            m = json.load(f)["chiavi_pubbliche_da_confrontare_fuori_banda"]
        return sv._main([uscita, "--alg", str(alg), "--ts-pub", m["ts"][1], "--politica-pub", m["politica"][1]])

    def test_cli_effimere(self):
        for versione, extra in (("1", []), ("2", [])):
            u = os.path.join(self.d, "u" + versione)
            self.assertEqual(sx._main([self.reg, u, "--nome", "r", "--versione", versione, "--payload", "chiaro",
                                       "--alg", str(ALG), "--effimere"] + extra), 0)
            self.assertEqual(self._verifica(u, ALG), 0)
            for alg in (-49, -19, -8):
                self.assertEqual(self._verifica(u, alg), 1, alg)

    def test_cli_effimere_ogni_numero_ha_le_sue_chiavi(self):
        """--effimere makes the keys of the algorithm asked for: the export verifies under that number only."""
        for alg in (-19, -8, -49, -48, -50, -51):
            u = os.path.join(self.d, "e%d" % -alg)
            self.assertEqual(sx._main([self.reg, u, "--nome", "r", "--payload", "chiaro", "--alg", str(alg),
                                       "--effimere"]), 0)
            self.assertEqual(self._verifica(u, alg), 0, alg)
            self.assertEqual(self._verifica(u, ALG), 1, alg)
            with open(os.path.join(u, "manifest.json")) as f:
                pub = json.load(f)["chiavi_pubbliche_da_confrontare_fuori_banda"]["ts"][1]
            self.assertEqual(len(pub), 2 * sx.LUNGHEZZA_CHIAVE[alg], alg)

    def test_un_numero_senza_verificatore_non_passa_mai(self):
        """A number outside the list, even with a valid signature of another algorithm and a length let through:
        `alg_non_atteso` from the verifier, False from the check the exporter makes on its own signatures; and the
        scheme of a key URI outside the list is refused."""
        from unittest import mock
        k = ed25519.Ed25519PrivateKey.generate()
        pub, m = k.public_key().public_bytes_raw(), b"m"
        firma = k.sign(m)
        self.assertTrue(sx._firma_regge(-19, pub, firma, m))
        self.assertFalse(sx._firma_regge(-999, pub, firma, m))
        km = mldsa.MLDSA65PrivateKey.generate()
        pm, fm = km.public_key().public_bytes_raw(), km.sign(m)
        sv._verifica_firma(-49, pm, fm, m, "firma_statement_non_valida", "x")
        with mock.patch.dict(sx.LUNGHEZZA_FIRMA, {-999: range(0, 5000)}):
            for p_, f_ in ((pub, firma), (pm, fm)):
                with self.assertRaises(sv._Rifiuto) as c:
                    sv._verifica_firma(-999, p_, f_, m, "firma_statement_non_valida", "x")
                self.assertEqual(c.exception.motivo, "alg_non_atteso")
        for uri in ("s3:key", "http://x", "FILE:x", "composite:k"):
            for alg in (-19, -49, ALG):
                with self.assertRaises(sx.ExportError) as c:
                    sx.carica_firmatario(uri, alg)
                self.assertIn("key scheme not allowed", str(c.exception), uri)

    def test_cli_rifiuta_ogni_altro_numero(self):
        u = os.path.join(self.d, "u")
        for alg in ("-56", "-65557", "-65555", "65556", "-65536", "0"):
            with self.assertRaises(SystemExit) as c:
                sx._main([self.reg, u, "--nome", "r", "--payload", "chiaro", "--alg", alg, "--effimere"])
            self.assertEqual(c.exception.code, 2, alg)
            self.assertFalse(os.path.exists(u))

    @unittest.skipUnless(T.FILE_PRIVATI, "this system has neither POSIX nor Windows file ownership: key files are refused")
    def test_chiave_da_file(self):
        priv = C.genera()
        for n, contenuto in enumerate((priv.hex().encode(), priv.hex().upper().encode() + b"\n")):
            p = T._chiave_file(self.d, "k%d" % n, contenuto)
            f = sx.carica_firmatario("file:" + p, ALG)
            self.assertEqual((f.alg, f.pub), (ALG, C.chiave_pubblica(priv)))
            sx.signed_statement(f, "i", "omega-ledger:a", sx.CTY_RIGA_OPS, b"{}")
        ke, km = ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()
        zero = priv[:39] + bytes(48) + priv[-9:]
        for n, contenuto in enumerate((priv.hex().encode()[:-2], priv.hex().encode() + b"00", priv, b"", T._pem(ke),
                                       T._pem(km), os.urandom(32).hex().encode(), zero.hex().encode(),
                                       (priv[:32] + b"\x31" + priv[33:]).hex().encode(), b"zz" * 96)):
            p = T._chiave_file(self.d, "c%d" % n, contenuto)
            with self.assertRaises(sx.ExportError, msg=n) as c:
                sx.carica_firmatario("file:" + p, ALG)
            self.assertNotIn(priv.hex()[:40], str(c.exception))            # the key is never in the message
            self.assertNotIn(priv.hex()[:40].upper(), str(c.exception).upper())
        # the composite key file is not a key of the other algorithms
        p = T._chiave_file(self.d, "altro", priv.hex().encode())
        for alg in (-19, -8, -49, -48, -50, -51):
            with self.assertRaises(sx.ExportError):
                sx.carica_firmatario("file:" + p, alg)

    def test_nessun_kms(self):
        for uri in ("pkcs11:token=t;object=o", "awskms:key_id=k", "awskms-http:key_id=k", "vault:key=k",
                    "nethsm:key=k", "awskms-mldsa65:key_id=k"):
            with self.assertRaises(sx.ExportError) as c:
                sx.carica_firmatario(uri, ALG)
            self.assertIn("no composite signature", str(c.exception), uri)


@unittest.skipUnless(os.environ.get("PQ_SCITT_DRAFT_COMPOSITE"),
                     "PQ_SCITT_DRAFT_COMPOSITE does not name draft-ietf-jose-pq-composite-sigs-07.txt: the draft "
                     "is not kept in this repository")
class TestVettoreBozza07(unittest.TestCase):
    """Appendix A.2 of the draft, the COSE example of ML-DSA-65-ES384: the same algorithm under the number -56."""

    def test_esempio_cose(self):
        with open(os.environ["PQ_SCITT_DRAFT_COMPOSITE"], "rb") as f:
            dati = f.read()
        self.assertEqual(hashlib.sha256(dati).hexdigest(), DRAFT07_SHA256)
        t = dati.decode("utf-8")
        t = t[t.rindex("A.2.  COSE"):]
        t = re.sub(r"\n+Prabel, et al\..*?\[Page \d+\]\s*\f?\s*Internet-Draft.*?2026\n+", "\n", t)
        fine = t.rindex(": ML-DSA-65-ES384\n")
        blocco = t[t.rindex("Figure", 0, t.rindex("Figure", 0, fine)):fine]
        esa = [bytes.fromhex(re.sub(r"\s", "", h)) for h in re.findall(r"h'([0-9a-fA-F\s]*)'", blocco)]
        pk = [h for h in esa if len(h) == 2049]
        sk = [h for h in esa if len(h) == 96]
        firme = [h for h in esa if C.FIRMA_MIN <= len(h) <= C.FIRMA_MAX]
        payload = [h for h in esa if h.startswith(b"hello")]
        kid = esa[2]
        self.assertEqual((len(pk), len(sk), len(firme), len(set(payload))), (1, 1, 1, 1))
        protetto = b"\xa2\x01\x38\x37\x04" + cbor.dumps(kid)               # {1: -56, 4: kid}
        m = sx.sig_structure(protetto, payload[0])
        self.assertIn(C.m_primo(m), esa)                                    # the M' the draft prints
        self.assertEqual(C.chiave_pubblica(sk[0]), pk[0])
        self.assertIsNone(C.verifica(pk[0], m, firme[0]))
        self.assertEqual(C.verifica(pk[0], sx.sig_structure(protetto.replace(b"\x38\x37", b"\x38\x38"), payload[0]),
                                    firme[0]), "mldsa")                     # the number is under the signature


if __name__ == "__main__":
    unittest.main()
