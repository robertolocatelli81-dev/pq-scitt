"""The algorithms of table version 2 (docs/COMPOSITE.md, rule 5) and the pair of twin exports (docs/PAIR.md)."""
import contextlib
import io
import itertools
import json
import os
import shutil
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

import test_scitt as T
import tsa_locale as TL
from pq_scitt import composite
from pq_scitt.scitt import cbor, export as sx, foreign, timestamp as tm, verify as sv

NUOVI = (-48, -50, -51)
CLASSI = {-48: mldsa.MLDSA44PublicKey, -49: mldsa.MLDSA65PublicKey, -50: mldsa.MLDSA87PublicKey}
IAT = 1796000000
VALIDA = (IAT - 100, IAT + 10 ** 7)


def firmatario(alg):
    if alg in sx.MLDSA:
        return sx.firmatario_mldsa(sx.MLDSA[alg][0].generate())
    if alg == -51:
        return sx.firmatario_esp384(ec.generate_private_key(ec.SECP384R1()))
    if alg == sx.ALG_COMPOSITA:
        return sx.firmatario_composita(composite.genera())
    return sx.firmatario_ed25519(ed25519.Ed25519PrivateKey.generate(), alg)


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def esporta(self, cartella, alg, righe=None, versione=2, chiavi=None, **kw):
        k = chiavi or [firmatario(alg) for _ in range(3)]
        opz = dict(versione=2, validita=dict.fromkeys(sx.RUOLI, VALIDA), adesso=IAT) if versione == 2 else {}
        opz = {"nome": "prova", "formato": "ops", "payload": "chiaro", "iss_issuer": "i", "iss_ts": "t", **opz, **kw}
        es = sx.esporta(righe or T._righe_ops(4), issuer=k[0], ts=k[1], politica=k[2], **opz)
        c = os.path.join(self.d, cartella)
        sx.scrivi_cartella(es, c)
        return c, k, es

    @staticmethod
    def chiavi(k, prefisso="chiave"):
        return {prefisso + "_ts": (k[1].alg, k[1].pub), prefisso + "_politica": (k[2].alg, k[2].pub)}

    def coppia(self, a, b, **kw):
        e = sv.verifica_gemelle(a[0], b[0], **self.chiavi(a[1]), **self.chiavi(b[1], "gemella"), **kw)
        return "ok" if e.ok else e.motivo


class TestNewAlgorithms(Base):
    def test_export_and_verify(self):
        for alg, versione in itertools.product(NUOVI, (1, 2)):
            c, k, es = self.esporta("e%d_%d" % (-alg, versione), alg, versione=versione)
            v = lambda altro: sv.verifica_cartella(c, alg_statement=altro, alg_receipt=altro,   # noqa: B023,E731
                                                   chiave_ts=(altro, k[1].pub), chiave_politica=(altro, k[2].pub))   # noqa: B023
            self.assertTrue(v(alg).ok)
            for altro in set(sx.ALG_AMMESSI) - {alg}:
                self.assertEqual(v(altro).motivo, "alg_non_atteso")
            # the bytes, read by the library alone, with nothing of this package but the CBOR writer
            prot, _, payload, firma = cbor.loads(es["transparent"][1]).value
            m = cbor.dumps(["Signature1", prot, b"", payload])
            if alg in CLASSI:
                CLASSI[alg].from_public_bytes(k[0].pub).verify(firma, m)
            else:
                ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), k[0].pub).verify(encode_dss_signature(
                    int.from_bytes(firma[:48], "big"), int.from_bytes(firma[48:], "big")), m, ec.ECDSA(hashes.SHA384()))
            self.assertEqual((len(k[0].pub), len(firma)), {-48: (1312, 2420), -50: (2592, 4627), -51: (97, 96)}[alg])
            # and by the reader of statements of others
            e = foreign.verifica_statement(es["transparent"][1], adesso=IAT, chiavi_ts=self._cose(k[1]), chiavi_issuer=self._cose(k[0]))
            self.assertEqual((e.motivo, e.campi.get("verdict")), (None, "PASS"))

    @staticmethod
    def _cose(f):
        chiave = {1: 7, 3: f.alg, -1: f.pub} if f.alg in sx.MLDSA else {1: 2, -1: 2, -2: f.pub[1:49], -3: f.pub[49:]}
        return foreign.carica_chiavi(cbor.dumps({**chiave, 2: f.kid}))

    def test_signatures_altered(self):
        no = "firma_statement_non_valida"
        for alg in NUOVI:
            f, m = firmatario(alg), b"message"
            buona = f.firma(m)
            sv._verifica_firma(alg, f.pub, buona, m, no, "x")
            self.assertTrue(sx._firma_regge(alg, f.pub, buona, m))
            girata = bytearray(buona)
            girata[7] ^= 1
            for pub, firma, messaggio, motivo in ((f.pub, bytes(girata), m, no), (f.pub, buona, m + b"x", no),
                                                  (firmatario(alg).pub, buona, m, no), (f.pub, buona[:-1], m, "firma_lunghezza"),
                                                  (f.pub, buona + b"\0", m, "firma_lunghezza")):
                with self.assertRaises(sv._Rifiuto) as c:
                    sv._verifica_firma(alg, pub, firma, messaggio, no, "x")
                self.assertEqual(c.exception.motivo, motivo)
                if motivo == no:
                    self.assertFalse(sx._firma_regge(alg, pub, firma, messaggio))

    def test_esp384_one_signature_for_a_message(self):
        n = composite.ORDINE_P384
        for _ in range(20):                       # the library gives a high s half of the time
            f = firmatario(-51)
            b = f.firma(b"m")
            r, s = b[:48], int.from_bytes(b[48:], "big")
            self.assertLessEqual(s, n // 2)
            sv._verifica_firma(-51, f.pub, b, b"m", "firma_statement_non_valida", "x")
            alta = r + (n - s).to_bytes(48, "big")
            for firma, pub, motivo in ((alta, f.pub, "firma_ecdsa_s_alta"), (r + bytes(48), f.pub, "firma_receipt_non_valida"),
                                       (bytes(96), f.pub, "firma_receipt_non_valida"), (b, b"\x06" + f.pub[1:], "firma_receipt_non_valida"),
                                       (b, b"\x07" + f.pub[1:], "firma_receipt_non_valida"), (b, b"\x04" + bytes(96), "firma_receipt_non_valida")):
                with self.assertRaises(sv._Rifiuto) as c:
                    sv._verifica_firma(-51, pub, firma, b"m", "firma_receipt_non_valida", "x")
                self.assertEqual(c.exception.motivo, motivo)
            self.assertFalse(sx._firma_regge(-51, f.pub, alta, b"m"))
        for k in (ec.generate_private_key(ec.SECP256R1()), ed25519.Ed25519PrivateKey.generate()):
            self.assertRaises(sx.ExportError, sx.firmatario_esp384, k)
        self.assertRaises(sx.ExportError, sx.firmatario_mldsa, k)

    @unittest.skipUnless(T.FILE_PRIVATI, "this system has neither POSIX nor Windows file ownership: key files are refused")
    def test_key_files(self):
        k = {-48: mldsa.MLDSA44PrivateKey.generate(), -49: mldsa.MLDSA65PrivateKey.generate(), -50: mldsa.MLDSA87PrivateKey.generate(),
             -51: ec.generate_private_key(ec.SECP384R1()), -19: ed25519.Ed25519PrivateKey.generate(),
             "p256": ec.generate_private_key(ec.SECP256R1())}
        f = {n: "file:" + T._chiave_file(self.d, str(n), T._pem(x)) for n, x in k.items()}
        for n, alg in itertools.product(k, NUOVI):
            if n == alg:
                self.assertEqual(sx.carica_firmatario(f[n], alg).alg, alg)
            else:
                self.assertRaises(sx.ExportError, sx.carica_firmatario, f[n], alg)
        seme = "file:" + T._chiave_file(self.d, "seme", b"ab" * 32)
        for alg in (-48, -50):
            self.assertEqual(sx.carica_firmatario(seme, alg).pub, sx.MLDSA[alg][0].from_seed_bytes(b"\xab" * 32).public_key().public_bytes_raw())
        self.assertRaisesRegex(sx.ExportError, "PEM", sx.carica_firmatario, seme, -51)
        for alg, uri in itertools.product(NUOVI, ("awskms-mldsa65:key_id=k", "vault:key=k", "pkcs11:x=y", "nethsm:key=k")):
            self.assertRaisesRegex(sx.ExportError, "file: or --effimere", sx.carica_firmatario, uri, alg)


class TestPair(Base):
    def test_every_pair(self):
        righe = T._righe_ops(3)
        e = {alg: self.esporta("e%d" % -alg, alg, righe) for alg in sx.ALG_AMMESSI}
        self.assertEqual(len(sx.COPPIE), 9)
        for a, b in itertools.product(e, e):
            una_per_tipo = (a in (-19, -8, -51) and b in (-48, -49, -50)) or (b in (-19, -8, -51) and a in (-48, -49, -50))
            if una_per_tipo:
                self.assertEqual(self.coppia(e[a], e[b]), "ok", (a, b))
            else:
                self.assertRaises(ValueError, self.coppia, e[a], e[b])
        misto = [e[-49][1][0], e[-49][1][1], e[-48][1][2]]         # the policy key under another algorithm
        self.assertRaises(ValueError, self.coppia, e[-19], (e[-49][0], misto))

    def test_both_or_nothing(self):
        righe = T._righe_ops(3)
        a, b = self.esporta("a", -19, righe), self.esporta("b", -49, righe)
        estraneo = self.esporta("x", -49, righe)
        self.assertEqual(self.coppia(a, b), "ok")
        self.assertEqual(self.coppia(a, (b[0], estraneo[1])), "kid_ignoto")
        self.assertEqual(self.coppia((a[0], self.esporta("y", -19)[1]), b), "kid_ignoto")
        self.assertNotEqual(self.coppia(a, (os.path.join(self.d, "none"), b[1])), "ok")
        self.assertEqual(self.coppia(a, (a[0], b[1])), "alg_non_atteso")          # the same export twice
        for f in a[1] + b[1]:                                                      # a revoked key of either one
            self.assertEqual(self.coppia(a, b, revocate_esterne=[f.kid.hex()]), "chiave_revocata")
        for c in (a[0], b[0]):
            p = os.path.join(c, "ts_000002.cose")
            with open(p, "rb") as f:
                buono = f.read()
            with open(p, "wb") as f:
                f.write(buono[:-1] + bytes([buono[-1] ^ 1]))
            self.assertEqual(self.coppia(a, b), "firma_receipt_non_valida")        # another leaf, another root
            os.remove(p)
            self.assertEqual(self.coppia(a, b), "tree_size_non_atteso")
            with open(p, "wb") as f:
                f.write(buono)
        self.assertEqual(self.coppia(a, b), "ok")

    def test_the_same_lines(self):
        righe = T._righe_ops(4)
        a = self.esporta("a", -51, righe)
        altre = T._righe_ops(3)
        r = {**righe[3], "data": {"evento": "other"}}
        r["self_hash"] = sx.hash_riga_ops(r)
        for n, (kw, atteso) in enumerate((
                ({}, "ok"), ({"adesso": IAT + 50}, "ok"), ({"revocate": ["0" * 32]}, "ok"),
                ({"validita": dict.fromkeys(sx.RUOLI, (IAT - 5, IAT + 5))}, "ok"), ({"nome": "altra"}, "gemella_diversa"),
                ({"iss_issuer": "j"}, "gemella_diversa"), ({"iss_ts": "j"}, "gemella_diversa"),
                ({"versione": 1, "validita": None, "adesso": None}, "gemella_diversa"), ({"payload": "riservato"}, "gemella_diversa"),
                ({"righe": altre}, "gemella_diversa"), ({"righe": righe[:3] + [r]}, "gemella_diversa"))):
            self.assertEqual(self.coppia(a, self.esporta("b%d" % n, -50, **{"righe": righe, **kw})), atteso, kw)

    def test_salts(self):
        righe = T._righe_ops(5)
        a = self.esporta("a", -19, righe[:3], payload="riservato")
        sali = a[2]["sali"]
        self.assertEqual(self.coppia(a, self.esporta("b", -49, righe[:3], payload="riservato")), "gemella_diversa")
        b = self.esporta("c", -49, righe[:3], payload="riservato", sali_gemella=sali)
        self.assertEqual(b[2]["sali"], sali)
        self.assertEqual(self.coppia(a, b), "ok")
        self.assertEqual(self.coppia(a, b, righe=righe[:3], sali=sali), "ok")
        self.assertEqual(self.coppia(a, b, righe=righe[:3], sali=sali[::-1]), "impegno_non_valido")
        for kw in ({"sali_gemella": sali[:2]}, {"sali_gemella": sali, "payload": "chiaro"},
                   {"sali_gemella": sali, "versione": 1, "validita": None, "adesso": None}):
            with self.assertRaisesRegex(sx.ExportError, "salts of the twin"):
                self.esporta("no", -49, righe[:3], **{"payload": "riservato", **kw})
        # both extended: the second with the salts the first has now

        def estendi(da, nome, precedenti, lunghi=righe):
            es = sx.estendi(da[0], lunghi, nome="prova", formato="ops", payload="riservato", issuer=da[1][0], ts=da[1][1],
                            politica=da[1][2], iss_issuer="i", iss_ts="t", sali_precedenti=precedenti, adesso=IAT + 1)
            sx.scrivi_cartella(es, os.path.join(self.d, nome))
            return os.path.join(self.d, nome), da[1], es
        a2 = estendi(a, "a2", sali)
        b2 = estendi(b, "b2", a2[2]["sali"])
        self.assertEqual(b2[2]["sali"], a2[2]["sali"])
        self.assertEqual(self.coppia(a2, b2, righe=righe, sali=a2[2]["sali"]), "ok")
        self.assertEqual(self.coppia(a2, estendi(b, "b3", sali)), "gemella_diversa")
        for cattivi in (a2[2]["sali"][:4], a2[2]["sali"] + sali[:1], sali[:2]):
            self.assertRaisesRegex(sx.ExportError, "salts of the previous", estendi, b, "no", cattivi)
        self.assertRaisesRegex(sx.ExportError, "rewrites the past", estendi, b, "no", a2[2]["sali"][::-1])

    def test_time_stamps(self):
        """With --tsa-ca both must be stamped."""
        ca = TL.certificato("test root", ca=True)
        tsa, radici = TL.certificato("test TSA", ca), tm.carica_radici(TL.pem(ca[1]))
        a, b = self.esporta("a", -19), self.esporta("b", -49)

        def marcata(x, nome):
            f = tm._foglia_0(x[0])[1].value[3]
            tok = TL.token(TL.tstinfo(tm.impronta(f, "sha512"), IAT + 5, "sha512", None), tsa, certi=[])
            tm.allega(x[0], tok, os.path.join(self.d, nome), alg_statement=x[1][0].alg, alg_receipt=x[1][0].alg, radici_tsa=radici,
                      **self.chiavi(x[1]))
            return os.path.join(self.d, nome), x[1]
        am, bm = marcata(a, "am"), marcata(b, "bm")
        self.assertEqual([self.coppia(x, y, radici_tsa=radici) for x, y in ((am, bm), (am, b), (a, bm))],
                         ["ok", "marca_assente", "marca_assente"])

    def test_command_line(self):
        reg = os.path.join(self.d, "r.jsonl")
        with open(reg, "wb") as f:
            for r in T._righe_ops(3):
                f.write(sx.json_canonico(r) + b"\n")
        s1, s2 = os.path.join(self.d, "s1"), os.path.join(self.d, "s2")

        def di(main, *args):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                try:
                    return main(list(args)), out.getvalue()
                except SystemExit as e:
                    return e.code, out.getvalue()

        def pubbliche(c, prefisso="--"):
            with open(os.path.join(c, "manifest.json"), encoding="utf-8") as f:
                m = json.load(f)["chiavi_pubbliche_da_confrontare_fuori_banda"]
            return [prefisso + "ts-pub", m["ts"][1], prefisso + "politica-pub", m["politica"][1]]
        a, b, c = (os.path.join(self.d, x) for x in "abc")
        base = ["--nome", "r", "--payload", "riservato", "--effimere"]
        self.assertEqual(di(sx._main, reg, a, *base, "--sali", s1, "--alg", "-51")[0], 0)
        if not T.FILE_PRIVATI:
            self.skipTest("this system has neither POSIX nor Windows file ownership: salts files are refused")
        self.assertEqual(di(sx._main, reg, b, *base, "--sali", s2, "--alg", "-50", "--sali-precedenti", s1)[0], 0)
        self.assertEqual(sx.leggi_sali(s1), sx.leggi_sali(s2))
        for extra in (["--payload", "chiaro"], ["--payload", "riservato", "--versione", "1"]):
            self.assertEqual(di(sx._main, reg, c, "--nome", "r", "--effimere", "--sali-precedenti", s1, *extra)[0], 2)
        una = [a, "--alg", "-51", *pubbliche(a)]
        gemella = ["--gemella", b, "--gemella-alg", "-50", *pubbliche(b, "--gemella-")]
        self.assertEqual(di(sv._main, *una)[0], 0)
        rc, detto = di(sv._main, *una, *gemella, "--registro", reg, "--sali", s1)
        self.assertEqual(rc, 0, detto)
        self.assertIn("; twin under alg -50, the same lines, root ", detto)
        self.assertNotIn("twin", di(sv._main, *una)[1])
        rovescio = [b, "--alg", "-50", *pubbliche(b), "--gemella", a, "--gemella-alg", "-51", *pubbliche(a, "--gemella-")]
        self.assertEqual(di(sv._main, *rovescio)[0], 0)
        self.assertEqual(di(sv._main, *una, "--gemella", a, *gemella[2:])[0], 1)
        for n in range(0, 8, 2):                                   # three of the four options
            self.assertEqual(di(sv._main, *una, *gemella[:n], *gemella[n + 2:])[0], 2)
        self.assertEqual(di(sv._main, *una, *gemella[:3], "-19", *gemella[4:])[0], 2)
        self.assertEqual(di(sv._main, *una, *gemella[:3], "-65556", *gemella[4:])[0], 2)
        self.assertEqual(di(sv._main, *una, *gemella, "--consistenza", b)[0], 2)
        self.assertEqual(di(sv._main, *una, *gemella[:5], "zz", *gemella[6:])[0], 2)


if __name__ == "__main__":
    unittest.main()
