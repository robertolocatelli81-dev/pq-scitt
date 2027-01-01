"""RFC 3161 tokens over an export (docs/TIMESTAMP.md, RFC 9921 CTT). First what must pass, then every rule broken one at
a time, then every byte of a token changed. The TSA is made on the spot (tests/tsa_locale.py)."""
import base64
import calendar
import contextlib
import hashlib
import itertools
import io
import json
import math
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import tsa_locale as T  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

from pq_scitt import cli  # noqa: E402
from pq_scitt._nucleo import longterm  # noqa: E402
from pq_scitt.scitt import cbor, export as sx, timestamp as tm, verify as sv  # noqa: E402

IAT = 1_790_000_000            # 2026-09-21
GIORNO = 86400
VALIDA = (IAT - GIORNO, IAT + 100 * GIORNO)


def _iso(t):
    return T.data(t).strftime("%Y-%m-%dT%H:%M:%SZ")


def _righe(n):
    out, prev = [], sx.GENESIS
    for i in range(n):
        r = {"idx": i, "ts": "2026-09-21T00:00:00Z", "data": {"n": i}, "prev_hash": prev}
        prev = r["self_hash"] = sx.hash_riga_ops(r)
        out.append(r)
    return out


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca = T.certificato("test root", ca=True)
        cls.inter = T.certificato("test intermediate", cls.ca, ca=True, lunghezza=0)
        cls.tsa = T.certificato("test TSA", cls.inter)
        cls.radici = tm.carica_radici(T.pem(cls.ca[1]))

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def p(self, nome):
        return os.path.join(self.d, nome)

    def esporta(self, nome="e", alg=sx.ALG_ED25519, versione=2, n=3, ledger=None):
        def f():
            if alg == sx.ALG_MLDSA65:
                return sx.firmatario_mldsa65(mldsa.MLDSA65PrivateKey.generate())
            return sx.firmatario_ed25519(ed25519.Ed25519PrivateKey.generate(), alg)
        self.k = f(), f(), f()
        opz = dict(versione=2, validita=dict.fromkeys(sx.RUOLI, VALIDA), revocate=[], adesso=IAT) if versione == 2 else {}
        es = sx.esporta(_righe(n), nome="prova", formato="ops", payload="chiaro", issuer=self.k[0], ts=self.k[1],
                        politica=self.k[2], iss_issuer="i", iss_ts="t", **opz)
        sx.scrivi_cartella(es, self.p(nome))
        self.arg = dict(alg_statement=alg, alg_receipt=alg, chiave_ts=(alg, self.k[1].pub),
                        chiave_politica=(alg, self.k[2].pub))
        return self.p(nome)

    def firma0(self, cartella):
        return tm._foglia_0(cartella)[1].value[3]

    def marca(self, cartella, quando, h="sha512", accuratezza=None, **kw):
        kw.setdefault("certi", [self.inter[1]])
        return T.token(T.tstinfo(tm.impronta(self.firma0(cartella), h), quando, h, accuratezza),
                       kw.pop("tsa", self.tsa), **kw)

    def metti(self, cartella, chiave=270, valore=None, foglia=0, dove="receipt"):
        """Puts a header parameter in without any check (what an attacker can do: the header is unprotected)."""
        f = os.path.join(cartella, "ts_%06d.cose" % foglia)
        with open(f, "rb") as h:
            t = cbor.loads(h.read())
        if dove == "statement":
            t.value[1][chiave] = valore
        else:
            r = cbor.loads(t.value[1][394][0])
            r.value[1][chiave] = valore
            t.value[1][394][0] = cbor.dumps(r)
        with open(f, "wb") as h:
            h.write(cbor.dumps(t))

    def motivo(self, cartella, **kw):
        kw.setdefault("radici_tsa", self.radici)
        e = sv.verifica_cartella(cartella, **self.arg, **kw)
        return None if e.ok else e.motivo


class TestExport(Base):
    def test_stamped_export_passes_every_algorithm_and_version(self):
        for alg in (sx.ALG_ED25519, sx.ALG_EDDSA, sx.ALG_MLDSA65):
            for versione in (1, 2):
                with self.subTest(alg=alg, versione=versione):
                    c = self.esporta("e%d_%d" % (-alg, versione), alg, versione)
                    m = tm.allega(c, self.marca(c, IAT + 60, accuratezza=2), c + "_m", radici_tsa=self.radici, **self.arg)
                    self.assertEqual((m.istante, m.accuratezza, m.entro, m.hash, m.tsa),
                                     (IAT + 60, 2, IAT + 62, "sha512", "test TSA"))
                    self.assertIsNone(self.motivo(c + "_m"))
                    self.assertIsNone(self.motivo(c, radici_tsa=None))      # the original is as it was

    def test_every_admitted_hash(self):
        c = self.esporta()
        for h in ("sha256", "sha384", "sha512"):
            tm.allega(c, self.marca(c, IAT, h), self.p(h), radici_tsa=self.radici, **self.arg)

    def test_required_and_never_ignored(self):
        c = self.esporta()
        self.assertEqual(self.motivo(c), "marca_assente")
        tm.allega(c, self.marca(c, IAT), self.p("m"), radici_tsa=self.radici, **self.arg)
        self.assertEqual(self.motivo(self.p("m"), radici_tsa=None), "header_non_protetto_fuori_profilo")
        with self.assertRaises(tm.MarcaError):                              # one token, not two
            tm.allega(self.p("m"), self.marca(c, IAT), self.p("mm"), radici_tsa=self.radici, **self.arg)
        self.assertFalse(os.path.exists(self.p("mm")))

    def test_wrong_place_and_ttc(self):
        for chiave, foglia, dove in ((270, 1, "receipt"), (270, 0, "statement"), (269, 0, "receipt"), (269, 1, "receipt"),
                                     (269, 0, "statement"), (271, 0, "receipt")):
            for radici in (None, self.radici):
                with self.subTest(chiave=chiave, foglia=foglia, dove=dove, radici=bool(radici)):
                    c = self.esporta("%d%d%s%s" % (chiave, foglia, dove, bool(radici)))
                    tok = self.marca(c, IAT)
                    if radici:
                        self.metti(c, 270, tok)
                    self.metti(c, chiave, tok, foglia, dove)
                    self.assertEqual(self.motivo(c, radici_tsa=radici), "header_non_protetto_fuori_profilo")

    def test_token_of_another_signature_or_over_the_payload(self):
        a = self.esporta("a")
        tok_a = self.marca(a, IAT)
        argomenti = self.arg
        b = self.esporta("b")
        self.assertNotEqual(argomenti, self.arg)
        firma = self.firma0(b)
        with open(os.path.join(b, "ts_000000.cose"), "rb") as f:
            payload = cbor.loads(f.read()).value[2]
        sbagliate = {
            "another export": tok_a,
            "payload, RFC 9921 5.1": T.token(T.tstinfo(hashlib.sha512(payload).digest(), IAT), self.tsa,
                                             [self.inter[1]]),
            "raw signature, without 0x5840": T.token(T.tstinfo(hashlib.sha512(firma).digest(), IAT),
                                                     self.tsa, [self.inter[1]]),
        }
        for nome, tok in sbagliate.items():
            with self.subTest(nome), self.assertRaises(tm.MarcaError) as e:
                tm.allega(b, tok, self.p("x"), radici_tsa=self.radici, **self.arg)
            self.assertEqual(e.exception.motivo, "marca_impronta")
            self.assertFalse(os.path.exists(self.p("x")))

    def test_time_rules(self):
        fine = VALIDA[1]
        for quando, acc, atteso in ((IAT, None, None), (IAT - 1, None, "iat_dopo_marca"), (IAT - 2, 2, None),
                                    (fine, None, None), (fine + 1, None, "chiave_fuori_validita"),
                                    (fine - 1, 2, "chiave_fuori_validita")):
            with self.subTest(quando=quando, acc=acc):
                c = self.esporta("t%d_%s" % (quando, acc))
                self.metti(c, 270, self.marca(c, quando, accuratezza=acc))
                self.assertEqual(self.motivo(c), atteso)

    def test_signed_after_the_revocation(self):
        """RFC 9921 5.1: the holder of a revoked key dates a signature back (iat is the signer's word); only the token
        says when the signature existed."""
        revoca = IAT + 10 * GIORNO
        for ruolo in range(3):
            for quando, acc, atteso in ((revoca - 1, None, None), (revoca, None, "chiave_revocata"),
                                        (revoca + GIORNO, None, "chiave_revocata"), (revoca - 1, 1, "chiave_revocata")):
                with self.subTest(ruolo=ruolo, quando=quando, acc=acc):
                    c = self.esporta("r%d_%d_%s" % (ruolo, quando, acc))
                    kid = self.k[ruolo].kid.hex()
                    self.assertEqual(self.motivo(c, radici_tsa=None, revocate_esterne={kid: revoca}), "chiave_revocata")
                    self.metti(c, 270, self.marca(c, quando, accuratezza=acc))
                    self.assertEqual(self.motivo(c, revocate_esterne={kid: revoca}), atteso)
                    self.assertEqual(self.motivo(c, revocate_esterne={kid: None}), "chiave_revocata")
                    self.assertEqual(self.motivo(c, revocate_esterne=[kid]), "chiave_revocata")

    def test_revocation_forms(self):
        k, k2 = "a" * 32, "b" * 32
        leggi = sv.leggi_revocate
        self.assertEqual(leggi([k, k2 + "@1970-01-01T00:00:09Z"]), {k: None, k2: 9})
        for coppia in ([k, k + "@1970-01-01T00:00:09Z"], [k + "@1970-01-01T00:00:09Z", k]):
            self.assertEqual(leggi(coppia), {k: None})
        self.assertEqual(leggi([k + "@1970-01-01T00:00:09Z", k + "@1970-01-01T00:00:05Z"]), {k: 5})
        for storta in ("@", "@2026-13-01T00:00:00Z", "@2026-12-01", "@1", "@2026-12-01T00:00:00Z@"):
            with self.subTest(storta), self.assertRaises(ValueError):
                leggi([k + storta])
        c = self.esporta()
        for forma in ({k: "1"}, {k: True}, {k: 1.5}, {"x": 1}, {1: 1}, "a" * 32, 5):
            with self.subTest(forma=forma):
                self.assertEqual(self.motivo(c, radici_tsa=None, revocate_esterne=forma), "revocate_fuori_forma")

    def test_extension_and_consistency(self):
        c = self.esporta()
        tm.allega(c, self.marca(c, IAT), self.p("m"), radici_tsa=self.radici, **self.arg)
        opz = dict(nome="prova", formato="ops", payload="chiaro", issuer=self.k[0], ts=self.k[1], politica=self.k[2],
                   iss_issuer="i", iss_ts="t", adesso=IAT + 50)
        with self.assertRaises(sx.ExportError):
            sx.estendi(self.p("m"), _righe(5), **opz)
        sx.scrivi_cartella(sx.estendi(self.p("m"), _righe(5), radici_tsa=self.radici, **opz), self.p("n"))

        def cons(vecchia, nuova, radici):
            e = sv.verifica_consistenza(vecchia, nuova, radici_tsa=radici, **self.arg)
            return None if e.ok else e.motivo
        self.assertEqual(cons(self.p("m"), self.p("n"), self.radici), "marca_assente")     # the new one is not stamped
        self.assertEqual(cons(self.p("m"), self.p("n"), None), "header_non_protetto_fuori_profilo")
        self.assertIsNone(cons(c, self.p("n"), None))
        tm.allega(self.p("n"), self.marca(self.p("n"), IAT + 60), self.p("nm"), radici_tsa=self.radici, **self.arg)
        self.assertIsNone(cons(self.p("m"), self.p("nm"), self.radici))
        self.assertIsNone(cons(c, self.p("nm"), self.radici))                               # the old one may be without


def der_sha1(emittente, altro="1.2.840.10045.4.1", **kw):
    """(key, certificate) with a certificate that says SHA-1 (or `altro`): `cryptography` does not sign one any more."""
    k, c = T.certificato("sha1", emittente, **kw)
    sha256, sha1 = T.oid("1.2.840.10045.4.3.2"), T.oid(altro)
    tbs = T.seq(*(T.seq(sha1) if n.grezzo == T.seq(sha256) else n.grezzo
                  for n in tm._uno(c.tbs_certificate_bytes, "tbs").figli()))
    return k, x509.load_der_x509_certificate(T.seq(tbs, T.seq(sha1), T.tlv(3, b"\x00" + c.signature)))


def ess_id(c, v=2, serie=None, hash_=None):
    """An ESSCertIDv2 (v=1: ESSCertID) naming `c`, with issuerSerial."""
    h = hash_ or hashlib.new("sha256" if v == 2 else "sha1", T.der(c)).digest()
    return T.seq(T.tlv(4, h), T.seq(T.seq(T.tlv(0xA4, c.issuer.public_bytes())),
                                    T.intero(c.serial_number if serie is None else serie)))


def ess_attributo(*ids, v=2):
    """The signed attribute signing-certificate-v2 (v=1: signing-certificate) with these ids."""
    return T.seq(T.oid("1.2.840.113549.1.9.16.2.%d" % (47 if v == 2 else 12)), T.set_of(T.seq(T.seq(*ids))))


class TestToken(Base):
    FIRMA = bytes(range(64))

    def tst(self, quando=IAT, **kw):
        return T.tstinfo(tm.impronta(self.FIRMA, "sha512"), quando, **kw)

    def test_weak_key_of_an_anchor(self):
        """0.4.0: the key of every issuer, the anchor included, is RSA of 2048 bits or more or ECDSA on a curve of
        rule 6; until 0.3.0 only the TSA's own key was checked."""
        debole = T.certificato("weak root", ca=True, chiave=rsa.generate_private_key(65537, 1024))
        inter = T.certificato("intermediate", debole, ca=True)
        tok = T.token(self.tst(), T.certificato("tsa", inter), [inter[1]])
        self.assertEqual(self.esito(tok, tm.carica_radici(T.pem(debole[1]))), "marca_non_valida")
        forte = T.certificato("root", ca=True, chiave=rsa.generate_private_key(65537, 2048))
        inter2 = T.certificato("intermediate", forte, ca=True)
        tok2 = T.token(self.tst(), T.certificato("tsa", inter2), [inter2[1]])
        self.assertIsInstance(self.esito(tok2, tm.carica_radici(T.pem(forte[1]))), tm.Marca)   # positive: 2048 holds

    def esito(self, tok, radici=None):
        try:
            return tm.verifica_token(tok, self.FIRMA, self.radici if radici is None else radici, IAT)
        except tm.MarcaError as e:
            self.assertIn(e.motivo, sv.MOTIVI)
            return e.motivo

    def test_certificates_named_after_the_signer_limit_the_path(self):
        """Rule 6c. RFC 5035 §3: «subsequent certificates limit the set of certificates that are used during
        validation». Up to 0.5.0 only the first id was read: a token naming a certificate outside its path was
        accepted, and `openssl ts -verify` refuses it."""
        cid, attr = ess_id, ess_attributo
        ca2 = T.certificato("root 2", ca=True)
        inter1 = T.certificato("intermediate 1", ca2, ca=True)
        inter2 = T.certificato("intermediate 2", inter1, ca=True)
        tsa2, radici2 = T.certificato("tsa 2", inter2), tm.carica_radici(T.pem(ca2[1]))
        t, i, r = self.tsa[1], self.inter[1], self.ca[1]
        estraneo = T.certificato("stranger", T.certificato("another root", ca=True))[1]
        gemello = T.certificato("test intermediate", self.ca, ca=True, chiave=self.inter[0])[1]   # same name and key
        lungo, ok, no = [inter2[1], inter1[1]], tm.Marca, "marca_non_valida"

        def nomi(c, *nomi):
            return T.seq(T.tlv(4, hashlib.sha256(T.der(c)).digest()), T.seq(T.seq(*(T.tlv(0xA4, n) for n in nomi)),
                                                                            T.intero(c.serial_number)))

        def tok(*attributi, tsa=self.tsa, certi=(i,), **kw):
            return T.token(self.tst(), tsa, list(certi), ess=None, extra=list(attributi), **kw)
        casi = {
            "the signer alone": (tok(attr(cid(t))), ok),
            "the path": (tok(attr(cid(t), cid(i))), ok),
            "the path and the anchor": (tok(attr(cid(t), cid(i), cid(r))), ok),
            "the path, v1": (tok(attr(cid(t, 1), cid(i, 1), v=1)), ok),
            "the path, by key id": (tok(attr(cid(t), cid(i)), ski=True), ok),
            "the path without issuerSerial": (tok(attr(cid(t), T.seq(T.tlv(4, hashlib.sha256(T.der(i)).digest())))), ok),
            "two issuers, both named, in any order": (tok(attr(cid(tsa2[1]), cid(inter1[1]), cid(inter2[1])), tsa=tsa2,
                                                          certi=lungo), ok),
            "both attributes, the path in both": (tok(attr(cid(t), cid(i)), attr(cid(t, 1), cid(i, 1), v=1)), ok),
            "both attributes, the path in one": (tok(attr(cid(t), cid(i)), attr(cid(t, 1), v=1)), ok),
            "a certificate more in the token, not named": (tok(attr(cid(t)), certi=(i, estraneo)), ok),
            "a stranger": (tok(attr(cid(t), cid(estraneo))), no),
            "a stranger, v1": (tok(attr(cid(t, 1), cid(estraneo, 1), v=1)), no),
            "a stranger that the token holds": (tok(attr(cid(t), cid(estraneo)), certi=(i, estraneo)), no),
            "the path and a stranger": (tok(attr(cid(t), cid(i), cid(estraneo))), no),
            "the path and a stranger, by key id": (tok(attr(cid(t), cid(i), cid(estraneo)), ski=True), no),
            "a stranger in the attribute v1 only": (tok(attr(cid(t), cid(i)), attr(cid(t, 1), cid(estraneo, 1), v=1)), no),
            "another signer in the attribute v1": (tok(attr(cid(t)), attr(cid(estraneo, 1), v=1)), no),
            "the signer twice": (tok(attr(cid(t), cid(t))), no),
            "the issuer with another serial": (tok(attr(cid(t), cid(i, serie=i.serial_number + 1))), no),
            "a hash of no certificate": (tok(attr(cid(t), cid(i, hash_=bytes(32)))), no),
            "the twin of the issuer is named, the path has the issuer": (tok(attr(cid(t), cid(gemello))), no),
            "the anchor alone, the issuer is not named": (tok(attr(cid(t), cid(r))), no),
            "the first issuer alone of two": (tok(attr(cid(tsa2[1]), cid(inter2[1])), tsa=tsa2, certi=lungo), no),
            "the second issuer alone of two": (tok(attr(cid(tsa2[1]), cid(inter1[1])), tsa=tsa2, certi=lungo), no),
            "an id that is not a sequence": (tok(attr(cid(t), T.intero(5))), "marca_fuori_forma"),
            "a matching id with a member more": (tok(attr(cid(t), T.seq(T.tlv(4, hashlib.sha256(T.der(i)).digest()), T.seq(
                T.seq(T.tlv(0xA4, i.issuer.public_bytes())), T.intero(i.serial_number)), T.intero(5)))), no),
            "the issuer under two names": (tok(attr(cid(t), nomi(i, estraneo.issuer.public_bytes(), i.issuer.public_bytes()))),
                                           "marca_fuori_forma"),
            "the signer under two names": (tok(attr(nomi(t, t.issuer.public_bytes(), t.issuer.public_bytes()))), "marca_fuori_forma"),
            "the issuer's name in capitals (RFC 5280 §7.1)": (
                tok(attr(cid(t), nomi(i, i.issuer.public_bytes().replace(b"test root", b"TEST ROOT")))), ok),
        }
        for nome_, (token_, atteso) in casi.items():
            with self.subTest(nome_):
                e = self.esito(token_, radici2 if "of two" in nome_ or "two issuers" in nome_ else None)
                self.assertEqual(e if isinstance(atteso, str) else type(e), atteso)
        # two certificates of one issuer, a root certified by another, an intermediate that is an anchor too: the path is
        # looked for among the named ones, so the order of the certificates and of the anchors does not count
        croce = T.certificato("test root", ca2, ca=True, chiave=self.ca[0])[1]
        r2 = ca2[1]
        for nominati, certi, ancore, atteso in (
                ((gemello,), (gemello,), (r,), ok), ((gemello,), (i, gemello), (r,), ok), ((i,), (i, gemello), (r,), ok),
                ((i, gemello), (i, gemello), (r,), no), ((gemello, estraneo), (i, gemello, estraneo), (r,), no),
                ((i, croce), (i, croce), (r2,), ok), ((i, croce), (i, croce), (r, r2), ok), ((i, croce), (i, croce), (r,), no),
                ((i,), (i, croce), (r, r2), ok), ((i,), (i, croce), (r2,), no), ((i, r), (i, croce), (r, r2), ok),
                ((croce,), (i, croce), (r, r2), no), ((i,), (i,), (i, r), ok), ((i, r), (i,), (i, r), ok),
                ((i, r), (i, r), (i,), ok), ((i, r), (i,), (i,), no), ((r,), (r,), (i,), ok),
                ((i, estraneo), (i, estraneo), (i,), no), ((r,), (i,), (i, r), ok), ((i, estraneo), (i, croce, estraneo), (r, r2), no)):
            for c in itertools.permutations(certi):
                for a in itertools.permutations(ancore):
                    with self.subTest(len(certi), nominati=[x.serial_number for x in nominati]):
                        e = self.esito(tok(attr(*map(cid, (t,) + nominati)), certi=c), tm.carica_radici(T.pem(*a)))
                        self.assertEqual(e if isinstance(atteso, str) else type(e), atteso)

    def test_the_path_that_answers_is_the_one_named(self):
        """The keys and the algorithms given back are of the path the token names, not of its twin."""
        i, t = self.inter[1], self.tsa[1]
        gemello = T.certificato("test intermediate", self.ca, ca=True, chiave=self.inter[0])[1]
        for nominato in (i, gemello):
            for certi in ([i, gemello], [gemello, i]):
                tok = T.token(self.tst(), self.tsa, certi, ess=None, extra=[ess_attributo(ess_id(t), ess_id(nominato))])
                usati = tm._verifica(tok, lambda h: tm.impronta(self.FIRMA, h), [self.ca[1]], None)[2]
                self.assertEqual([c.serial_number for c in usati],
                                 [c.serial_number for c in (t, self.ca[1], nominato)])
        # an intermediate that is an anchor too and is not in the token: the longer path, the one all named
        tok = T.token(self.tst(), self.tsa, [], ess=None, extra=[ess_attributo(*map(ess_id, (t, i, self.ca[1])))])
        for ancore in itertools.permutations((i, self.ca[1])):
            usati = tm._verifica(tok, lambda h: tm.impronta(self.FIRMA, h), list(ancore), None)[2]
            self.assertEqual([c.serial_number for c in usati], [c.serial_number for c in (t, self.ca[1], i)])
        # the anchor is the intermediate and the token names the root above it: named, held, not used
        tok = T.token(self.tst(), self.tsa, [i, self.ca[1]], ess=None, extra=[ess_attributo(*map(ess_id, (t, i, self.ca[1])))])
        usati = tm._verifica(tok, lambda h: tm.impronta(self.FIRMA, h), [i], None)[2]
        self.assertEqual([c.serial_number for c in usati], [t.serial_number, i.serial_number])
        # a common core that took a path without an anchor would still be a refusal, not a traceback
        up = T.certificato("up", ca=True)
        inter = T.certificato("twin", up, ca=True)
        twin, tsa = T.certificato("twin", up, ca=True, chiave=inter[0])[1], T.certificato("tsa", inter)
        with mock.patch.object(tm.rfc3161, "token_problem", lambda _t, _s, _a, others, stands: None if stands(others[1:], []) else "x"):
            with self.assertRaisesRegex(tm.MarcaError, "no chain"):
                tm._verifica(T.token(self.tst(), tsa, [inter[1]]), lambda h: tm.impronta(self.FIRMA, h), [twin], None)

    def test_the_names_do_not_spend_the_keys_twice(self):
        """LAVORO_RSA is one for all the paths tried for one token: each key is tested once, whatever the token names."""
        ca = T.certificato("rsa root", ca=True, chiave=rsa.generate_private_key(65537, 2048))
        inter = T.certificato("rsa inter", ca, ca=True, chiave=rsa.generate_private_key(65537, 2048))
        tsa = T.certificato("rsa tsa", inter, chiave=rsa.generate_private_key(65537, 2048))
        nomi = [ess_attributo(*map(ess_id, (tsa[1], inter[1], ca[1])))]
        tok = T.token(self.tst(), tsa, [inter[1]], h="sha256", ess=None, extra=nomi)
        for lavoro, atteso in ((24, tm.Marca), (23, str)):        # three keys of 2048 bits, 8 each
            with self.subTest(lavoro), mock.patch.object(tm, "LAVORO_RSA", lavoro):
                for ancore in ((ca[1],), (inter[1], ca[1])):
                    self.assertIsInstance(self.esito(tok, tm.carica_radici(T.pem(*ancore))), atteso)
        vera = tm.nucleo_openssl.path_key_problem
        with mock.patch.object(tm.nucleo_openssl, "path_key_problem", side_effect=vera) as f:
            self.assertIsInstance(self.esito(tok, tm.carica_radici(T.pem(ca[1]))), tm.Marca)
        self.assertEqual(f.call_count, 3)

    def test_good_tokens(self):
        i = [self.inter[1]]
        rsa_ = T.certificato("rsa", self.inter, chiave=rsa.generate_private_key(65537, 2048))
        p521 = T.certificato("p521", self.inter, chiave=ec.generate_private_key(ec.SECP521R1()))
        nome = T.tlv(0xA0, T.tlv(0xA4, self.tsa[1].subject.public_bytes()))
        est = T.tlv(0xA1, T.seq(T.oid("1.2.3"), T.tlv(4, b"x")))
        for etichetta, tok in {
            "ec": T.token(self.tst(), self.tsa, i), "rsa": T.token(self.tst(), rsa_, i, h="sha512"),
            "p521": T.token(self.tst(), p521, i), "ESS v1": T.token(self.tst(), self.tsa, i, ess="v1"),
            "key id": T.token(self.tst(), self.tsa, i, ski=True),
            "root in the token too": T.token(self.tst(), self.tsa, i + [self.ca[1]]),
            "nonce, name, extension": T.token(self.tst(coda=T.tlv(1, b"\xff") + T.intero(9) + nome + est), self.tsa, i),
            "unsigned attributes": T.token(self.tst(), self.tsa, i, non_firmati=T.tlv(0xA1, T.seq())),
        }.items():
            with self.subTest(etichetta):
                self.assertIsInstance(self.esito(tok), tm.Marca)
        for critica, atteso in ((b"", None), (T.tlv(1, b"\xff"), "marca_non_valida")):
            qc = T.tlv(0xA1, T.seq(T.oid("1.3.6.1.5.5.7.1.3"), critica, T.tlv(4, b"")))   # ETSI EN 319 422 §9.1
            with self.subTest(critica=critica):
                esito = self.esito(T.token(self.tst(coda=qc), self.tsa, i))
                self.assertIsInstance(esito, tm.Marca) if atteso is None else self.assertEqual(esito, atteso)
        self.assertEqual(self.esito(T.token(self.tst(tempo=b"20260921000000.25Z"), self.tsa, i)).entro % 60, 1)

    def test_extensions_of_the_token(self):
        """Rule 6d. 0.5.0 refused an extension that wrote `critical` as FALSE (marca_non_valida) and accepted one
        whose identifier is not DER or whose value is not an OCTET STRING."""
        i, o, v, ok, forma = [self.inter[1]], T.oid("1.2.3"), T.tlv(4, b"x"), None, "marca_fuori_forma"
        for etichetta, (parti, atteso) in {
            "critical FALSE written out": ((o, T.tlv(1, b"\x00"), v), ok),
            "critical TRUE": ((o, T.tlv(1, b"\xff"), v), "marca_non_valida"),
            "critical 01, not DER": ((o, T.tlv(1, b"\x01"), v), forma),
            "critical of two octets": ((o, T.tlv(1, b"\xff\xff"), v), forma),
            "critical an INTEGER": ((o, T.tlv(2, b"\xff"), v), forma),
            "critical twice": ((o, T.tlv(1, b"\xff") * 2, v), forma),
            "identifier not DER": ((T.tlv(6, b"\x2a\x80\x03"), v), forma),
            "identifier an INTEGER": ((T.tlv(2, b"\x2a\x03"), v), forma),
            "value not an OCTET STRING": ((o, T.tlv(2, b"\x01")), forma),
            "no value": ((o,), forma),
        }.items():
            with self.subTest(etichetta):
                esito = self.esito(T.token(self.tst(coda=T.tlv(0xA1, T.seq(*parti))), self.tsa, i))
                self.assertIsInstance(esito, tm.Marca) if atteso is ok else self.assertEqual(esito, atteso)
        due = T.tlv(0xA1, T.seq(o, v) + T.seq(T.oid("1.2.4"), T.tlv(1, b"\xff"), v))
        self.assertEqual(self.esito(T.token(self.tst(coda=due), self.tsa, i)), "marca_non_valida")

    def test_refused_tokens(self):
        i = [self.inter[1]]
        ts_, server = ExtendedKeyUsageOID.TIME_STAMPING, ExtendedKeyUsageOID.SERVER_AUTH
        altra = T.certificato("test root", ca=True)                 # same name, another key
        breve = T.certificato("short", self.inter, dal=IAT - 100, fino=IAT - 1)
        vincoli = x509.NameConstraints(permitted_subtrees=[x509.DNSName("a.test")], excluded_subtrees=None)
        ed = T.certificato("ed", self.ca, ca=True, chiave=ed25519.Ed25519PrivateKey.generate())
        ignota = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5"), b"\x05\x00")

        def sotto(**kw):
            m = T.certificato("bad intermediate", self.ca, **{"ca": True, **kw})
            return T.token(self.tst(), T.certificato("tsa", m), [m[1]])
        profonda = T.certificato("second intermediate", self.inter, ca=True)     # self.inter has path length 0
        casi = {
            "signature changed": (T.token(self.tst(), self.tsa, i, firma_xor=1), "marca_non_valida"),
            "signed by another key": (T.token(self.tst(), self.tsa, i, chiave=self.ca[0]), "marca_non_valida"),
            "message-digest": (T.token(self.tst(), self.tsa, i, md=bytes(32)), "marca_non_valida"),
            "no ESS": (T.token(self.tst(), self.tsa, i, ess=None), "marca_non_valida"),
            "ESS of another": (T.token(self.tst(), self.tsa, i, ess_di=self.ca[1]), "marca_non_valida"),
            "content-type": (T.token(self.tst(), self.tsa, i, tipo="1.2.3"), "marca_non_valida"),
            "two signers": (T.token(self.tst(), self.tsa, i, firmatari=2), "marca_non_valida"),
            "no signer": (T.token(self.tst(), self.tsa, i, firmatari=0), "marca_non_valida"),
            "no certificate": (T.token(self.tst(), self.tsa, includi=False), "marca_non_valida"),
            "no intermediate": (T.token(self.tst(), self.tsa), "marca_non_valida"),
            "SHA-1 signature": (T.token(self.tst(), T.certificato("r", self.inter, chiave=rsa.generate_private_key(
                65537, 2048)), i, h="sha1"), "marca_non_valida"),
            "RSA 1024": (T.token(self.tst(), T.certificato("r", self.inter, chiave=rsa.generate_private_key(
                65537, 1024)), i), "marca_non_valida"),
            "curve": (T.token(self.tst(), T.certificato("k", self.inter, chiave=ec.generate_private_key(ec.SECP256K1())),
                              i), "marca_non_valida"),
            "EKU server": (T.token(self.tst(), T.certificato("s", self.inter, eku=(server,)), i), "marca_non_valida"),
            "EKU two": (T.token(self.tst(), T.certificato("s", self.inter, eku=(ts_, server)), i), "marca_non_valida"),
            "EKU none": (T.token(self.tst(), T.certificato("s", self.inter, eku=()), i), "marca_non_valida"),
            "EKU not critical": (T.token(self.tst(), T.certificato("s", self.inter, eku_critico=False), i),
                                 "marca_non_valida"),
            "expired at genTime": (T.token(self.tst(), breve, i), "marca_non_valida"),
            "intermediate expired": (sotto(fino=IAT - 1), "marca_non_valida"),
            "intermediate RSA 1024": (sotto(chiave=rsa.generate_private_key(65537, 1024)), "marca_non_valida"),
            "intermediate on secp256k1": (sotto(chiave=ec.generate_private_key(ec.SECP256K1())), "marca_non_valida"),
            "intermediate not a CA": (sotto(ca=False, eku=()), "marca_non_valida"),
            "intermediate without keyCertSign": (sotto(ku_ca=False), "marca_non_valida"),
            "name constraints": (sotto(altre=[(vincoli, False)]), "marca_non_valida"),
            "critical extension": (sotto(altre=[(ignota, True)]), "marca_non_valida"),
            "path length": (T.token(self.tst(), T.certificato("tsa", profonda), [profonda[1], self.inter[1]]),
                            "marca_non_valida"),
            "TSTInfo critical extension": (T.token(self.tst(coda=T.tlv(0xA1, T.seq(T.oid("1.2.3"), T.tlv(1, b"\xff"),
                                           T.tlv(4, b"")))), self.tsa, i), "marca_non_valida"),
            "TSTInfo.tsa of another": (T.token(self.tst(coda=T.tlv(0xA0, T.tlv(0xA4, self.ca[1].subject.public_bytes()))),
                                               self.tsa, i), "marca_non_valida"),
            "imprint SHA-1": (T.token(T.tstinfo(bytes(20), IAT, "sha1"), self.tsa, i), "marca_non_valida"),
            "imprint": (T.token(T.tstinfo(bytes(64), IAT), self.tsa, i), "marca_impronta"),
            "members out of order": (T.token(self.tst(coda=T.intero(9) + T.tlv(1, b"\xff")), self.tsa, i),
                                     "marca_fuori_forma"),
            "ordering FALSE": (T.token(self.tst(coda=T.tlv(1, b"\x00")), self.tsa, i), "marca_fuori_forma"),
            "trailing byte": (T.token(self.tst(), self.tsa, i) + b"\x00", "marca_fuori_forma"),
            "ContentInfo of another type": (T.token(self.tst(), self.tsa, i, tipo_ci="1.2.3"), "marca_fuori_forma"),
            "SignedData version": (T.token(self.tst(), self.tsa, i, versione=4), "marca_fuori_forma"),
            "eContentType": (T.token(self.tst(), self.tsa, i, econtent="1.2.3"), "marca_fuori_forma"),
            "two eContents": (T.token(self.tst(), self.tsa, i, contenuti=2), "marca_fuori_forma"),
            "CRLs": (T.token(self.tst(), self.tsa, i, crls=T.tlv(0xA1, b"")), "marca_fuori_forma"),
            "SignerInfo version": (T.token(self.tst(), self.tsa, i, si_versione=2), "marca_fuori_forma"),
            "hash not in digestAlgorithms": (T.token(self.tst(), self.tsa, i, h_elenco="sha512"), "marca_fuori_forma"),
            "two values in content": (T.seq(T.oid("1.2.840.113549.1.7.2"), T.tlv(0xA0, tm._uno(T.token(
                self.tst(), self.tsa, i), "").figli()[1].valore * 2)), "marca_fuori_forma"),
            "a member more in SignedData": (T.token(self.tst(), self.tsa, i, crls=T.tlv(0x31, b"")), "marca_fuori_forma"),
            "key id of another": (T.token(self.tst(), self.tsa, ski=True, includi=False, altri_certi=[
                self.inter[1]]), "marca_non_valida"),
            "TSTInfo version": (T.token(self.tst().replace(T.intero(1), T.intero(2), 1), self.tsa, i), "marca_fuori_forma"),
            "TSTInfo.tsa twice": (T.token(self.tst(coda=T.tlv(0xA0, T.tlv(0xA4, self.tsa[1].subject.public_bytes()) * 2)),
                                          self.tsa, i), "marca_non_valida"),
            "TSTInfo.tsa not a name": (T.token(self.tst(coda=T.tlv(0xA0, T.tlv(0xA1, self.tsa[1].subject.public_bytes()))),
                                               self.tsa, i), "marca_non_valida"),
            "intermediate not a CA, with keyCertSign": (sotto(ca=False, eku=(), ku_ca=True), "marca_non_valida"),
            "intermediate without basicConstraints": (sotto(bc=False), "marca_non_valida"),
            "certificate signed with Ed25519": (T.token(self.tst(), T.certificato("e", ed), [ed[1]]), "marca_non_valida"),
        }
        h2, h1 = (T.tlv(4, hashlib.new(h, T.der(self.tsa[1])).digest()) for h in ("sha256", "sha1"))
        emittente = T.seq(T.tlv(0xA4, self.tsa[1].issuer.public_bytes()))
        serie = T.intero(self.tsa[1].serial_number)
        for nome_, ess, atteso in (
                ("ESS empty", b"", "marca_fuori_forma"),
                ("ESS hash SHA-1", T.seq(T.alg(T.SHA["sha1"]), h1), "marca_non_valida"),
                ("ESS hash alone", T.seq(T.alg(T.SHA["sha256"])), "marca_fuori_forma"),
                ("ESS another serial", T.seq(h2, T.seq(emittente, T.intero(5))), "marca_non_valida"),
                ("ESS another issuer", T.seq(h2, T.seq(T.seq(T.tlv(0xA4, self.ca[1].subject.public_bytes())), serie)),
                 "marca_non_valida"),
                ("ESS a member more", T.seq(h2, T.seq(emittente, serie), T.intero(5)), "marca_non_valida")):
            casi[nome_] = (T.token(self.tst(), self.tsa, i, ess=ess), atteso)
        self.assertIsInstance(self.esito(T.token(self.tst(), self.tsa, i, ess=T.seq(
            T.alg(T.SHA["sha256"]), h2, T.seq(emittente, serie)))), tm.Marca)
        casi["attribute twice"] = (T.token(self.tst(), self.tsa, i, extra=[T.seq(T.oid("1.2.840.113549.1.9.3"),
                                   T.set_of(T.oid("1.2.3")))]), "marca_fuori_forma")
        casi["keyUsage without signature"] = (T.token(self.tst(), T.certificato("k", self.inter, ku_firma=False), i),
                                              "marca_non_valida")
        casi["certificate signed with SHA-1"] = (T.token(self.tst(), der_sha1(self.inter), i), "marca_non_valida")
        casi["certificate signed with an algorithm the library does not know"] = (
            T.token(self.tst(), der_sha1(self.inter, "1.2.840.10045.4.3.127"), i), "marca_non_valida")
        ignoto = der_sha1(self.ca, "1.2.840.10045.4.3.127", ca=True)      # the same in an issuer, met while climbing
        casi["issuer signed with an algorithm the library does not know"] = (
            T.token(self.tst(), T.certificato("t", ignoto), [ignoto[1]]), "marca_non_valida")
        casi["accuracy of 2**31 seconds"] = (T.token(self.tst(coda=T.seq(T.intero(1 << 31))), self.tsa, i), "marca_fuori_forma")
        casi["accuracy 1000 ms"] = (T.token(self.tst(coda=T.seq(T.intero(1000, 0x80))), self.tsa, i), "marca_fuori_forma")
        casi["accuracy twice"] = (T.token(self.tst(coda=T.seq(T.intero(1), T.intero(1))), self.tsa, i), "marca_fuori_forma")
        casi["accuracy below 0"] = (T.token(self.tst(coda=T.seq(T.intero(-1))), self.tsa, i), "marca_fuori_forma")
        for t in (b"20260921000000", b"20260921000000.0Z", b"20260921000000.10Z", b"20261321000000Z", b"20260921000060Z",
                  b"260921000000Z", b"20260921000000+0100", b"2026092100000\xb2Z", b""):
            casi["genTime %r" % t] = (T.token(self.tst(tempo=t), self.tsa, i), "marca_fuori_forma")
        for etichetta, (tok, atteso) in casi.items():
            with self.subTest(etichetta):
                self.assertEqual(self.esito(tok), atteso)
        with self.assertRaises(tm.MarcaError) as e:     # refused for what it says, before any signature is tried
            tm.verifica_token(casi["certificate signed with an algorithm the library does not know"][0], self.FIRMA,
                              self.radici)
        self.assertIn("signed with a hash not admitted", e.exception.dettaglio)
        with self.assertRaises(tm.MarcaError) as e:     # found by its key id, or not at all
            tm.verifica_token(casi["key id of another"][0], self.FIRMA, self.radici)
        self.assertIn("does not hold its signer's certificate", e.exception.dettaglio)

        class Illeggibile:
            def public_key(self):
                raise tm.UnsupportedAlgorithm("x")
        with self.assertRaises(tm.MarcaError):
            tm._firma_tsa(Illeggibile(), "1.2.840.10045.4.3.2", "sha256", b"", b"")
        buono = T.token(self.tst(), self.tsa, i)
        self.assertEqual(self.esito(buono, tm.carica_radici(T.pem(altra[1]))), "marca_non_valida")
        self.assertEqual(self.esito(buono, []), "marca_non_valida")
        for cosa in (None, "x", 5, bytearray(buono), b"", buono + bytes(tm.MAX_TOKEN)):
            self.assertEqual(self.esito(cosa), "marca_fuori_forma")

    def test_bounds(self):
        """The last value that passes and the first that does not."""
        i = [self.inter[1]]
        for quando, dal, fino, passa in ((IAT, IAT, IAT, True), (IAT, IAT + 1, IAT + 9, False), (IAT, IAT - 9, IAT - 1, False)):
            tok = T.token(self.tst(quando), T.certificato("b", self.inter, dal=dal, fino=fino), i)
            self.assertEqual(isinstance(self.esito(tok), tm.Marca), passa, (dal, fino))
        for coda, atteso in ((T.intero(0), 0), (T.intero((1 << 31) - 1), (1 << 31) - 1), (T.intero(1, 0x80), 1), (T.intero(999, 0x80), 1), (T.intero(1, 0x81), 1),
                             (T.intero(2) + T.intero(999, 0x80) + T.intero(999, 0x81), 3), (T.intero(0, 0x80), None),
                             (T.intero(0, 0x81), None), (T.intero(1, 0x81) + T.intero(1, 0x80), None)):
            e = self.esito(T.token(self.tst(coda=T.seq(coda)), self.tsa, i))
            if atteso is None:
                self.assertEqual(e, "marca_fuori_forma", coda)
            else:
                self.assertEqual(e.entro, IAT + atteso, coda)
        # one signer, `n` intermediates: MAX_CATENA issuers, the anchor included
        for n, passa in ((tm.MAX_CATENA - 1, True), (tm.MAX_CATENA, False)):
            catena = [T.certificato("m0", self.ca, ca=True)]
            for j in range(1, n):
                catena.append(T.certificato("m%d" % j, catena[-1], ca=True))
            tok = T.token(self.tst(), T.certificato("t", catena[-1]), [c for _, c in catena])
            self.assertEqual(isinstance(self.esito(tok), tm.Marca), passa, n)
        self.assertEqual(tm._limite(bytes(tm.MAX_TOKEN)), bytes(tm.MAX_TOKEN))
        with self.assertRaises(tm.MarcaError):
            tm._limite(bytes(tm.MAX_TOKEN + 1))

    def test_der_reader(self):
        """Only DER: every value has one encoding."""
        self.assertEqual([tm._uno(b, "").valore for b in (b"\x04\x00", b"\x04\x7f" + bytes(127), b"\x04\x81\x80" + bytes(128),
                                                           b"\x04\x82\x01\x00" + bytes(256), b"\x04\x84\x01\x00\x00\x00" + bytes(1 << 24))],
                         [bytes(n) for n in (0, 127, 128, 256, 1 << 24)])
        for b in (b"", b"\x04", b"\x04\x01", b"\x1f\x01\x00", b"\x04\x80", b"\x04\x80\x00\x00", b"\x04\x80" + bytes(128), b"\x04\x81", b"\x04\x82\x01",
                  b"\x04\x81\x7f" + bytes(127), b"\x04\x81\x00", b"\x04\x82\x00\x80" + bytes(128),
                  b"\x04\x85\x00\x00\x00\x00\x01\x00", b"\x04\x85\x01\x00\x00\x00\x00", b"\x04\xff\x00", b"\x04\x00\x00"):
            with self.subTest(b[:8].hex()), self.assertRaises(tm.MarcaError) as e:
                tm._uno(b, "")
            self.assertEqual(e.exception.motivo, "marca_fuori_forma")
        for b, n in ((b"\x00", 0), (b"\x7f", 127), (b"\x00\x80", 128), (b"\x80", -128), (b"\xff\x7f", -129), (b"\xff", -1)):
            self.assertEqual(tm._intero(tm._uno(T.tlv(2, b), ""), ""), n)
        for b in (b"", b"\x00\x00", b"\x00\x7f", b"\xff\x80", b"\xff\xff"):
            with self.subTest(b.hex()), self.assertRaises(tm.MarcaError):
                tm._intero(tm._uno(T.tlv(2, b), ""), "")
        for o in ("0.0", "0.39", "1.0", "1.39", "2.0", "2.999.3", "1.2.840.113549.1.7.2", "2.16.840.1.101.3.4.2.1", "1.2.127.128"):
            self.assertEqual(tm._oid(tm._uno(T.oid(o), ""), ""), o)
        for b in (b"", b"\x80", b"\x2a\x86", b"\x2a\x80\x01", b"\x80\x2a"):
            with self.subTest(b.hex()), self.assertRaises(tm.MarcaError):
                tm._oid(tm._uno(T.tlv(6, b), ""), "")
        with self.assertRaises(tm.MarcaError):
            tm._uno(b"\x04\x00", "").figli()                                     # primitive
        for n in (1, 4):
            with self.assertRaises(tm.MarcaError):
                tm._seq(tm._uno(T.seq(*[T.intero(0)] * n), ""), "", 2, 3)
        with self.assertRaises(tm.MarcaError):
            tm._set(tm._uno(T.tlv(0x31, T.intero(2) + T.intero(1)), ""), 0x31, "")  # SET OF out of order
        with self.assertRaises(tm.MarcaError):
            tm._algoritmo(tm._uno(T.seq(T.oid("1.2.3"), T.intero(1)), ""), "")    # parameters
        for b in (T.seq(T.seq(T.intero(0))), T.seq(T.seq(T.intero(2)), b"\x30\x00"), T.seq(T.seq(T.intero(2)))):
            with self.assertRaises(tm.MarcaError) as e:
                tm.token_da_risposta(b)
            self.assertEqual(e.exception.motivo, "marca_non_valida")
        self.assertEqual(tm.token_da_risposta(T.risposta(b"\x30\x00", 1)), b"\x30\x00")      # grantedWithMods

    def test_cross_signed_certificates_do_not_multiply_the_work(self):
        k = ec.generate_private_key(ec.SECP256R1())
        giro = [T.certificato("loop", (k, T.certificato("loop", ca=True, chiave=k)[1]), ca=True, chiave=k)
                for _ in range(tm.MAX_CERTIFICATI - 1)]
        chiamate = []
        vera = tm._problema_ca
        tm._problema_ca = lambda *a: chiamate.append(1) or vera(*a)
        try:
            self.assertEqual(self.esito(T.token(self.tst(), T.certificato("tsa", giro[0]), [c for _, c in giro])),
                             "marca_non_valida")
        finally:
            tm._problema_ca = vera
        self.assertLessEqual(len(chiamate), tm.MAX_CERTIFICATI)
        self.assertEqual(self.esito(T.token(self.tst(), self.tsa, [self.inter[1]] * tm.MAX_CERTIFICATI)),
                         "marca_fuori_forma")

    def test_every_byte_changed_is_refused(self):
        """No byte of a token without unsigned parts can change: 3 changes for each, and every truncation."""
        tsa = T.certificato("direct", self.ca)
        tok = T.token(self.tst(accuratezza=1), tsa)
        self.assertIsInstance(self.esito(tok), tm.Marca)
        passati = [(n, x) for n in range(len(tok)) for x in (1, 0x80, 0xFF)
                   if isinstance(self.esito(tok[:n] + bytes([tok[n] ^ x]) + tok[n + 1:]), tm.Marca)]
        self.assertEqual(passati, [])
        self.assertEqual({self.esito(tok[:n]) for n in range(len(tok))}, {"marca_fuori_forma"})

def _giorno(y, m, d, secondi=0):
    return calendar.timegm((y, m, d, 0, 0, 0)) + secondi


ULTIMO_2048 = _giorno(2028, 12, 31, GIORNO - 1)     # the last second on which RSA of 2048 bits is admitted
PRIMO_SENZA = _giorno(2029, 1, 1)                    # registry.KEY_SIZES of omega-nucleo-comune 0.11.2


class TestKeyDays(Base):
    """0.4.0, rule 6b with path_key_problem of omega-nucleo-comune: every key of the path, signer, intermediate
    and anchor, admitted on the day of the check, or of the next link of a renewal."""
    FIRMA = bytes(range(64))
    _chiavi = {}

    @classmethod
    def chiave(cls, bits, e=65537):
        if (bits, e) not in cls._chiavi:
            cls._chiavi[bits, e] = rsa.generate_private_key(e, bits)
        return cls._chiavi[bits, e]

    def percorso(self, dove, chiave, nome="k"):
        """(anchors, token over FIRMA at IAT) whose certificate at `dove` (anchor, intermediate, signer) holds `chiave`,
        the others on P-256."""
        ca = T.certificato("root " + nome, ca=True, chiave=chiave if dove == "anchor" else None)
        inter = T.certificato("intermediate " + nome, ca, ca=True, chiave=chiave if dove == "intermediate" else None)
        tsa = T.certificato("tsa " + nome, inter, chiave=chiave if dove == "signer" else None)
        return tm.carica_radici(T.pem(ca[1])), self.token(tsa, [inter[1]])

    def token(self, tsa, certi, quando=IAT, imprint=None):
        return T.token(T.tstinfo(imprint or tm.impronta(self.FIRMA, "sha512"), quando), tsa, certi, h="sha512")

    def esito(self, radici, tok, adesso):
        try:
            return tm.verifica_token(tok, self.FIRMA, radici, adesso)
        except tm.MarcaError as e:
            return e.motivo, e.dettaglio

    def test_rsa_2048_up_to_2028_12_31(self):
        for dove in ("anchor", "intermediate", "signer"):
            with self.subTest(dove):
                radici, tok = self.percorso(dove, self.chiave(2048))
                self.assertIsInstance(self.esito(radici, tok, ULTIMO_2048), tm.Marca)
                r = self.esito(radici, tok, PRIMO_SENZA)
                self.assertEqual(r[0], "marca_non_valida")
                self.assertIn("key not admitted on 2029-01-01 (weak_key)", r[1])

    def test_rsa_3072_on_every_day(self):
        for dove in ("anchor", "intermediate", "signer"):
            with self.subTest(dove):
                radici, tok = self.percorso(dove, self.chiave(3072))
                for adesso in (IAT, PRIMO_SENZA, longterm.MAX_TIME):
                    self.assertIsInstance(self.esito(radici, tok, adesso), tm.Marca)

    def test_exponent_3_refused(self):
        for dove in ("anchor", "intermediate", "signer"):
            with self.subTest(dove):
                r = self.esito(*self.percorso(dove, self.chiave(3072, 3)), IAT)
                self.assertEqual(r[0], "marca_non_valida")
                self.assertIn("key not admitted on 2026-09-21 (weak_key)", r[1])

    def test_rsa_1024_refused_also_where_the_core_admits_it(self):
        """the core admits RSA of 1024 bits before 2019-10-01; pq-scitt's own rule (2048 bits or more) still refuses"""
        for dove in ("anchor", "intermediate", "signer"):
            with self.subTest(dove):
                radici, tok = self.percorso(dove, self.chiave(1024))
                for adesso in (_giorno(2019, 9, 30), IAT):
                    r = self.esito(radici, tok, adesso)
                    self.assertEqual(r[0], "marca_non_valida")
                    self.assertIn("key of the TSA not admitted" if dove == "signer" else       # _firma_tsa first
                                  "key not admitted (RSA of 2048 bits or more, or ECDSA on P-256, P-384 or P-521)", r[1])

    def test_the_clock_by_default(self):
        radici, tok = self.percorso("signer", self.chiave(2048))
        with mock.patch.object(tm.time, "time", return_value=PRIMO_SENZA + 0.5):
            with self.assertRaises(tm.MarcaError):
                tm.verifica_token(tok, self.FIRMA, radici)
        with mock.patch.object(tm.time, "time", return_value=ULTIMO_2048 + 0.5):
            self.assertIsInstance(tm.verifica_token(tok, self.FIRMA, radici), tm.Marca)
        for adesso in (-1, longterm.MAX_TIME + 1, 1.5, "1", True):
            with self.subTest(adesso=adesso):
                self.assertEqual(self.esito(radici, tok, adesso),
                                 ("marca_non_valida", "adesso: an integer of seconds from 1970 to 9999"))
        for adesso in (0, longterm.MAX_TIME):           # the bounds: 1970-01-01 and 9999-12-31
            self.assertIsInstance(self.esito(*self.percorso("signer", self.chiave(3072)), adesso), tm.Marca)

    def test_weak_twin_is_skipped(self):
        """two anchors of one name, RSA-2048 and RSA-3072; the intermediate (one name, one key) certified by each, the
        one under the weak anchor first in the token: on 2029-01-01 the path goes through the other"""
        debole = T.certificato("root twin", ca=True, chiave=self.chiave(2048))
        forte = T.certificato("root twin", ca=True, chiave=self.chiave(3072))
        k = ec.generate_private_key(ec.SECP256R1())
        sotto_debole = T.certificato("intermediate twin", debole, ca=True, chiave=k)
        sotto_forte = T.certificato("intermediate twin", forte, ca=True, chiave=k)
        tsa = T.certificato("tsa twin", sotto_debole)
        radici = tm.carica_radici(T.pem(debole[1], forte[1]))
        tok = self.token(tsa, [sotto_debole[1], sotto_forte[1]])
        self.assertIsInstance(self.esito(radici, tok, PRIMO_SENZA), tm.Marca)
        # positive control: without the twin under the strong anchor, refused on that day and taken the day before
        solo = self.token(tsa, [sotto_debole[1]])
        self.assertEqual(self.esito(radici, solo, PRIMO_SENZA)[0], "marca_non_valida")
        self.assertIsInstance(self.esito(radici, solo, ULTIMO_2048), tm.Marca)

    def test_verify_judges_on_the_day_of_adesso(self):
        """verifica_cartella and verifica_transparent_statement give their `adesso` to the check of the token"""
        ca = T.certificato("root rsa", ca=True, chiave=self.chiave(2048))
        tsa = T.certificato("tsa rsa", ca)
        radici = tm.carica_radici(T.pem(ca[1]))
        c = self.esporta()
        tm.allega(c, self.marca(c, IAT, tsa=tsa, certi=[], h="sha512"), self.p("m"), radici_tsa=radici, **self.arg)
        self.assertIsNone(self.motivo(self.p("m"), radici_tsa=radici, adesso=ULTIMO_2048))
        self.assertEqual(self.motivo(self.p("m"), radici_tsa=radici, adesso=PRIMO_SENZA), "marca_non_valida")
        with open(os.path.join(self.p("m"), tm.FOGLIA_0), "rb") as f:
            dati = f.read()
        arg = dict(alg_statement=self.arg["chiave_politica"][0], alg_receipt=self.arg["alg_receipt"],
                   chiavi_issuer={sx.kid_di(self.k[2].pub): self.arg["chiave_politica"]},
                   chiavi_ts={sx.kid_di(self.k[1].pub): self.arg["chiave_ts"]}, radici_tsa=radici)
        self.assertTrue(sv.verifica_transparent_statement(dati, **arg, adesso=ULTIMO_2048).ok)
        self.assertEqual(sv.verifica_transparent_statement(dati, **arg, adesso=PRIMO_SENZA).motivo, "marca_non_valida")
        with mock.patch.object(tm.time, "time", return_value=PRIMO_SENZA):          # default: the clock
            self.assertEqual(sv.verifica_transparent_statement(dati, **arg).motivo, "marca_non_valida")
            self.assertEqual(self.motivo(self.p("m"), radici_tsa=radici), "marca_non_valida")

    # ---- renewal: link n judged on the day of link n+1, the last link on the day of adesso

    def catena(self, *anelli):
        """A renewal document over FIRMA: each link (tsa, certi, time), link 0 over the imprint of rule 2."""
        testo, digest = None, longterm.digest_of_bytes(cbor.dumps(self.FIRMA))
        for tsa, certi, quando in anelli:
            imprint = None if testo is None else longterm.next_imprint(testo, digest, "sha512")
            testo = tm._link(testo, self.token(tsa, certi, quando, imprint))
        return testo.encode("ascii")

    def rinnovo(self, dati, radici, adesso):
        try:
            return tm.verifica_rinnovo(dati, self.FIRMA, radici, adesso)
        except tm.MarcaError as e:
            return e.motivo, e.dettaglio

    def due_percorsi(self):
        ca2 = T.certificato("root rsa", ca=True, chiave=self.chiave(2048))
        i2 = T.certificato("intermediate rsa", ca2, ca=True)
        rsa2048 = (T.certificato("tsa rsa", i2), [i2[1]])
        ec_ = (self.tsa, [self.inter[1]])
        return tm.carica_radici(T.pem(ca2[1], self.ca[1])), rsa2048, ec_

    def test_renewal_link_judged_on_the_day_of_the_next(self):
        radici, rsa2048, ec_ = self.due_percorsi()
        rinnovato_2028 = _giorno(2028, 6, 1)
        ok = self.rinnovo(self.catena(rsa2048 + (IAT,), ec_ + (rinnovato_2028,)), radici, _giorno(2030, 6, 1))
        self.assertEqual((ok["links"], ok["renew_by"]), (2, 2035))
        self.assertEqual(self.rinnovo(self.catena(rsa2048 + (IAT,), ec_ + (ULTIMO_2048,)), radici, _giorno(2030, 6, 1))
                         ["links"], 2)
        # link 1 on RSA-2048 too: on 2030 its own keys are judged on the day of adesso
        self.assertEqual(self.rinnovo(self.catena(rsa2048 + (IAT,), rsa2048 + (rinnovato_2028,)), radici,
                                      _giorno(2030, 6, 1)), ("rinnovo_non_valido", "expired: links[1]"))
        for quando in (PRIMO_SENZA, _giorno(2029, 6, 1)):
            with self.subTest(quando=quando):
                self.assertEqual(self.rinnovo(self.catena(rsa2048 + (IAT,), ec_ + (quando,)), radici,
                                              _giorno(2030, 6, 1)), ("rinnovo_non_valido", "renewed_too_late: links[0]"))

    def test_renewal_last_link_expired(self):
        radici, rsa2048, ec_ = self.due_percorsi()
        dati = self.catena(ec_ + (IAT,), rsa2048 + (_giorno(2027, 6, 1),))
        r = self.rinnovo(dati, radici, ULTIMO_2048)
        self.assertEqual((r["links"], r["renew_by"]), (2, 2028))      # RS512 alone gives 2035: the key ends first
        self.assertIn("renew by the end of 2028", tm.descrivi_rinnovo(r))
        for adesso in (PRIMO_SENZA, _giorno(2030, 6, 1)):
            self.assertEqual(self.rinnovo(dati, radici, adesso), ("rinnovo_non_valido", "expired: links[1]"))
        # a path of RSA-3072 (anchor) and RSA-2048 (signer): the earliest end of its keys
        ca3 = T.certificato("root 3072", ca=True, chiave=self.chiave(3072))
        misto = tm.carica_radici(T.pem(ca3[1], self.ca[1]))
        r = self.rinnovo(self.catena(ec_ + (IAT,), (T.certificato("tsa 2048", ca3, chiave=self.chiave(2048)), [],
                                                    _giorno(2027, 6, 1))), misto, ULTIMO_2048)
        self.assertEqual(r["renew_by"], 2028)
        uno = self.catena(rsa2048 + (IAT,))
        self.assertEqual(self.rinnovo(uno, radici, ULTIMO_2048)["renew_by"], 2028)
        self.assertEqual(self.rinnovo(uno, radici, PRIMO_SENZA), ("rinnovo_non_valido", "expired: links[0]"))

    def test_renewal_weak_twin_skipped(self):
        """link 0 under twin anchors (RSA-2048 first): renewed on 2029-06-01, the path through RSA-3072 is chosen"""
        debole = T.certificato("root twin", ca=True, chiave=self.chiave(2048))
        forte = T.certificato("root twin", ca=True, chiave=self.chiave(3072))
        k = ec.generate_private_key(ec.SECP256R1())
        sd, sf = (T.certificato("intermediate twin", x, ca=True, chiave=k) for x in (debole, forte))
        tsa = T.certificato("tsa twin", sd)
        radici = tm.carica_radici(T.pem(debole[1], forte[1], self.ca[1]))
        ec_ = (self.tsa, [self.inter[1]], _giorno(2029, 6, 1))
        r = self.rinnovo(self.catena((tsa, [sd[1], sf[1]], IAT), ec_), radici, _giorno(2030, 6, 1))
        self.assertEqual(r["links"], 2)
        self.assertEqual(self.rinnovo(self.catena((tsa, [sd[1]], IAT), ec_), radici, _giorno(2030, 6, 1)),
                         ("rinnovo_non_valido", "renewed_too_late: links[0]"))
        # the twin under a P-384 anchor signs with SHA-256, a signature the registry does not name: on the day of
        # link 1 the only admitted path has no name, and the reason is the one of the core
        p384 = T.certificato("root twin", ca=True, chiave=ec.generate_private_key(ec.SECP384R1()))
        sp = T.certificato("intermediate twin", p384, ca=True, chiave=k)
        radici = tm.carica_radici(T.pem(debole[1], p384[1], self.ca[1]))
        self.assertEqual(self.rinnovo(self.catena((tsa, [sd[1], sp[1]], IAT), ec_), radici, _giorno(2030, 6, 1)),
                         ("rinnovo_non_valido", "bad_stamp: links[0]"))


    def test_renewed_folder_judges_link_0_on_the_day_of_link_1(self):
        """a folder whose receipt token rests on RSA-2048 (2026), renewed on 2028-06-01 by a P-256 path: verify in 2030
        takes it; without the renewal, or with a renewal whose link 0 is another token, the receipt token is judged on
        the day of adesso"""
        ca2 = T.certificato("root rsa", ca=True, chiave=self.chiave(2048))
        tsa2 = T.certificato("tsa rsa", ca2)
        radici = tm.carica_radici(T.pem(ca2[1], self.ca[1]))
        c = self.esporta()
        tm.allega(c, self.marca(c, IAT, tsa=tsa2, certi=[], h="sha512"), self.p("m"), radici_tsa=radici, **self.arg)
        dati = cbor.dumps(self.firma0(self.p("m")))

        def link(quando):
            testo = tm._rinnovo_di(self.p("m"))[1]
            imprint = longterm.next_imprint(testo, longterm.digest_of_bytes(dati), "sha512")
            return T.token(T.tstinfo(imprint, quando, "sha512"), self.tsa, [self.inter[1]], h="sha512")

        def cartella(adesso):
            e = sv.verifica_cartella(self.p("m"), radici_tsa=radici, adesso=adesso, **self.arg)
            return e.campi["rinnovo"]["links"] if e.ok else (e.motivo, e.dettaglio[:40])

        r = cartella(_giorno(2030, 6, 1))                                             # not renewed
        self.assertEqual(r, ("marca_non_valida", ("issuer certificate %x: key not admitted" % ca2[1].serial_number)[:40]))
        tm.rinnova(self.p("m"), link(_giorno(2028, 6, 1)), radici, _giorno(2028, 7, 1))
        self.assertEqual(cartella(_giorno(2030, 6, 1)), 2)
        self.assertEqual(cartella(ULTIMO_2048), 2)
        # link 0 another token (P-256) over the same signature: the receipt token is judged on the day of adesso
        altro = T.token(T.tstinfo(tm.impronta(self.firma0(self.p("m")), "sha512"), IAT), self.tsa, [self.inter[1]],
                        h="sha512")
        with open(os.path.join(self.p("m"), tm.RINNOVO), "wb") as f:
            f.write(tm._link(None, altro).encode("ascii"))
        self.assertEqual(cartella(ULTIMO_2048), 1)
        self.assertEqual(cartella(PRIMO_SENZA)[0], "marca_non_valida")

    def test_controlla_marca_on_the_token_s_own_day(self):
        radici, rsa2048, _ = self.due_percorsi()
        for quando, atteso in ((_giorno(2028, 6, 1), True), (_giorno(2029, 6, 1), False)):
            with self.subTest(quando=quando):
                imprint = tm.impronta(self.FIRMA, "sha512")
                tok = self.token(rsa2048[0], rsa2048[1], quando, imprint)
                self.assertEqual(tm.controlla_marca(radici)("rfc3161", tok, "sha512", imprint) is not None, atteso)

    def test_the_day_of_a_fraction_of_a_second(self):
        """genTime 2028-12-31T23:59:59.5Z: the day is 2028-12-31 (floor), RSA-2048 still admitted"""
        radici, rsa2048, _ = self.due_percorsi()
        imprint = tm.impronta(self.FIRMA, "sha512")
        tok = T.token(T.tstinfo(imprint, IAT, tempo=b"20281231235959.5Z"), rsa2048[0], rsa2048[1], h="sha512")
        self.assertIsNotNone(tm.controlla_marca(radici)("rfc3161", tok, "sha512", imprint))
        tok = T.token(T.tstinfo(imprint, IAT, tempo=b"20290101000000Z"), rsa2048[0], rsa2048[1], h="sha512")
        self.assertIsNone(tm.controlla_marca(radici)("rfc3161", tok, "sha512", imprint))


class TestPath(Base):
    """0.5.0, rule 6: what is asked of the anchor, of the purpose and the length of a path, and the path that is found."""
    FIRMA = bytes(range(64))
    NON_CRITICA, CRITICA = False, True

    def esito(self, tsa, certi, *ancore, quando=IAT, adesso=IAT):
        """None = accepted, else the detail of the refusal"""
        tok = T.token(T.tstinfo(tm.impronta(self.FIRMA, "sha512"), quando), tsa, [c for _, c in certi])
        try:
            tm.verifica_token(tok, self.FIRMA, tm.carica_radici(T.pem(*(c for _, c in ancore))), adesso)
        except tm.MarcaError as e:
            self.assertEqual(e.motivo, "marca_non_valida")
            return e.dettaglio

    def ancora(self, **kw):
        """the outcome of a token under an anchor made with `kw`, one intermediate between"""
        ca = T.certificato("anchor", ca=True, **kw)
        inter = T.certificato("intermediate", ca, ca=True)
        return self.esito(T.certificato("tsa", inter), [inter], ca)

    def test_the_extensions_of_an_anchor(self):
        ignota = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5"), b"\x05\x00")
        vincoli = x509.NameConstraints(None, [x509.DirectoryName(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tsa")]))])
        aki = x509.AuthorityKeyIdentifier(b"k", None, None)
        for e, oid in ((ignota, "1.2.3.4.5"), (vincoli, "2.5.29.30"), (aki, "2.5.29.35")):
            with self.subTest(oid):
                self.assertIn("extension %s is not applied by this verifier" % oid, self.ancora(altre=[(e, self.CRITICA)]))
        self.assertIn("extension 2.5.29.30 is not applied", self.ancora(altre=[(vincoli, self.NON_CRITICA)]))
        self.assertIsNone(self.ancora())                                                    # positive: nothing added
        self.assertIsNone(self.ancora(altre=[(ignota, self.NON_CRITICA), (aki, self.NON_CRITICA)]))

    def test_the_validity_of_an_anchor_is_judged_at_the_time_of_the_token(self):
        for dal, fino, passa in ((IAT, IAT, True), (IAT - 9, IAT - 1, False), (IAT + 1, IAT + 9, False)):
            with self.subTest(dal=dal - IAT, fino=fino - IAT):
                r = self.ancora(dal=dal, fino=fino)
                self.assertIsNone(r) if passa else self.assertIn("not valid at the time of the token", r)
        ca = T.certificato("short anchor", ca=True, dal=IAT - 9, fino=IAT + 9)              # expired since, not then
        self.assertIsNone(self.esito(T.certificato("tsa", ca), [], ca, adesso=IAT + GIORNO))

    def test_the_signature_of_an_anchor_is_not_read(self):
        """an anchor signed with SHA-1, as 24 of the 148 roots of a Linux system store, passes: nothing rests on it"""
        k = ec.generate_private_key(ec.SECP256R1())
        ca = der_sha1(T.certificato("sha1", ca=True, chiave=k), chiave=k, ca=True)
        self.assertEqual(ca[1].signature_algorithm_oid.dotted_string, "1.2.840.10045.4.1")
        tsa = T.certificato("tsa", ca)
        self.assertIsNone(self.esito(tsa, [], ca))
        sopra = T.certificato("root", ca=True)                             # the same kind of signature below the anchor
        inter = der_sha1(sopra, ca=True)
        self.assertIn("signed with a hash not admitted", self.esito(T.certificato("tsa", inter), [inter], sopra))

    def test_path_length_of_an_anchor(self):
        for lunghezza, passa in ((None, True), (0, False), (1, True)):
            with self.subTest(lunghezza):
                r = self.ancora(lunghezza=lunghezza)
                self.assertIsNone(r) if passa else self.assertIn("path length exceeded", r)
        ca = T.certificato("anchor", ca=True, lunghezza=0)
        self.assertIsNone(self.esito(T.certificato("tsa", ca), [], ca))

    def test_a_self_issued_certificate_is_not_counted(self):
        """RFC 5280 6.1.4 (l): a key rollover (same name, another key) under a path length of 0"""
        for sopra, passa in ((0, True), (1, False)):                       # certificates of another name, counted
            with self.subTest(sopra):
                ca = T.certificato("rollover", ca=True, lunghezza=0)
                catena = [T.certificato("rollover", ca, ca=True)]
                catena.append(T.certificato("rollover", catena[-1], ca=True))
                for _ in range(sopra):
                    catena.append(T.certificato("other name", catena[-1], ca=True))
                r = self.esito(T.certificato("tsa", catena[-1]), catena, ca)
                self.assertIsNone(r) if passa else self.assertIn("path length exceeded", r)
        # the names are compared as they are written: another case is another name, and it is counted
        ca = T.certificato("rollover", ca=True, lunghezza=0)
        altro = T.certificato("Rollover", ca, ca=True)
        self.assertIn("path length exceeded", self.esito(T.certificato("tsa", altro), [altro], ca))

    def test_the_purpose_of_an_issuer(self):
        E = ExtendedKeyUsageOID
        for critica in (True, False):
            for eku, passa in (([E.SERVER_AUTH], False), ([E.SERVER_AUTH, E.CODE_SIGNING], False), ([E.TIME_STAMPING], True),
                               ([E.SERVER_AUTH, E.TIME_STAMPING], True), ([E.ANY_EXTENDED_KEY_USAGE], True)):
                altre = [(x509.ExtendedKeyUsage(eku), critica)]
                inter = T.certificato("intermediate", self.ca, ca=True, altre=altre)
                for dove, r in (("intermediate", self.esito(T.certificato("tsa", inter), [inter], self.ca)),
                                ("anchor", self.ancora(altre=altre))):
                    with self.subTest(dove, critica=critica, eku=[o._name for o in eku]):
                        self.assertIsNone(r) if passa else self.assertIn("extKeyUsage without time-stamping", r)

    # keys no RSA generator makes: M = 2^3217 - 1 is a prime (Mersenne), its order as a modulus is M - 1
    M = 2 ** 3217 - 1

    def dove(self, chiave):
        """(place, outcome) of `chiave` as the key of the anchor, of the intermediate and of the TSA"""
        for posto in ("anchor", "intermediate", "signer"):
            ca = T.certificato("anchor", ca=True, chiave=chiave if posto == "anchor" else None)
            inter = T.certificato("intermediate", ca, ca=True, chiave=chiave if posto == "intermediate" else None)
            yield posto, self.esito(T.certificato("tsa", inter, chiave=chiave if posto == "signer" else None), [inter], ca)

    def test_rsa_keys_anyone_signs_under(self):
        """omega-nucleo-comune 0.11.2, reason rsa_key: the private exponent of these keys is computed here from the
        public key alone, and the signatures they make verify"""
        p = 2 ** 1279 - 1                                                                    # a Mersenne prime too
        for nome, n, ordine in (("a prime", self.M, self.M - 1), ("a small factor", 3 * self.M, 2 * (self.M - 1)),
                                ("a power", p ** 3, p ** 2 * (p - 1))):
            for posto, r in self.dove(T.RsaGrezza(n, ordine)):
                with self.subTest(nome, posto=posto):
                    self.assertIn("(rsa_key)", r or "accepted")
        for posto, r in self.dove(rsa.generate_private_key(65537, 3072)):                    # positive control
            self.assertIsNone(r, posto)

    def test_rsa_keys_one_token_has_tested(self):
        """LAVORO_RSA: two keys of 8192 bits (512 each); here one of 2048 bits counts 8, one of 2049 bits 27"""
        self.assertEqual(tm.LAVORO_RSA, 2 * (8192 // 1024) ** 3)
        ca = T.certificato("anchor", ca=True, chiave=rsa.generate_private_key(65537, 2048))
        inter = T.certificato("intermediate", ca, ca=True, chiave=rsa.generate_private_key(65537, 2048))
        tsa = T.certificato("tsa", inter, chiave=rsa.generate_private_key(65537, 2048))
        for lavoro, passa in ((24, True), (23, False), (0, False)):
            with self.subTest(lavoro), mock.patch.object(tm, "LAVORO_RSA", lavoro):
                r = self.esito(tsa, [inter], ca)
                self.assertIsNone(r) if passa else self.assertIn("more RSA keys than one token has tested", r)
        with mock.patch.object(tm, "LAVORO_RSA", 0):                                         # the others are not counted
            self.assertIsNone(self.esito(self.tsa, [self.inter], self.ca))
        # over RSA_MAX_BITS the key is refused without a test, and not counted: products of primes of 63 bits
        primi, x = [], 2 ** 63
        while len(primi) < 131:
            x -= 1
            if x % 65537 != 1 and all(pow(b, x - 1, x) == 1 for b in (2, 3, 5, 7)):
                primi.append(x)
        for quanti, lavoro, atteso in ((131, 0, "(rsa_key)"), (130, 511, "more RSA keys than one token has tested")):
            n = math.prod(primi[:quanti])
            ca = T.certificato("anchor", ca=True, chiave=T.RsaGrezza(n, math.lcm(*(q - 1 for q in primi[:quanti]))))
            with self.subTest(n.bit_length()), mock.patch.object(tm, "LAVORO_RSA", lavoro):
                self.assertIn(atteso, self.esito(T.certificato("tsa", ca), [], ca))
        # a key of RSA_MAX_BITS exactly, the slowest one admitted, is counted: 129 of those primes and one more
        n, q = math.prod(primi[:129]), 1 << 8192 - math.prod(primi[:129]).bit_length()
        while (n * q).bit_length() != 8192 or q % 65537 == 1 or any(pow(b, q - 1, q) != 1 for b in (2, 3, 5, 7)):
            q += 1
        ca = T.certificato("anchor", ca=True, chiave=T.RsaGrezza(n * q, math.lcm(q - 1, *(x - 1 for x in primi[:129]))))
        self.assertEqual(ca[1].public_key().key_size, 8192)
        tsa = T.certificato("tsa", ca)
        for lavoro, passa in ((512, True), (511, False)):
            with self.subTest(lavoro), mock.patch.object(tm, "LAVORO_RSA", lavoro):
                r = self.esito(tsa, [], ca)
                self.assertIsNone(r) if passa else self.assertIn("more RSA keys than one token has tested", r)

    def test_rsa_keys_the_anchors_first_and_each_key_once(self):
        """a twin of the anchor among the certificates of the token (same name, same key) does not take its place in
        the count; an issuer met again (test_an_issuer_met_again...) has its key counted once"""
        k = rsa.generate_private_key(65537, 2048)
        ca, gemello = T.certificato("anchor", ca=True, chiave=k), T.certificato("anchor", ca=True, chiave=k)
        tsa = T.certificato("tsa", ca)
        for lavoro, passa in ((8, True), (7, False)):
            with self.subTest(lavoro), mock.patch.object(tm, "LAVORO_RSA", lavoro):
                r = self.esito(tsa, [gemello], ca)
                self.assertIsNone(r) if passa else self.assertIn("more RSA keys than one token has tested", r)
        ca = T.certificato("anchor", ca=True, lunghezza=2)
        e = T.certificato("e", ca, ca=True, chiave=k)
        p = T.certificato("p", e, ca=True)
        n3 = T.certificato("n", e, ca=True)
        n2 = T.certificato("n", n3, ca=True)
        n1 = T.certificato("n", n2, ca=True)
        breve = T.certificato("n", p, ca=True, chiave=n1[0])
        with mock.patch.object(tm, "LAVORO_RSA", 8):
            self.assertIsNone(self.esito(T.certificato("tsa", n1), [breve, p, n1, n2, n3, e], ca))

    def test_the_signer_is_not_its_own_anchor(self):
        """not even a CA whose own key verifies its signature"""
        _, ca = T.certificato("self-signed", ca=True)
        with self.assertRaises(tm.MarcaError):
            tm._catena(ca, [ca], [ca], IAT, "2026-09-21")
        self.assertEqual(len(tm._catena(self.inter[1], [], [self.ca[1]], IAT, "2026-09-21")), 1)    # positive

    def test_the_reason_is_the_first_defect_met(self):
        k = ec.generate_private_key(ec.SECP256R1())
        no_ca, scaduto = (T.certificato("twin", self.ca, chiave=k), T.certificato("twin", self.ca, ca=True, chiave=k, fino=IAT - 1))
        tsa = T.certificato("tsa", scaduto)
        for certi, atteso in (([no_ca, scaduto], "not a CA"), ([scaduto, no_ca], "not valid at the time of the token")):
            with self.subTest(atteso), self.assertRaises(tm.MarcaError) as e:
                tm._catena(tsa[1], [c for _, c in certi], [self.ca[1]], IAT, "2026-09-21")
            self.assertIn(atteso, e.exception.dettaglio)

    def test_an_issuer_met_again_with_fewer_certificates_counted(self):
        """two branches to `e`: by `p` (short, two names) and by a rollover of `n` (longer, one name); the path length
        of the anchor admits only the longer one"""
        for lunghezza, passa in ((2, True), (1, False)):
            ca = T.certificato("anchor", ca=True, lunghezza=lunghezza)
            e = T.certificato("e", ca, ca=True)
            p = T.certificato("p", e, ca=True)
            n3 = T.certificato("n", e, ca=True)
            n2 = T.certificato("n", n3, ca=True)
            n1 = T.certificato("n", n2, ca=True)
            breve = T.certificato("n", p, ca=True, chiave=n1[0])
            for certi in ([breve, p, n1, n2, n3, e], [n1, n2, n3, e, breve, p]):
                with self.subTest(lunghezza, primo=certi[0] is breve):
                    r = self.esito(T.certificato("tsa", n1), certi, ca)
                    self.assertIsNone(r) if passa else self.assertIn("path length exceeded", r)

    def test_every_path_of_made_up_graphs(self):
        """600 random graphs of certificates (names and keys shared, self-issued, loops, path lengths, defects): _catena
        finds a path exactly when one exists, and the shortest. The oracle knows who signed what, tries every path and
        does no cryptography."""
        caso = random.Random(20261224)
        chiavi = [ec.generate_private_key(ec.SECP256R1()) for _ in range(4)]
        n_si = n_no = 0
        for giro in range(600):
            massimo = caso.choice((2, 3, 4, 8))
            enti = [(caso.choice("ABC"), caso.randrange(4)) for _ in range(4)]               # (name, key)
            emessi = []                                          # (subject, issuer, path length, defect, certificate)
            for _ in range(caso.randrange(3, 9)):
                chi, da = caso.choice(enti), caso.choice(enti)
                pl, guasto = caso.choice((None, None, 0, 1)), caso.random() < 0.15
                emessi.append((chi, da, pl, guasto, self.emetti(chi, da, chiavi, pl, guasto)))
            da = caso.choice(emessi)[0]
            firmatario = T.certificato("tsa", (chiavi[da[1]], self.emetti(da, da, chiavi, None, False)))[1]
            ancore = caso.sample(range(len(emessi)), caso.randrange(1, 3))

            def percorsi(da, sotto, visti):
                """lengths of the paths from a certificate issued by `da`, with `sotto` counted below its issuer"""
                for i, (chi, sopra, pl, guasto, _) in enumerate(emessi):
                    if i in visti or chi != da or guasto or pl is not None and sotto > pl or len(visti) >= massimo:
                        continue
                    if i in ancore:
                        yield len(visti) + 1
                    else:
                        yield from percorsi(sopra, sotto + (chi[0] != sopra[0]), visti | {i})
            atteso = min(percorsi(da, 0, frozenset()), default=None)
            certi = [e[4] for i, e in enumerate(emessi) if i not in ancore or caso.random() < 0.5]
            try:
                with mock.patch.object(tm, "MAX_CATENA", massimo):
                    trovato = tm._catena(firmatario, certi, [emessi[i][4] for i in ancore], IAT, "2026-09-21")
            except tm.MarcaError:
                trovato = None
            self.assertEqual(None if trovato is None else len(trovato), atteso, giro)
            if trovato:                                          # and it is a path: from the anchor down to the signer
                self.assertIn(trovato[0][1], [emessi[i][4] for i in ancore])
                self.assertIs(trovato[-1][0], firmatario)
                for (c, e), (_, sotto) in zip(trovato, trovato[1:] + [(None, None)]):
                    c.verify_directly_issued_by(e)
                    self.assertTrue(sotto is None or sotto == c)
            n_si, n_no = n_si + (atteso is not None), n_no + (atteso is None)
        self.assertGreater(min(n_si, n_no), 100)                                             # both answers are tried

    @staticmethod
    def emetti(chi, da, chiavi, pl, guasto):
        emittente = (chiavi[da[1]], T.certificato(da[0], ca=True, chiave=chiavi[da[1]])[1])
        return T.certificato(chi[0], emittente, ca=True, chiave=chiavi[chi[1]], lunghezza=pl,
                             **({"fino": IAT - 1} if guasto else {}))[1]


@unittest.skipUnless(shutil.which("openssl"), "no openssl on PATH")
class TestOpenssl(Base):
    """The same tokens judged by `openssl ts`, code this package never calls."""

    def ts(self, *a):
        return subprocess.run(["openssl", "ts", *a], capture_output=True, timeout=60)

    def test_request_and_token(self):
        firma = bytes(range(64))
        with open(self.p("q"), "wb") as f:
            f.write(tm.richiesta(firma))
        out = self.ts("-query", "-in", self.p("q"), "-text").stdout.decode("ascii", "replace")
        for riga in ("Version: 1", "Hash Algorithm: sha512", "Certificate required: yes", "Nonce: unspecified"):
            self.assertIn(riga, out)
        for nome, c in (("ca", self.ca), ("inter", self.inter)):
            with open(self.p(nome), "wb") as f:
                f.write(T.pem(c[1]))
        tst = T.tstinfo(tm.impronta(firma, "sha512"), IAT, accuratezza=1)
        t, i, estraneo = self.tsa[1], self.inter[1], T.certificato("stranger", T.certificato("another root", ca=True))[1]

        def nomina(*certi, v=2):
            return {"ess": None, "extra": [ess_attributo(*(ess_id(c, v) for c in certi), v=v)]}
        for nome, kw, atteso in (("good", {}, True), ("good, ESS v1", {"ess": "v1"}, True), ("signature", {"firma_xor": 1}, False),
                                 ("digest", {"md": bytes(32)}, False), ("other signer in ESS", {"ess_di": self.ca[1]}, False),
                                 ("ESS names the path and the anchor", nomina(t, i, self.ca[1]), True),
                                 ("ESS names a stranger", nomina(t, estraneo), False),
                                 ("ESS v1 names a stranger", nomina(t, estraneo, v=1), False),
                                 ("ESS names the path, the anchor and a stranger", nomina(t, i, self.ca[1], estraneo), False)):
            with self.subTest(nome):
                tok = T.token(tst, self.tsa, [self.inter[1]], **kw)
                with open(self.p("r"), "wb") as f:
                    f.write(T.risposta(tok))
                r = self.ts("-verify", "-in", self.p("r"), "-queryfile", self.p("q"), "-CAfile", self.p("ca"),
                            "-untrusted", self.p("inter"))
                self.assertEqual(r.returncode == 0, atteso, r.stderr)
                try:
                    nostro = isinstance(tm.verifica_token(tok, firma, self.radici), tm.Marca)
                except tm.MarcaError:
                    nostro = False
                self.assertEqual(nostro, atteso)


    def test_a_list_that_leaves_out_an_issuer_is_refused_here_and_not_by_openssl_3(self):
        """Rule 6c asks more than OpenSSL 3 and 4 in this one point, on purpose: the text of RFC 5035 §3 is the rule.
        An `openssl` that is not OpenSSL 3 or 4 (LibreSSL, 1.1.1) is not asked: what it does here was not measured."""
        firma = bytes(range(64))
        ca2 = T.certificato("root 2", ca=True)
        inter1 = T.certificato("intermediate 1", ca2, ca=True)
        inter2 = T.certificato("intermediate 2", inter1, ca=True)
        tsa2 = T.certificato("tsa 2", inter2)
        for nome, c in (("q", tm.richiesta(firma)), ("ca", T.pem(ca2[1])), ("inter", T.pem(inter1[1], inter2[1]))):
            with open(self.p(nome), "wb") as f:
                f.write(c)
        tst = T.tstinfo(tm.impronta(firma, "sha512"), IAT, accuratezza=1)
        versione = subprocess.run(["openssl", "version"], capture_output=True, timeout=60).stdout.decode("ascii", "replace")
        for nome, nominati, nostro, loro in (("every issuer", (inter2[1], inter1[1]), True, True),
                                            ("the first issuer alone", (inter2[1],), False, True),
                                            ("the second issuer alone", (inter1[1],), False, True)):
            with self.subTest(nome):
                tok = T.token(tst, tsa2, [inter2[1], inter1[1]], ess=None,
                              extra=[ess_attributo(*(ess_id(c) for c in (tsa2[1],) + nominati))])
                try:
                    esito = isinstance(tm.verifica_token(tok, firma, tm.carica_radici(T.pem(ca2[1]))), tm.Marca)
                except tm.MarcaError as e:
                    esito = e.motivo != "marca_non_valida"
                self.assertEqual(esito, nostro)
                if versione.startswith(("OpenSSL 3.", "OpenSSL 4.")):
                    with open(self.p("r"), "wb") as f:
                        f.write(T.risposta(tok))
                    r = self.ts("-verify", "-in", self.p("r"), "-queryfile", self.p("q"), "-CAfile", self.p("ca"),
                                "-untrusted", self.p("inter"))
                    self.assertEqual(r.returncode == 0, loro, r.stderr)


class TestNameOnScreen(unittest.TestCase):
    def test_the_name_of_the_tsa_cannot_write_another_line(self):
        riga = sv.descrivi_marca(tm.Marca(tm.Fraction(IAT), None, "sha256", "TSA é\nOK 4 leaves\x1b[2K\u202e"))
        self.assertTrue(riga.isprintable(), ascii(riga))
        self.assertIn("TSA é?OK 4 leaves?[2K?", riga)

    def test_the_time_on_screen_is_t_of_rule_7(self):
        F = tm.Fraction
        for istante, acc, atteso in (
                (F(IAT), None, "%s (accuracy not stated; " % _iso(IAT)),
                (F(IAT) + F(1, 4), None, "%s (accuracy not stated; " % _iso(IAT + 1)),       # rounded up, never down
                (F(IAT), F(2), "%s (accuracy 2 s, included; " % _iso(IAT + 2)),
                (F(IAT), F(1, 10 ** 6), "%s (accuracy 0.000001 s, included; " % _iso(IAT + 1)),
                (F(IAT), F((1 << 31) - 1) + F(999999, 10 ** 6), "%s (accuracy 2147483647.999999 s, included; " % _iso(IAT + (1 << 31))),
                (F(-300_000_000), None, "1960-06-29T18:40:00Z (accuracy not stated; "),        # before the epoch: no OSError
                (F(253402300799), F(5), "second 253402300804 of the epoch (accuracy 5 s, included; ")):   # past 9999-12-31
            with self.subTest(atteso):
                self.assertIn("signatures existed at " + atteso, sv.descrivi_marca(tm.Marca(istante, acc, "sha256", "x")))


class TestRfc9921(Base):
    """Values of RFC 9921, section 3.1.1 and Appendix A. The two tokens of the appendix are not copied here (their
    certificates hold a person's e-mail address), only what they stamp."""
    FIRMA = bytes.fromhex("8eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4d25a91aef0b0117e"
                          "2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345cacb36")
    IMPRONTA = "44c2419d131d53d55584b5dd33b788c24e551c6d44b1afc8b2b85e6954763b4e"
    A2 = "dd9471efe743c4051335df8f6d2882f3badc387700f7ed3f7091672a3eeaf7c8"

    def test_imprint_of_section_3_1_1(self):
        self.assertEqual(tm.impronta(self.FIRMA, "sha256").hex(), self.IMPRONTA)

    def test_what_the_tokens_stamp(self):
        """A.1 (TTC) stamps the payload; A.2 (CTT) has another imprint (erratum 9177, reported on 2026-09-13, not yet
        verified by the RFC Editor on 2026-12-10): neither passes over the signature."""
        for nome, h, passa in (("3.1.1", self.IMPRONTA, True), ("A.2", self.A2, False),
                               ("A.1", hashlib.sha256(b"This is the content.").hexdigest(), False)):
            with self.subTest(nome):
                tok = T.token(T.tstinfo(bytes.fromhex(h), IAT, "sha256"), self.tsa, [self.inter[1]])
                if passa:
                    self.assertEqual(tm.verifica_token(tok, self.FIRMA, self.radici).istante, IAT)
                else:
                    with self.assertRaises(tm.MarcaError) as e:
                        tm.verifica_token(tok, self.FIRMA, self.radici)
                    self.assertEqual(e.exception.motivo, "marca_impronta")


class TestCli(Base):
    def lancia(self, *a):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                rc = cli.main(list(a))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue()

    def scrivi(self, nome, dati):
        with open(self.p(nome), "wb") as f:
            f.write(dati)
        return self.p(nome)

    def test_round_trip(self):
        c = self.esporta()
        pub = ["--alg", "-19", "--ts-pub", self.k[1].pub.hex(), "--politica-pub", self.k[2].pub.hex()]
        ca = self.scrivi("ca.pem", T.pem(self.ca[1]))
        self.assertEqual(self.lancia("timestamp", "request", c, self.p("q.tsq"))[0], 0)
        self.assertEqual(self.lancia("timestamp", "request", c, self.p("q.tsq"))[0], 1)        # never over a file
        with open(self.p("q.tsq"), "rb") as f:
            q = tm._uno(f.read(), "request").figli()
        self.assertEqual([n.grezzo for n in (q[0], q[2])], [b"\x02\x01\x01", b"\x01\x01\xff"])
        self.assertEqual(q[1].figli()[0].grezzo, T.alg(T.SHA["sha512"]))
        self.assertEqual(q[1].figli()[1].valore, tm.impronta(self.firma0(c), "sha512"))

        tok = self.marca(c, IAT + 5)
        r = self.scrivi("r.tsr", T.risposta(tok))
        rc, out = self.lancia("timestamp", "attach", c, r, self.p("m"), "--tsa-ca", ca, *pub)
        self.assertEqual(rc, 0, out)
        self.assertIn("signatures existed at %s (accuracy not stated; TSA test TSA)" % _iso(IAT + 5), out)
        self.assertEqual(self.lancia("timestamp", "attach", c, r, self.p("m"), "--tsa-ca", ca, *pub)[0], 1)
        rc, out = self.lancia("verify", self.p("m"), *pub, "--tsa-ca", ca)
        self.assertEqual(rc, 0, out)
        self.assertIn("signatures existed at", out)
        kid = self.k[0].kid.hex()
        for extra, atteso, parola in ((["--revocata", kid + "@" + _iso(IAT + 6)], 0, "OK"),
                                      (["--revocata", kid + "@" + _iso(IAT + 5)], 1, "chiave_revocata"),
                                      (["--revocata", kid], 1, "chiave_revocata"),
                                      (["--revocata", kid + "@x"], 2, "revocate_fuori_forma"),
                                      (["--revocata", kid + "@" + "".join(chr(0x660 + int(c)) for c in _iso(IAT + 6)[:4])
                                        + _iso(IAT + 6)[4:]], 2, "revocate_fuori_forma"),   # a year in other digits
                                      (["--tsa-ca", ca], 2, "given twice")):
            with self.subTest(extra=extra[-1][32:]):
                rc, out = self.lancia("verify", self.p("m"), *pub, "--tsa-ca", ca, *extra)
                self.assertEqual(rc, atteso, out)
                self.assertIn(parola, out)
        self.assertEqual(self.lancia("verify", self.p("m"), *pub)[0], 1)
        self.assertEqual(self.lancia("verify", c, *pub, "--tsa-ca", ca)[0], 1)
        self.assertEqual(self.lancia("verify", c, *pub)[0], 0)

        # what is copied is what the verifier would read: nothing else of the folder reaches the new one
        for nome, metti in (("a folder", lambda p: os.mkdir(p)), ("a link to a device", lambda p: os.symlink(os.devnull, p)),
                            ("a pipe", lambda p: os.mkfifo(p)), ("a file over the bound", lambda p: self.scrivi(p, bytes(cbor.MAX_BYTES + 1)))):
            if (nome == "a pipe" and not hasattr(os, "mkfifo")) or (nome == "a link to a device" and os.name == "nt"):
                continue
            with self.subTest(nome):
                o = self.p("ostile")
                shutil.copytree(c, o)
                metti(os.path.join(o, "in_piu"))
                rc, out = self.lancia("timestamp", "attach", o, r, self.p("z"), "--tsa-ca", ca, *pub)
                self.assertEqual((rc, "in_piu: not a file of an export" in out, os.path.exists(self.p("z"))), (1, True, False), out)
                shutil.rmtree(o)
        o = self.p("con_altro")
        shutil.copytree(c, o)
        self.scrivi(os.path.join(o, "note.txt"), b"x")
        self.assertEqual(self.lancia("timestamp", "attach", o, r, os.path.join(o, "dentro"), "--tsa-ca", ca, *pub)[0], 0)
        self.assertEqual(sorted(os.listdir(os.path.join(o, "dentro"))), sorted(os.listdir(c) + ["note.txt"]))

        for nome, dati in (("no", T.risposta(b"", 2)), ("storta", b"\x30"), ("solo il token", tok), ("vuota", b"")):
            with self.subTest(nome):
                rc, out = self.lancia("timestamp", "attach", c, self.scrivi("s.tsr", dati), self.p("z"), "--tsa-ca", ca, *pub)
                self.assertEqual(rc, 1, out)
                self.assertFalse(os.path.exists(self.p("z")))
        for cattiva in (self.scrivi("x.pem", b"x"), self.p("assente"), self.d):
            self.assertEqual(self.lancia("verify", self.p("m"), *pub, "--tsa-ca", cattiva)[0], 2)
            self.assertEqual(self.lancia("timestamp", "attach", c, r, self.p("z"), "--tsa-ca", cattiva, *pub)[0], 2)
        self.assertEqual(self.lancia("timestamp", "request", self.d, self.p("q2"))[0], 1)
        self.scrivi("ts_000000.cose", b"\x01")
        rc, out = self.lancia("timestamp", "request", self.d, self.p("q2"))
        self.assertEqual((rc, "not a Transparent Statement" in out, os.path.exists(self.p("q2"))), (1, True, False), out)
        self.assertEqual(self.lancia("export", "l", "u", "--nome", "a", "--payload", "chiaro", "--tsa-ca", ca)[0], 2)


def _anno(y, mese=6):
    return calendar.timegm((y, mese, 1, 0, 0, 0))


class TestRenewal(Base):
    """omega-renewal/1 of omega-nucleo-comune over the token of an export: link 0 is the token of the receipt."""

    def setUp(self):
        super().setUp()
        c = self.esporta()
        tm.allega(c, self.marca(c, IAT, accuratezza=1), self.p("m"), radici_tsa=self.radici, **self.arg)
        self.c = self.p("m")
        self.dati = cbor.dumps(self.firma0(self.c))

    def link(self, quando, h="sha512", tsa=None, imprint=None, **kw):
        """A token over the next link of the folder's renewal."""
        testo = tm._rinnovo_di(self.c)[1]
        if imprint is None:
            imprint = longterm.next_imprint(testo, longterm.digest_of_bytes(self.dati), h)
        kw.setdefault("certi", [self.inter[1]])
        return T.token(T.tstinfo(imprint, quando, h), tsa or self.tsa, **kw)

    def motivo(self, cartella=None, **kw):
        kw.setdefault("radici_tsa", self.radici)
        e = sv.verifica_cartella(cartella or self.c, **self.arg, **kw)
        return e.campi["rinnovo"] if e.ok else (e.motivo, e.dettaglio)

    def documento(self):
        with open(os.path.join(self.c, tm.RINNOVO), "rb") as f:
            return f.read()

    def scrivi_documento(self, dati):
        with open(os.path.join(self.c, tm.RINNOVO), "wb") as f:
            f.write(dati)

    def test_two_and_three_links(self):
        r = tm.rinnova(self.c, self.link(_anno(2030)), self.radici, _anno(2031))
        self.assertEqual((r["not_after"], r["links"], r["last_stamp"], r["renew_by"]), (IAT + 1, 2, _anno(2030), 2035))
        r = tm.rinnova(self.c, self.link(_anno(2034), "sha384"), self.radici, _anno(2034, 7))
        self.assertEqual((r["links"], r["last_stamp"], r["deprecated"]), (3, _anno(2034), ["ES256"]))
        self.assertEqual(self.motivo(adesso=_anno(2035, 12)), r)
        self.assertEqual(self.motivo(adesso=_anno(2036, 1))[1], "expired: links[2]")
        doc = json.loads(self.documento())
        self.assertEqual([x["hash"] for x in doc["links"]], ["sha512", "sha512", "sha384"])
        self.assertEqual(base64.b64decode(doc["links"][0]["token"]), tm._foglia_0(self.c)[1].value[1][sx.H_CTT])
        self.assertFalse(os.path.exists(os.path.join(self.c, tm.RINNOVO + ".new")))

    def test_names_of_the_signatures(self):
        controlla = tm.controlla_marca(self.radici)
        imprint = hashlib.sha512(self.dati).digest()
        rsa_ = T.certificato("rsa", self.inter, chiave=rsa.generate_private_key(65537, 2048))
        p384 = T.certificato("p384", self.inter, chiave=ec.generate_private_key(ec.SECP384R1()))
        for nome, tok, atteso in (
                ("ec", T.token(T.tstinfo(imprint, IAT), self.tsa, [self.inter[1]]), ("ES256",) * 3),
                ("rsa", T.token(T.tstinfo(imprint, IAT), rsa_, [self.inter[1]], h="sha512"), ("RS512", "ES256", "ES256")),
                ("P-384 with SHA-256: no name", T.token(T.tstinfo(imprint, IAT), p384, [self.inter[1]]), None),
                ("other kind", "drand", None)):
            with self.subTest(nome):
                kind = "rfc3161"
                if tok == "drand":       # a token that holds, under a kind that is not rfc3161
                    kind, tok = tok, T.token(T.tstinfo(imprint, IAT), self.tsa, [self.inter[1]])
                self.assertIsInstance(tm.verifica_token(tok, self.firma0(self.c), self.radici, IAT), tm.Marca)   # rule 6
                r = controlla(kind, tok, "sha512", imprint)
                self.assertEqual(r if r is None else r[1], atteso)
                if atteso:
                    self.assertEqual(r[0], IAT)
        tok = T.token(T.tstinfo(imprint, IAT), self.tsa, [self.inter[1]])
        self.assertIsNone(controlla("rfc3161", tok, "sha384", imprint))          # the link's hash is the token's
        self.assertIsNone(controlla("rfc3161", tok, "sha512", bytes(64)))
        with self.assertRaises(tm.MarcaError) as e:
            tm.rinnova(self.c, self.link(_anno(2030), tsa=p384), self.radici, _anno(2031))
        self.assertEqual((e.exception.motivo, e.exception.dettaglio), ("rinnovo_non_valido", "bad_stamp: links[1]"))

    def test_name_table(self):
        r2048, r1024 = rsa.generate_private_key(65537, 2048).public_key(), rsa.generate_private_key(65537, 1024).public_key()
        p256, p384, p521 = (ec.generate_private_key(c()).public_key() for c in (ec.SECP256R1, ec.SECP384R1, ec.SECP521R1))
        rsa_oid = {"sha256": "1.2.840.113549.1.1.11", "sha384": "1.2.840.113549.1.1.12", "sha512": "1.2.840.113549.1.1.13"}
        ec_oid = {"sha256": "1.2.840.10045.4.3.2", "sha384": "1.2.840.10045.4.3.3", "sha512": "1.2.840.10045.4.3.4"}
        casi = [(rsa_oid[h], r2048, None, "RS" + h[3:]) for h in rsa_oid]
        casi += [("1.2.840.113549.1.1.1", r2048, h, "RS" + h[3:]) for h in rsa_oid]       # rsaEncryption: the hash given
        casi += [("1.2.840.113549.1.1.1", r2048, None, None), (rsa_oid["sha256"], r1024, None, None),
                 (rsa_oid["sha256"], p256, None, None), (ec_oid["sha256"], r2048, None, None), ("1.2.3", r2048, "sha256", None)]
        for h, curva, nome in (("sha256", p256, "ES256"), ("sha384", p384, "ES384"), ("sha512", p521, "ES512")):
            for altra in (p256, p384, p521):
                casi.append((ec_oid[h], altra, None, nome if altra is curva else None))
        for oid, pub, h, atteso in casi:
            with self.subTest(oid=oid, h=h, atteso=atteso):
                self.assertEqual(tm._nome_firma(oid, pub, h), atteso)

    def test_hash_of_256_bits_refused(self):
        with self.assertRaises(longterm.RenewalRefused):
            longterm.next_imprint(tm._rinnovo_di(self.c)[1], longterm.digest_of_bytes(self.dati), "sha256")
        imprint = longterm._imprint(longterm.digest_of_bytes(self.dati), longterm.DEFAULT, "sha384",
                                    [tm._foglia_0(self.c)[1].value[1][sx.H_CTT]], "x")
        with self.assertRaises(tm.MarcaError) as e:            # a token over SHA-256 is never a renewal
            tm.rinnova(self.c, self.link(_anno(2030), "sha256", imprint=imprint[:32]), self.radici, _anno(2031))
        self.assertEqual(e.exception.dettaglio, "hash: hash_name")
        with self.assertRaises(KeyError):
            tm._richiesta("sha256", bytes(32))
        tm.rinnova(self.c, self.link(_anno(2030)), self.radici, _anno(2031))
        doc = json.loads(self.documento())
        doc["links"][1]["hash"] = "sha256"
        self.scrivi_documento(json.dumps(doc).encode())
        self.assertEqual(self.motivo(adesso=_anno(2031)), ("rinnovo_non_valido", "hash: links[1].hash"))

    def test_token_over_another_imprint(self):
        for nome, imprint in (("the data again", hashlib.sha512(self.dati).digest()), ("zeros", bytes(64))):
            with self.subTest(nome):
                with self.assertRaises(tm.MarcaError) as e:
                    tm.rinnova(self.c, self.link(_anno(2030), imprint=imprint), self.radici, _anno(2031))
                self.assertEqual(e.exception.dettaglio, "bad_stamp: links[1]")
                self.assertFalse(os.path.lexists(os.path.join(self.c, tm.RINNOVO)))
        altra = T.token(T.tstinfo(tm.impronta(bytes(64), "sha512"), IAT), self.tsa, [self.inter[1]])   # another signature
        self.scrivi_documento(longterm.append_link(None, "sha512", "rfc3161", altra).encode())
        self.assertEqual(self.motivo(adesso=_anno(2031)), ("rinnovo_non_valido", "bad_stamp: links[0]"))

    def test_renewed_too_late_and_expired(self):
        with self.assertRaises(tm.MarcaError) as e:                # ES256 is disallowed after 2035
            tm.rinnova(self.c, self.link(_anno(2036, 1)), self.radici, _anno(2036, 2))
        self.assertEqual(e.exception.dettaglio, "renewed_too_late: links[0]")
        tm.rinnova(self.c, self.link(_anno(2035, 12)), self.radici, _anno(2035, 12))
        self.assertEqual(self.motivo(adesso=_anno(2035, 12))["renew_by"], 2035)
        self.assertEqual(self.motivo(adesso=_anno(2036, 1)), ("rinnovo_non_valido", "expired: links[1]"))
        self.assertEqual(self.motivo(adesso=_anno(2034))[0], "rinnovo_non_valido")          # a link in the future
        self.assertEqual(self.motivo(adesso=_anno(2034))[1], "future: links[1]")

    def test_closed_document(self):
        tm.rinnova(self.c, self.link(_anno(2030)), self.radici, _anno(2031))
        buono = json.loads(self.documento())
        self.assertIsInstance(self.motivo(adesso=_anno(2031)), dict)
        for nome, cambia, atteso in (
                ("key at the top", lambda d: d.update(altro=1), "unknown_key: document"),
                ("key in a link", lambda d: d["links"][1].update(altro=1), "unknown_key: links[1]"),
                ("key missing", lambda d: d.pop("registry"), "missing_key: document.registry"),
                ("format", lambda d: d.update(format="omega-renewal/2"), "format: document.format"),
                ("registry", lambda d: d.update(registry="omega-registry/0"), "registry: document.registry"),
                ("kind", lambda d: d["links"][1].update(kind="drand"), "kind: links[1].kind"),
                ("no links", lambda d: d.update(links=[]), "shape: document.links"),
                ("token not base64", lambda d: d["links"][1].update(token="!"), "token: links[1].token"),
                ("links swapped", lambda d: d["links"].reverse(), "bad_stamp: links[0]")):
            with self.subTest(nome):
                d = json.loads(json.dumps(buono))
                cambia(d)
                self.scrivi_documento(json.dumps(d).encode())
                self.assertEqual(self.motivo(adesso=_anno(2031)), ("rinnovo_non_valido", atteso))
        for nome, dati, atteso in (("not JSON", b"{", "json: document"), ("not UTF-8", b'{"\xff":1}', "json: document"),
                                   ("member twice", b'{"format":1,"format":2}', "json: document")):
            with self.subTest(nome):
                self.scrivi_documento(dati)
                self.assertEqual(self.motivo(adesso=_anno(2031)), ("rinnovo_non_valido", atteso))
        os.unlink(os.path.join(self.c, tm.RINNOVO))
        os.mkdir(os.path.join(self.c, tm.RINNOVO))                 # not a file: a refusal, never "no document"
        self.assertEqual(self.motivo(adesso=_anno(2031))[0], "rinnovo_non_valido")

    def test_folder_paths(self):
        documento = os.path.join(self.c, tm.RINNOVO)
        for nome, metti, atteso in (("a folder", lambda: os.mkdir(documento), "renewal.json: not a regular file"),
                                    ("not UTF-8", lambda: self.scrivi_documento(b"\xff"), "json: document"),
                                    ("not the format", lambda: self.scrivi_documento(b"{}"), "missing_key: document.format")):
            with self.subTest(nome):
                metti()
                for fai in (lambda: tm.richiesta_rinnovo(self.c),
                            lambda: tm.rinnova(self.c, self.link(_anno(2030), imprint=bytes(64)), self.radici, _anno(2031))):
                    with self.assertRaises(tm.MarcaError) as e:
                        fai()
                    self.assertEqual((e.exception.motivo, e.exception.dettaglio), ("rinnovo_non_valido", atteso))
                (os.rmdir if os.path.isdir(documento) else os.unlink)(documento)
        vero = os.replace
        with mock.patch.object(tm.os, "replace", side_effect=OSError("no")):    # nothing is left behind
            with self.assertRaises(OSError):
                tm.rinnova(self.c, self.link(_anno(2030)), self.radici, _anno(2031))
        self.assertEqual(sorted(n for n in os.listdir(self.c) if "renewal" in n), [])
        self.assertIs(os.replace, vero)

    def test_without_a_token_or_without_document(self):
        self.assertIsNone(self.motivo())                           # no document: as before, campi["rinnovo"] None
        c = self.esporta("senza")
        with self.assertRaises(tm.MarcaError) as e:
            tm.richiesta_rinnovo(c)
        self.assertEqual(e.exception.motivo, "marca_assente")
        with open(os.path.join(c, tm.RINNOVO), "wb") as f:
            f.write(b"{}")
        e = sv.verifica_cartella(c, **self.arg)                    # not stamped: the document is not ignored
        self.assertEqual((e.ok, e.motivo), (False, "rinnovo_non_valido"))

    def test_document_over_the_bound_of_verify(self):
        """NEMESIS 21/12: rinnova wrote a renewal.json that verify then refused (64 links of tokens near 64 KiB pass
        4 MiB: measured 4225842 bytes at link 55). The writer has the reader's bound; cbor.MAX_BYTES is shrunk here."""
        tm.rinnova(self.c, self.link(_anno(2030)), self.radici, _anno(2031))
        doc = self.documento()
        prossimo = self.link(_anno(2030, 7))
        with mock.patch.object(cbor, "MAX_BYTES", len(doc) + 100):
            with self.assertRaises(tm.MarcaError) as e:
                tm.rinnova(self.c, prossimo, self.radici, _anno(2031))
            self.assertEqual(e.exception.dettaglio, "renewal.json: larger than %d bytes" % (len(doc) + 100))
            self.assertEqual(self.documento(), doc)
            self.assertIsInstance(self.motivo(adesso=_anno(2031)), dict)        # what is there is still read
        with mock.patch.object(cbor, "MAX_BYTES", len(doc) - 1):                # the reader's bound, same words
            self.assertEqual(self.motivo(adesso=_anno(2031)),
                             ("rinnovo_non_valido", "renewal.json: larger than %d bytes" % (len(doc) - 1)))
        r = tm.rinnova(self.c, prossimo, self.radici, _anno(2031))           # positive: under the bound it is written
        self.assertEqual(r["links"], 3)

    def test_left_over_new_file_or_link(self):
        """NEMESIS 21/12: renewal.json.new already there (a renewal interrupted, or a link planted in the folder) is a
        refusal; nothing is written through it and renewal.json does not change."""
        tm.rinnova(self.c, self.link(_anno(2030)), self.radici, _anno(2031))
        doc, nuovo = self.documento(), os.path.join(self.c, tm.RINNOVO + ".new")
        bersaglio = self.p("target")
        with open(bersaglio, "wb") as f:
            f.write(b"untouched")
        casi = [("a file", lambda: shutil.copyfile(bersaglio, nuovo))]
        if hasattr(os, "symlink"):
            casi.append(("a link", lambda: os.symlink(bersaglio, nuovo)))
        for nome, metti in casi:
            with self.subTest(nome):
                try:
                    metti()
                except OSError as e:                     # Windows without the right to make links
                    self.skipTest("no symbolic link here: %s" % type(e).__name__)
                with self.assertRaises(tm.MarcaError) as e:
                    tm.rinnova(self.c, self.link(_anno(2030, 7)), self.radici, _anno(2031))
                self.assertIn("renewal.json.new exists", e.exception.dettaglio)
                self.assertEqual(self.documento(), doc)
                with open(bersaglio, "rb") as f:
                    self.assertEqual(f.read(), b"untouched")
                os.unlink(nuovo)

    def test_dangling_link_is_not_no_document(self):
        """A renewal.json that is a link to nothing is refused, never read as "no renewal" (lexists, not exists)."""
        try:
            os.symlink(self.p("nothing"), os.path.join(self.c, tm.RINNOVO))
        except (OSError, AttributeError) as e:
            self.skipTest("no symbolic link here: %s" % type(e).__name__)
        self.assertEqual(self.motivo()[0], "rinnovo_non_valido")
        with self.assertRaises(tm.MarcaError) as e:
            tm.richiesta_rinnovo(self.c)
        self.assertEqual(e.exception.motivo, "rinnovo_non_valido")

    def test_renewal_of_an_export_verified_without_anchors(self):
        """An export with no token and a renewal.json that would hold: without --tsa-ca it is refused with its reason,
        before any token is read."""
        c = self.esporta("senza")
        dati = cbor.dumps(self.firma0(c))
        tok = T.token(T.tstinfo(hashlib.sha512(dati).digest(), IAT), self.tsa, certi=[self.inter[1]])
        with open(os.path.join(c, tm.RINNOVO), "w") as f:
            f.write(longterm.append_link(None, "sha512", "rfc3161", tok))
        e = sv.verifica_cartella(c, **self.arg)
        self.assertEqual((e.ok, e.motivo, e.dettaglio),
                         (False, "rinnovo_non_valido", "renewal.json without a token verified with --tsa-ca"))

    def test_line_of_the_output(self):
        r = {"links": 3, "not_after": IAT, "last_stamp": _anno(2034), "renew_by": 2035, "deprecated": ["ES256", "RS256"]}
        self.assertEqual(tm.descrivi_rinnovo(r), "; renewal of 3 links holds: upper bound %s, last stamp %s, renew by "
                         "the end of 2035, deprecated now: ES256 RS256" % (_iso(IAT), _iso(_anno(2034))))
        r.update(renew_by=None, deprecated=[], last_stamp=253402300799)
        self.assertTrue(tm.descrivi_rinnovo(r).endswith("last stamp 9999-12-31T23:59:59Z, no end year in the registry"))
        self.assertEqual(tm.descrivi_rinnovo(None), "")

    def test_cli(self):
        pub = ["--alg", "-19", "--ts-pub", self.k[1].pub.hex(), "--politica-pub", self.k[2].pub.hex()]
        ca = self.p("ca.pem")
        with open(ca, "wb") as f:
            f.write(T.pem(self.ca[1]))
        lancia = TestCli.lancia
        rc, prima = lancia(self, "verify", self.c, *pub, "--tsa-ca", ca)
        self.assertEqual(rc, 0, prima)
        self.assertNotIn("renewal", prima)
        for h, oid in (("sha512", "sha512"), ("sha384", "sha384")):
            q = self.p("q_" + h)
            rc, out = lancia(self, "timestamp", "renew-request", self.c, q, "--hash", h)
            self.assertEqual(rc, 0, out)
            with open(q, "rb") as f:
                mi = tm._uno(f.read(), "request").figli()[1].figli()
            self.assertEqual(mi[0].grezzo, T.alg(T.SHA[oid]))
            self.assertEqual(mi[1].valore, longterm.next_imprint(tm._rinnovo_di(self.c)[1],
                                                                 longterm.digest_of_bytes(self.dati), h))
        self.assertEqual(lancia(self, "timestamp", "renew-request", self.c, self.p("q3"), "--hash", "sha256")[0], 2)
        rc, out = lancia(self, "timestamp", "renew-request", self.c, self.p("q4"))
        self.assertEqual(out, "request written: %s (sha512 imprint of the next link of the renewal)\n" % self.p("q4"))
        with open(self.p("q4"), "rb") as f, open(self.p("q_sha512"), "rb") as g:
            self.assertEqual(f.read(), g.read())                   # SHA-512 when --hash is not given
        risposta = self.p("r.tsr")
        with open(risposta, "wb") as f:
            f.write(T.risposta(self.link(IAT + 5)))
        rc, out = lancia(self, "timestamp", "renew-attach", self.c, risposta, "--tsa-ca", ca)
        self.assertEqual(rc, 0, out)
        self.assertIn("renewal of 2 links holds: upper bound %s, last stamp %s, renew by the end of 2035"
                      % (_iso(IAT + 1), _iso(IAT + 5)), out)
        rc, out = lancia(self, "verify", self.c, *pub, "--tsa-ca", ca)
        self.assertEqual(rc, 0, out)
        self.assertEqual(out, prima.rstrip("\n") + "; renewal of 2 links holds: upper bound %s, last stamp %s, "
                         "renew by the end of 2035\n" % (_iso(IAT + 1), _iso(IAT + 5)))
        doc = self.documento()
        rc, out = lancia(self, "timestamp", "renew-attach", self.c, risposta, "--tsa-ca", ca)   # its imprint is old now
        self.assertEqual((rc, "REFUSED rinnovo_non_valido bad_stamp: links[2]" in out), (1, True), out)
        self.assertEqual(self.documento(), doc)
        self.assertEqual(lancia(self, "timestamp", "renew-attach", self.c, risposta, "--tsa-ca", self.p("assente"))[0], 2)
        self.assertEqual(lancia(self, "timestamp", "renew-attach", self.c, risposta)[0], 2)          # --tsa-ca is required
        rc, out = lancia(self, "timestamp", "renew-attach", self.c, self.p("assente"), "--tsa-ca", ca)
        self.assertEqual((rc, out), (1, "REFUSED marca_fuori_forma assente: FileNotFoundError\n"))
        self.assertEqual(self.documento(), doc)
        self.scrivi_documento(b"{")
        rc, out = lancia(self, "verify", self.c, *pub, "--tsa-ca", ca)
        self.assertEqual((rc, "REFUSED rinnovo_non_valido json: document" in out), (1, True), out)


if __name__ == "__main__":
    unittest.main()
