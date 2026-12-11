"""Interoperability: the exports of this package read by scitt-cose (action-state-group, Apache-2.0), an independent
library. The statement is taken apart with cbor2, the keys come from manifest.json: no reader of this package is used."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

try:
    import cbor2
    import scitt_cose
except ImportError:
    cbor2 = scitt_cose = None

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

RADICE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOMI = {-8: "EdDSA", -19: "Ed25519", -49: "ML-DSA-65"}


def _pem(alg, grezza):
    if alg == -49:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        chiave = mldsa.MLDSA65PublicKey.from_public_bytes(grezza)
    else:
        chiave = ed25519.Ed25519PublicKey.from_public_bytes(grezza)
    return chiave.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


def _un_bit(b, i=-1):
    b = bytearray(b)
    b[i] ^= 1
    return bytes(b)


@unittest.skipIf(scitt_cose is None, "no scitt-cose")
class TestScittCose(unittest.TestCase):
    def _esporta(self, d, alg, payload, versione):
        fuori = os.path.join(d, "%s%d_%d" % (payload, alg, versione))
        sali = ["--sali", fuori + ".sali"] if payload == "riservato" and versione == 2 else []
        r = subprocess.run([sys.executable, "-B", "-m", "pq_scitt", "export", "--nome", "example", "--payload", payload,
                            "--alg=%d" % alg, "--versione", str(versione), "--effimere", *sali,
                            os.path.join(RADICE, "examples", "ledger.jsonl"), fuori], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(fuori, "manifest.json"), encoding="utf-8") as f:
            m = json.load(f)
        file = []
        for n in sorted(x for x in os.listdir(fuori) if x.endswith(".cose")):
            with open(os.path.join(fuori, n), "rb") as f:
                file.append(f.read())
        return m, file

    def test_esportazioni(self):
        with tempfile.TemporaryDirectory() as d:
            for alg in NOMI:
                for payload in ("chiaro", "riservato"):
                    for versione in (1, 2):
                        with self.subTest(alg=alg, payload=payload, versione=versione):
                            self._una(*self._esporta(d, alg, payload, versione), alg)

    def _una(self, m, file, alg):
        chiavi = m["chiavi_pubbliche_da_confrontare_fuori_banda"]
        ts, politica = (_pem(alg, bytes.fromhex(chiavi[k][1])) for k in ("ts", "politica"))
        emittente = _pem(alg, bytes.fromhex(m["politica"]["ancore"][0]["pub"]))
        self.assertEqual(len(file), m["tree_size"])
        for i, dati in enumerate(file):
            chi, altro = (politica, emittente) if i == 0 else (emittente, politica)      # leaf 0 is the policy
            p = scitt_cose.parse_signed_statement(dati, public_key_pem=chi)
            self.assertEqual((p["signature_verified"], p["alg"], p["subject"]), (True, NOMI[alg], m["sub"]), p)
            self.assertIs(scitt_cose.parse_signed_statement(dati, public_key_pem=altro)["signature_verified"], False)

            protetto, _, corpo, firma = cbor2.loads(dati).value
            foglia = cbor2.dumps(cbor2.CBORTag(18, [protetto, {}, corpo, firma]))
            (ricevuta,) = scitt_cose.extract_receipts(dati)

            def verifica(ricevuta=ricevuta, foglia=foglia, chiave=ts, **k):
                return scitt_cose.verify_receipt(ricevuta, leaf_entry_hex=foglia.hex(), log_public_key_pem=chiave, **k)
            testa = scitt_cose.TreeHead(m["radice_sha256"], m["tree_size"])
            r = verifica(trusted_tree_head=testa)
            self.assertEqual((r.ok, r.leaf_index, r.tree_size, r.position_authenticated), (True, i, m["tree_size"], True), r)
            for storta in (verifica(chiave=emittente), verifica(foglia=foglia + b"\0"), verifica(_un_bit(ricevuta)),
                           verifica(trusted_tree_head=scitt_cose.TreeHead(testa.root_hex, testa.tree_size + 1))):
                self.assertIs(storta.ok, False)


if __name__ == "__main__":
    unittest.main()
