"""pq-scitt command line (pq_scitt/cli.py): dispatch, usage errors, version, and the installed entry points."""
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from importlib import metadata
from unittest import mock

import pq_scitt
from pq_scitt import cli, kms
from pq_scitt.anchors import keytool, slh_dsa
from pq_scitt.ledger import standalone
from pq_scitt.ledger import verify as ledger_verify
from pq_scitt.scitt import export, foreign, timestamp, verify


def _esegui(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _registro(d, n=3, altera=False):
    p, prev = os.path.join(d, "ledger.jsonl"), "0" * 64
    with open(p, "w", encoding="utf-8") as f:
        for i in range(n):
            e = {"idx": i, "ts": "2026-11-08T12:00:0%dZ" % i, "data": {"n": i}, "prev_hash": prev}
            e["self_hash"] = prev = hashlib.sha256(json.dumps(e, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            if altera and i == 1:
                e["data"] = {"n": 7}
            f.write(json.dumps(e) + "\n")
    return p



def _ingressi_speciali(test, d):
    """The non-regular inputs this system has, each as (name, factory of a fresh path). POSIX: a FIFO and /dev/zero;
    Windows (0.1.1): a named pipe (multiprocessing.connection, one new pipe per call: a pipe instance serves one
    client) and the NUL device; everywhere: a directory."""
    out = [("directory", lambda: d)]
    if hasattr(os, "mkfifo"):
        fifo = os.path.join(d, "fifo")
        os.mkfifo(fifo)
        out.append(("fifo", lambda: fifo))
    if os.path.exists("/dev/zero"):
        out.append(("/dev/zero", lambda: "/dev/zero"))
    if os.name == "nt":
        from multiprocessing.connection import Listener

        def tubo():
            ascolto = Listener(family="AF_PIPE")
            test.addCleanup(ascolto.close)
            return ascolto.address
        out.append(("named pipe", tubo))
        out.append(("NUL", lambda: "NUL"))
    return out

class TestSmistamento(unittest.TestCase):
    CASI = [("export", export, "_main"), ("verify", verify, "_main"), ("verify-ledger", ledger_verify, "main"),
            ("verify-ledger-standalone", standalone, "main"), ("kms", kms, "main"), ("anchor", keytool, "main"),
            ("timestamp", timestamp, "_main"), ("verify-statement", foreign, "_main")]

    def test_ogni_sottocomando_chiama_la_sua_funzione_con_il_resto(self):
        for nome, modulo, funzione in self.CASI:
            with self.subTest(nome), mock.patch.object(modulo, funzione, return_value=37) as f:
                self.assertEqual(cli.main([nome, "a", "--b", "c"]), 37)
                f.assert_called_once_with(["a", "--b", "c"])

    def test_elenco_chiuso(self):
        self.assertEqual(sorted(cli.COMANDI), sorted([c[0] for c in self.CASI] + ["anchor-selftest"]))

    def test_anchor_selftest(self):
        with mock.patch.object(slh_dsa, "self_test", return_value=True) as f:
            self.assertEqual(cli.main(["anchor-selftest"]), 0)
            f.assert_called_once_with()
        with mock.patch.object(slh_dsa, "self_test", return_value=False):
            self.assertEqual(cli.main(["anchor-selftest"]), 1)
        with mock.patch.object(slh_dsa, "self_test", return_value=True) as f:
            rc, out, err = _esegui(["anchor-selftest", "x"])
            self.assertEqual(rc, 2)
            self.assertIn("no arguments", err)
            f.assert_not_called()

    def test_argv_none_legge_sys_argv(self):
        with mock.patch.object(sys, "argv", ["pq-scitt", "verify-ledger", "x.jsonl"]), \
                mock.patch.object(ledger_verify, "main", return_value=5) as f:
            self.assertEqual(cli.main(), 5)
            f.assert_called_once_with(["x.jsonl"])


class TestUso(unittest.TestCase):
    def test_senza_argomenti(self):
        rc, out, err = _esegui([])
        self.assertEqual((rc, out), (2, ""))
        self.assertTrue(err.startswith("usage: pq-scitt {export,verify,"))

    def test_help(self):
        for a in ("--help", "-h"):
            rc, out, err = _esegui([a])
            self.assertEqual((rc, err), (0, ""))
            self.assertIn("verify-ledger-standalone", out)
            self.assertIn("unknown subcommand is an", out)

    def test_versione(self):
        rc, out, err = _esegui(["--version"])
        self.assertEqual((rc, out, err), (0, "pq-scitt %s\n" % pq_scitt.__version__, ""))
        self.assertEqual(metadata.version("pq-scitt"), pq_scitt.__version__)

    def test_sconosciuto(self):
        for argv in (["verifica"], ["--help", "x"], ["--version", "x"], ["-v"], [""], ["EXPORT"], ["Verify"], ["--export"],
                     ["-kms"], ["export-"], [" export"]):
            with self.subTest(argv):
                rc, out, err = _esegui(argv)
                self.assertEqual((rc, out), (2, ""))
                self.assertIn("unknown subcommand %r" % argv[0], err)


class TestDacapoAFondo(unittest.TestCase):
    def test_verify_ledger_e_standalone(self):
        with tempfile.TemporaryDirectory() as d:
            buono = _registro(d)
            for sub in ("verify-ledger", "verify-ledger-standalone"):
                with self.subTest(sub):
                    rc, out, _ = _esegui([sub, buono, "--quiet"])
                    self.assertEqual((rc, out.strip()), (0, "PASS"))
            os.unlink(buono)
            cattivo = _registro(d, altera=True)
            for sub in ("verify-ledger", "verify-ledger-standalone"):
                with self.subTest(sub):
                    rc, out, _ = _esegui([sub, cattivo, "--quiet"])
                    self.assertEqual((rc, out.strip()), (1, "FAIL"))

    def test_kms_senza_comando(self):
        rc, out, _ = _esegui(["kms"])
        self.assertEqual(rc, 2)
        self.assertIn("pq-scitt kms", out)

    def test_usage_nomina_il_sottocomando(self):
        """The usage of every argparse subcommand can be copied and rerun: it starts with "pq-scitt <subcommand>"."""
        for sub in ("export", "verify", "verify-ledger", "verify-ledger-standalone", "kms"):
            with self.subTest(sub):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as uscita:
                    cli.main([sub, "--help"])
                self.assertEqual(uscita.exception.code, 0)
                self.assertTrue(out.getvalue().startswith("usage: pq-scitt %s " % sub), out.getvalue()[:80])


class TestPuntiDiIngresso(unittest.TestCase):
    def _env(self):
        return {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}

    def test_script_installato(self):
        # the console script pip writes: pq-scitt on POSIX, pq-scitt.exe on Windows
        exe = os.path.join(sysconfig.get_path("scripts"), "pq-scitt" + (".exe" if os.name == "nt" else ""))
        self.assertTrue(os.path.isfile(exe), exe)
        r = subprocess.run([exe, "--version"], capture_output=True, text=True, env=self._env(), timeout=60)
        self.assertEqual((r.returncode, r.stdout), (0, "pq-scitt %s\n" % pq_scitt.__version__))
        r = subprocess.run([exe, "nessuno"], capture_output=True, text=True, env=self._env(), timeout=60)
        self.assertEqual(r.returncode, 2)

    def test_python_m(self):
        r = subprocess.run([sys.executable, "-B", "-m", "pq_scitt", "--version"], capture_output=True, text=True,
                           env=self._env(), timeout=60)
        self.assertEqual((r.returncode, r.stdout), (0, "pq-scitt %s\n" % pq_scitt.__version__))
        r = subprocess.run([sys.executable, "-B", "-m", "pq_scitt"], capture_output=True, text=True, env=self._env(),
                           timeout=60)
        self.assertEqual(r.returncode, 2)


class TestCacciaInputSpeciali(unittest.TestCase):
    """caccia 24/11/2026: a FIFO blocked every reader of a ledger, /dev/zero exhausted the memory, a directory or a
    non-UTF-8 name was a traceback. Each command must answer with a refusal, in bounded time and memory."""

    def _cli(self, *argv, env=None):
        try:
            import resource
        except ImportError:   # Windows: no address-space limit (and no /dev/zero to read)
            resource = None

        def limite():   # 1 GiB of address space: /dev/zero read whole fails fast instead of taking the machine
            try:
                resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
            except (ValueError, OSError):   # macOS may refuse to lower RLIMIT_AS: the fixed code does not need it
                pass
        e = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
        e.update(env or {})
        try:
            r = subprocess.run([sys.executable, "-B", "-m", "pq_scitt"] + list(argv), capture_output=True, timeout=30,
                               env=e, preexec_fn=limite if resource else None)
        except subprocess.TimeoutExpired:
            self.fail("%s blocked (30 s)" % (argv,))
        self.assertNotIn(b"Traceback", r.stderr, (argv, r.stderr[-300:]))
        return r

    def test_fifo_zero_cartella(self):
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        buono = _registro(d)
        for nome, nuovo in _ingressi_speciali(self, d):
            with self.subTest(nome):
                for sub in ("verify-ledger", "verify-ledger-standalone"):
                    r = self._cli(sub, nuovo())
                    self.assertEqual(r.returncode, 1)
                    self.assertIn(b'"verdict": "FAIL"', r.stdout)
                    self.assertIn(b"not a regular file", r.stdout, sub)   # the reason, not another FAIL
                r = self._cli("verify-ledger", buono, "--checkpoint", nuovo(), "--checkpoint-pubkey", "00" * 32)
                self.assertEqual(r.returncode, 1)
                self.assertIn(b"checkpoint unreadable", r.stdout)
                r = self._cli("export", nuovo(), os.path.join(d, "u"), "--nome", "x", "--payload", "chiaro",
                              "--effimere")
                self.assertEqual(r.returncode, 1)
                self.assertIn(b"REFUSED ledger not readable", r.stdout)
                r = self._cli("verify", d, "--alg", "-19", "--ts-pub", "00", "--politica-pub", "00",
                              "--registro", nuovo(), "--sali", buono)
                self.assertEqual(r.returncode, 1)
                self.assertIn(b"REFUSED impegno_non_valido", r.stdout)
                r = self._cli("kms", "pubkey", "--backend", "file:" + nuovo())
                self.assertEqual(r.returncode, 1)
                self.assertIn(b"REFUSED", r.stderr)
        r = self._cli("verify-ledger", buono)               # positive control: the same commands still read a ledger
        self.assertEqual(r.returncode, 0)

    def test_nome_non_utf8_nel_rifiuto(self):
        """A refusal that names a non-UTF-8 file or argument (surrogateescape) is written, not a UnicodeEncodeError."""
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        try:   # first leaf, not a regular file: named in the refusal; APFS/NTFS refuse a non-UTF-8 name
            os.mkdir(os.path.join(os.fsencode(d), b"ts_\xff.cose"))
            nome_cattivo = True
        except (OSError, ValueError, UnicodeError):
            nome_cattivo = False
        uscita = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")   # errors="strict", as in a UTF-8 locale
        with contextlib.redirect_stdout(uscita):
            rc1 = verify._main([d, "--alg", "-19", "--ts-pub", "00" * 32, "--politica-pub", "11" * 32])
            rc2 = export._main([_registro(d), os.path.join(d, "u"), "--nome", "x", "--payload", "chiaro",
                                "--versione", "1", "--chiave-issuer", "\udcff:x", "--chiave-ts", "file:a",
                                "--chiave-politica", "file:b"])
        uscita.flush()
        testo = uscita.buffer.getvalue().decode("utf-8")
        self.assertEqual((rc1, rc2), (1, 1))
        if nome_cattivo:
            self.assertIn("REFUSED forma_cose ts_\\udcff.cose: not a regular file", testo)
        self.assertIn("key scheme not allowed: \\udcff", testo)

    def test_ancora_hmac_e_out(self):
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        p = _registro(d)
        for argv in (["--expect-hmac", "é", "--hmac-key", "k"], ["--expect-hmac", "aa", "--hmac-key", "\udcff"],
                     ["--expect-hmac", "\udcff", "--hmac-key", "k"]):   # non-UTF-8 bytes as the expected HMAC
            rc, out, err = _esegui(["verify-ledger", p] + argv)
            self.assertEqual(rc, 1, argv)
            self.assertIn("tip HMAC does not match", out)
        rc, out, err = _esegui(["verify-ledger", p, "--out", d])         # --out is a directory
        self.assertEqual(rc, 1)
        self.assertIn("receipt not written to --out: IsADirectoryError", err)
        rc, out, err = _esegui(["verify-ledger", p, "--out", os.path.join(d, "r.json")])   # positive control
        self.assertEqual(rc, 0)
        with open(os.path.join(d, "r.json"), "rb") as f:
            scritto = f.read()
        self.assertNotIn(b"\r", scritto)                 # 0.1.1: LF on every system (Windows wrote CRLF)
        self.assertEqual(json.loads(scritto)["verdict"], "PASS")

class TestVersioneNelleRicevute(unittest.TestCase):
    def test_ricevute_nominano_la_versione_installata(self):
        """The `verifier` field of the verify-ledger and verify-ledger-standalone receipts names the version: it must be
        the installed one (0.1.1: the literal was 0.1.0 in both)."""
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        p = _registro(d)
        for sub in ("verify-ledger", "verify-ledger-standalone"):
            rc, out, err = _esegui([sub, p])
            self.assertEqual(rc, 0, (sub, err))
            self.assertIn(" %s (" % pq_scitt.__version__, json.loads(out)["verifier"], sub)

    def test_anche_le_ricevute_dei_registri_senza_idx(self):
        """0.2.1: verify-ledger has two more receipts, for ledgers without `idx` (generic recompute, linkage); their
        literal was not read by any test."""
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        for modo, esito in (("full_recompute_generic", "PASS"), ("linkage", "LINKED")):
            p, prev = os.path.join(d, modo + ".jsonl"), "0" * 64
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                for i in range(3):
                    e = {"v": i, "prev_hash": prev}
                    testo = json.dumps(e, sort_keys=True, separators=(",", ":")) + ("" if esito == "PASS" else "x")
                    e["hash"] = prev = hashlib.sha256(testo.encode()).hexdigest()
                    f.write(json.dumps(e) + "\n")
            rc, out, err = _esegui(["verify-ledger", p])
            r = json.loads(out)
            self.assertEqual((r["verdict"], r["mode"]), (esito, modo), (rc, err))
            self.assertIn(" %s (" % pq_scitt.__version__, r["verifier"], modo)


class TestCopiaDelNucleo(unittest.TestCase):
    """0.2.1: the installed copy of the common core is the one its manifest names, and NOTICE and FILE_LIST.tsv name
    the same version, commit and files (they named 0.1.0 after the copy was 0.2.0). Whether the manifest is the one
    of the core is the check of the core's own `nucleo_sync.py check`."""

    def setUp(self):
        import pq_scitt._nucleo as nucleo
        self.nucleo = nucleo
        self.cartella = os.path.dirname(nucleo.__file__)
        with open(os.path.join(self.cartella, "NUCLEO_MANIFEST.json"), encoding="utf-8") as f:
            self.manifest = json.load(f)

    def test_i_file_installati_sono_quelli_del_manifest(self):
        presenti = {n for n in os.listdir(self.cartella) if n not in ("__pycache__", "NUCLEO_MANIFEST.json")}
        self.assertEqual(presenti, set(self.manifest["files"]))
        for nome, atteso in self.manifest["files"].items():
            with open(os.path.join(self.cartella, nome), "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), atteso, nome)
        self.assertEqual(self.nucleo.__version__, self.manifest["nucleo_version"])

    def test_notice_e_file_list_nominano_la_stessa_copia(self):
        radice = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(radice, "NOTICE"), encoding="utf-8") as f:
            notice = " ".join(f.read().split())
        self.assertIn("omega-nucleo-comune v%s (" % self.manifest["nucleo_version"], notice)
        self.assertIn("commit %s," % self.manifest["nucleo_commit"][:7], notice)
        with open(os.path.join(radice, "FILE_LIST.tsv"), encoding="utf-8") as f:
            righe = [r.split("\t") for r in f.read().splitlines() if r.startswith("src/pq_scitt/_nucleo/")]
        copie = {r[0].rsplit("/", 1)[1]: (r[1], r[3]) for r in righe if r[2] == "copy"}
        self.assertEqual(copie, {n: (h, h) for n, h in self.manifest["files"].items()})


if __name__ == "__main__":
    unittest.main()
