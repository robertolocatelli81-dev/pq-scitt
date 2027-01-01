"""0.7.1: a private key given on the command line by mistake is refused, exit 2, before anything is read or written, and is not repeated.
Every command, option and place is taken from the parsers themselves. The keys are invented here: hashes of a word.

Positive control: on 0.7.0 these tests fail (the keys come out); CHANGELOG 0.7.1 counts where."""
import argparse
import base64
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from pq_scitt import cli
from pq_scitt.ledger import standalone
from test_command_line import COMMANDS, EXAMPLE, built, said

HEX = hashlib.sha256(b"an invented key").hexdigest()
B64 = base64.b64encode(hashlib.sha384(b"an invented key").digest()).decode()
KEYS = {"hex": HEX, "0x": "0x" + HEX, "base64": B64[:43] + "=", "groups": " ".join(HEX[i:i + 8] for i in range(0, 64, 8)),
        "pem": "\n".join(["-----BEGIN " + "PRIVATE KEY-----", B64, "-----END " + "PRIVATE KEY-----"]),
        "bytes": json.dumps(list(hashlib.sha512(b"an invented key").digest()))}
# the other options with a value, and the places: a key there is refused. A new one is written here or in standalone.PUBLIC.
OTHER = set("""--algo --alg --checkpoint --consistenza --entry --estendi --expect-count --formato --hash --hmac-key-env --hmac-key-file
    --issuer-keys --keydir --out --param --payload --receipt --registro --sali --sali-precedenti --tip --tip-not-before --ts-keys --tsa-ca
    --twin --twin-alg --validita-issuer --validita-politica --validita-ts --versione""".split())
PLACES = {"ledger_path", "registro", "uscita", "cartella", "richiesta", "risposta", "statement", "ledger"}
SAID = "an argument has the form of a private key"


def parsers(p, command=()):
    """(the words of the command, its parser): of the subcommands when there are"""
    subs = [a for a in p._actions if isinstance(a, argparse._SubParsersAction)]
    if not subs:
        yield command, p
    for name, q in subs[0].choices.items() if subs else ():
        yield from parsers(q, command + (name,))


def grammar():
    for name, main in COMMANDS.items():
        for command, p in parsers(built(main), (name,)):
            values = {a.option_strings[-1]: a for a in p._actions if a.option_strings and a.nargs != 0}
            flags = [a.option_strings[-1] for a in p._actions if a.option_strings and a.nargs == 0 and a.option_strings[-1] != "--help"]
            yield list(command), [a.dest for a in p._actions if not a.option_strings], values, flags


class KeyArgument(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(t.name)
        with open("x.json", "w", encoding="utf-8") as f:
            f.write("{}\n")

    def not_repeated(self, text, name):
        flat, k = "".join(text.replace("\\n", "").split()), "".join((B64 if name == "pem" else KEYS[name]).strip("[]").split())
        self.assertEqual([k[i:i + 20] for i in range(len(k) - 19) if k[i:i + 20] in flat], [])

    def refused(self, args, name):
        with self.subTest(args=[a[:16] for a in args], key=name):
            code, text = said(lambda a: self.assertEqual(cli.main(a), 2), args)
            self.assertIn(code, (None, 2), text)
            self.assertIn(SAID, text)
            self.not_repeated(text, name)
            self.assertEqual(os.listdir("."), ["x.json"])

    def test_every_argument_is_sorted(self):
        lists = (standalone.PUBLIC, standalone.SECRET, standalone.KEY_URI, OTHER)
        seen = set()
        for command, places, values, _flags in grammar():
            with self.subTest(command=command):
                self.assertLessEqual(set(places), PLACES)
                for o in values:
                    self.assertEqual(sum(o in x for x in lists), 1, o)
                seen |= set(values)
        self.assertEqual(seen, set().union(*lists))      # and none that is gone

    def test_a_public_option_ahead_of_the_subcommand(self):
        """argparse takes its value for the subcommand, and would repeat it"""
        for args in (["timestamp", "--ts-pub", HEX], ["kms", "--pub", HEX, "x.json"]):
            self.refused(args, "hex")

    def test_a_key_in_every_place(self):
        for command, places, values, flags in grammar():
            for name, k in KEYS.items():
                for at in range(len(places) + 1):
                    for v in (k, "x.json " + k, "name=" + k):
                        self.refused(command + ["x.json"] * at + [v] + ["x.json"] * (len(places) - at - 1), name)
                    if name in ("pem", "groups", "bytes"):
                        self.refused(command + ["x.json"] * at + k.split(), name)       # $(cat key) without its quotes
                for o in values:
                    if o in standalone.SECRET or o in standalone.PUBLIC and name != "pem":
                        continue
                    for v in (k, "file:" + k) if o in standalone.KEY_URI else (k,):
                        self.refused(command + [o, v] + ["x.json"] * len(places), name)
                        self.refused(command + [o + "=" + v] + ["x.json"] * len(places), name)
                for o in flags + ["--hmac-kye"]:
                    self.refused(command + ["x.json"] * len(places) + [o, k], name)
                    self.refused(command + ["x.json"] * len(places) + [o + "=" + k], name)
        for name, k in KEYS.items():
            for args in ([k], [k, "x.json"], ["--version", k], ["kms", k], ["anchor", k, "x.json"], ["timestamp", k]):
                self.refused(args, name)

    def test_public_values_are_taken_and_no_error_repeats_them(self):
        for command, places, values, _flags in grammar():
            for o in set(values) & standalone.PUBLIC:
                for name in ("hex", "base64"):
                    for more in ([], [o, KEYS[name]], ["--no-such"], ["--out"]):
                        args = command + ["x.json"] * len(places) + [o, KEYS[name]] + more
                        with self.subTest(args=args):
                            text = said(cli.main, args)[1]
                            self.not_repeated(text, name)
                            if not more:
                                self.assertNotIn(SAID, text)

    def test_the_hmac_key_given_on_purpose(self):
        """every form works as in 0.7.0, a PEM too, and only the warning is said"""
        with open(EXAMPLE, encoding="utf-8") as f:
            rows = f.read().splitlines()
        said_ = "%d:%s" % (len(rows), json.loads(rows[-1])["self_hash"])
        for name, k in dict(KEYS, short="pw").items():
            want = hmac.new(k.encode(), said_.encode(), hashlib.sha256).hexdigest()
            for given in (["--hmac-key", k], ["--hmac-key=" + k]):
                with self.subTest(name, given=len(given)):
                    codes = []
                    _code, text = said(lambda a: codes.append(cli.main(a)), ["verify-ledger", EXAMPLE, "--expect-hmac", want] + given)
                    self.assertEqual(codes, [0], text)
                    self.assertIn("--hmac-key is deprecated", text)
                    self.assertNotIn(k, text.replace("=", "") if name == "short" else text)

    def test_what_is_not_known_is_named_without_its_value(self):
        for args, word in ((["--hmac-kye", "pass-word1"], "unrecognized arguments: --hmac-kye\n"), (["--hmac-kye=pass-word1"], "unrecognized arguments: --hmac-kye\n"),
                           (["pass-word1"], "unrecognized arguments: 1, not repeated here\n"), (["--quie"], "unrecognized arguments: --quie\n")):
            for command in ("verify-ledger", "verify-ledger-standalone"):
                with self.subTest(command, args=args):
                    code, text = said(cli.main, [command, EXAMPLE] + args)
                    self.assertEqual(code, 2)
                    self.assertTrue(text.endswith(word), text)
                    self.assertNotIn("pass-word1", text)

    def test_the_hmac_key_where_it_is_not_taken(self):
        """a short one, whose form says nothing: ahead of the subcommand, with one dash, without the space"""
        for args, word in ((["--hmac-key=pass-word1", "verify-ledger", EXAMPLE], "unknown subcommand '--hmac-key'"), (["--hmac-kye=pass-word1"], "'--hmac-kye'"),
                           (["verify-ledger", EXAMPLE, "--hmac-keypass-word1"], "unrecognized arguments: --hmac-key...\n"),
                           (["verify-ledger", EXAMPLE, "-hmac-key=pass-word1"], "usage: ")):      # -h: an error up to Python 3.12, then the help, exit 0
            with self.subTest(args=args):
                codes = []
                code, text = said(lambda a: codes.append(cli.main(a)), args)
                self.assertIn((codes or [code])[0], (2,) if args[-1][:2] != "-h" else (0, None, 2), text)
                self.assertIn(word, text)
                self.assertNotIn("word1", text)

    def test_a_name_with_the_form_of_a_key_is_said(self):
        """a name is published in the export and may be a digest: taken as before, with a warning that does not repeat it"""
        did = "did:x509:0:sha256:" + KEYS["base64"][:43] + "::eku:1.3.6.1.4.1.311.10.3.13"
        for option, value, warned in (("--nome", HEX, True), ("--iss", HEX, True), ("--iss-ts", "0x" + HEX, True), ("--iss", did, False), ("--nome", "demo", False)):
            with self.subTest(option, value=value[:12]), tempfile.TemporaryDirectory() as d:
                codes = []
                args = ["export", EXAMPLE, os.path.join(d, "out"), "--payload", "chiaro", "--effimere", option, value] + ["--nome", "demo"] * (option != "--nome")
                _code, text = said(lambda a: codes.append(cli.main(a)), args)
                self.assertEqual(codes, [0], text)
                self.assertEqual("WARNING the value of %s has" % option in text, warned, text)
                self.not_repeated(text, "hex")

    def test_a_copy_takes_no_import_from_the_folders_above_it(self):
        """a copy in /tmp/a/b took pq_scitt, and then every later import, from /tmp: a folder of anybody"""
        os.makedirs("a/b")
        os.makedirs("a/_nucleo")
        os.makedirs("pq_scitt/_nucleo")
        os.makedirs("c/pq_scitt/ledger")      # the names of a clone, and nothing beside it
        for name in ("pq_scitt/__init__.py", "pq_scitt/_nucleo/__init__.py", "pq_scitt/_nucleo/arguments.py", "a/_nucleo/arguments.py"):
            with open(name, "w", encoding="utf-8") as f:
                f.write("print('PLANTED')\n")
        for copy in ("a/b/alone.py", "c/pq_scitt/ledger/alone.py"):
            shutil.copy(standalone.__file__, copy)
            p = subprocess.run([sys.executable, "-I", "-S", copy, EXAMPLE, "--quiet"], capture_output=True, text=True, timeout=60)
            self.assertEqual((p.returncode, p.stdout), (0, "PASS\n"), p.stderr)
        code = "import runpy, sys; before = list(sys.path); runpy.run_path(%r); assert sys.path == before, sys.path" % standalone.__file__
        p = subprocess.run([sys.executable, "-I", "-S", "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_a_copy_of_the_standalone_verifier_alone(self):
        """in a clone, run by its path, it refuses a key; alone in a folder it verifies as before and says that it does not look for one"""
        shutil.copy(standalone.__file__, "alone.py")
        for path, code, word in ((standalone.__file__, 2, SAID), ("alone.py", 1, "by mistake is not recognised")):
            for args, want in (([EXAMPLE, "--quiet"], 0), ([HEX], code)):
                with self.subTest(path, args=args):
                    p = subprocess.run([sys.executable, "-I", "-S", path] + args, capture_output=True, text=True, timeout=60)
                    self.assertEqual(p.returncode, want, p.stderr)
                    self.assertEqual(word in p.stderr, want == 2 or path == "alone.py", p.stderr)

    def test_the_keys_of_a_service_and_names_that_are_there(self):
        """the URI of a service is read by kms.py as before; a file that is there is opened, whatever its name"""
        os.mkdir("Keys-Of-The-Organisation-And-Of-Its-Department")
        there = os.path.join("Keys-Of-The-Organisation-And-Of-Its-Department", "issuer")
        with open(there, "w", encoding="utf-8") as f:
            f.write("not a key")
        for uri in ("file:" + os.path.abspath(there), "vault:url=https://192.0.2.1;key=" + KEYS["base64"][:43],
                    *(s + "=" + KEYS["base64"][:43] for s in ("pkcs11:key", "awskms:region", "awskms-http:key_id", "nethsm:key"))):      # a part is missing: nothing is called
            with self.subTest(uri):
                _code, text = said(lambda a: self.assertEqual(cli.main(a), 1), ["kms", "pubkey", "--backend", uri])
                self.assertIn("REFUSED", text)
                self.not_repeated(text, "base64")


if __name__ == "__main__":
    unittest.main()
