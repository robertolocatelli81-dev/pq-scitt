"""0.5.0: the command lines are closed. In 0.4.0 an option given twice kept the last value, `--opt ""` and `--opt=--`
were read as no option or ended in a traceback, and a prefix (`--ts-p` for `--ts-pub`) stood for the option.

The parser each command makes is taken when it is asked to read, and every option of it is tried."""
import argparse
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from pq_scitt import kms
from pq_scitt.anchors import keytool
from pq_scitt.ledger import standalone, verify as ledger_verify
from pq_scitt.scitt import export, foreign, timestamp, verify as scitt_verify

COMMANDS = {"export": export._main, "verify": scitt_verify._main,
            "verify-statement": foreign._main, "timestamp": timestamp._main, "kms": kms.main,
            "verify-ledger": ledger_verify.main, "verify-ledger-standalone": standalone.main, "anchor": keytool.main}
# options with a value, with those of the subcommands: one added without this table is seen
OPTIONS = {"export": 18, "verify": 12, "verify-statement": 8, "timestamp": 6, "kms": 3, "verify-ledger": 10, "verify-ledger-standalone": 7,
           "anchor": 6}
EXAMPLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "examples", "ledger.jsonl")


def built(main):
    """the parser main() makes"""
    seen = []

    def stop(p, args=None, namespace=None):
        seen.append(p)
        raise SystemExit(0)
    with mock.patch.object(argparse.ArgumentParser, "parse_args", stop), contextlib.suppress(SystemExit):
        main([])
    return seen[0]


def options(parser):
    """(parser, option) of every option with a value, of the subcommands too; nothing is required any more"""
    for x in parser._actions + parser._mutually_exclusive_groups:
        x.required = False
    for act in parser._actions:
        if isinstance(act, argparse._SubParsersAction):
            for p in act.choices.values():
                yield from options(p)
        elif act.option_strings and act.nargs != 0:
            yield parser, act


def said(call, args):
    """(exit code, None without SystemExit; what was written)"""
    out = io.StringIO()
    with contextlib.redirect_stderr(out), contextlib.redirect_stdout(out):
        try:
            call(args)
            code = None
        except SystemExit as e:
            code = e.code
        except Exception as e:   # a traceback is not a usage error
            code = type(e).__name__
    return code, out.getvalue()


class ClosedCommandLine(unittest.TestCase):
    def test_every_option(self):
        for name, main in COMMANDS.items():
            counted = 0
            for parser, act in options(built(main)):
                counted += 1
                value, o = str(list(act.choices)[0] if act.choices else 1), act.option_strings[-1]
                read = parser.parse_known_args
                for empty in ([o, ""], [o + "="], [o, "  "], [o + "=--"], [o, value, o + "=--"]):
                    with self.subTest(parser.prog, args=empty):
                        code, text = said(read, empty)
                        self.assertEqual(code, 2, text)
                        self.assertIn(o, text.splitlines()[-1])
                for two in ([o, value, o, value], [o, value, o + "=" + value]):
                    with self.subTest(parser.prog, args=two):
                        code, text = said(read, two)
                        if not isinstance(act, argparse._AppendAction):
                            self.assertEqual(code, 2, text)
                        self.assertEqual("given twice" in text, not isinstance(act, argparse._AppendAction))
                for cut in range(3, len(o)):
                    if o[:cut] not in parser._option_string_actions:   # --sali is an option, and a prefix of another
                        with self.subTest(parser.prog, prefix=o[:cut]):
                            arg = o[:cut] + "=" + value
                            self.assertEqual(said(lambda x: self.assertEqual(read(x)[1], x), [arg]), (None, ""))
                self.assertEqual(said(read, [o, value]), (None, ""))      # control: once
            self.assertEqual(counted, OPTIONS[name], name)

    def test_the_commands(self):
        """through main(): each of these was an answer of the command, or a traceback, in 0.4.0"""
        tip = "0" * 64
        with tempfile.TemporaryDirectory() as d:
            for name, args, word in (
                    ("verify-ledger", [EXAMPLE, "--expect-tip", tip, "--expect-tip", tip], "--expect-tip: given twice"),
                    ("verify-ledger", [EXAMPLE, "--out", ""], "--out: needs a value"),
                    ("verify-ledger", [EXAMPLE, "--expect-count=--"], "--expect-count: "),
                    ("verify-ledger", [EXAMPLE, "--expect-count", "0"], "--expect-count: 1 or more"),
                    ("verify-ledger", [EXAMPLE, "--expect-count", "-3"], "--expect-count: 1 or more"),
                    ("verify-ledger", [EXAMPLE, "--quie"], "unrecognized arguments: --quie"),
                    ("verify-ledger-standalone", [EXAMPLE, "--out", ""], "--out: needs a value"),
                    ("verify-ledger-standalone", [EXAMPLE, "--tip=--"], "--tip: needs a value"),
                    ("verify", [d, "--alg=-19", "--ts-pub", "00", "--politica-pub", "00", "--revocata", ""],
                     "--revocata: needs a value"),
                    ("export", [EXAMPLE, os.path.join(d, "o"), "--nome", "n", "--payload", "riservato", "--versione",
                                "1", "--effimere", "--sali", ""], "--sali: needs a value"),
                    ("anchor", ["verify", EXAMPLE, "--embedded"], "required")):
                with self.subTest(name, args=args):
                    code, text = said(COMMANDS[name], args)
                    self.assertEqual(code, 2, text)
                    self.assertIn(word, text)
        with contextlib.redirect_stdout(io.StringIO()):       # control: the same ledger passes
            self.assertEqual(ledger_verify.main([EXAMPLE, "--expect-count", "1"]), 0)

    def test_what_is_asked_of_the_standalone_verifier(self):
        """0.4.0 read these four only beside a signed tip: without one, PASS for another ledger"""
        def ask(*args):
            code, text = said(lambda a: sys.stdout.write("exit %d" % standalone.main(a)), [EXAMPLE, *args])
            return code, text
        with open(EXAMPLE, encoding="utf-8") as f:
            first = json.loads(f.readline())["self_hash"]
        for args, word in ((["--expect-ledger-id", "0" * 64], "ledger_id_mismatch"),
                           (["--tip-not-before", "2026-01-01T00:00:00Z"], "tip_missing"),
                           (["--trusted-pubkey", "0" * 64], "tip_missing")):
            with self.subTest(args):
                code, text = ask(*args)
                self.assertIsNone(code)
                self.assertIn(word, text)
                self.assertTrue(text.endswith("exit 1"), text[-40:])
        for wrong in ("00", first.upper(), first + "0"):
            with self.subTest(wrong):
                self.assertEqual(ask("--expect-ledger-id", wrong)[0], 2)
                with self.assertRaises(ValueError):
                    standalone.verify_ledger(EXAMPLE, expect_ledger_id=wrong)
        self.assertTrue(ask("--expect-ledger-id", first)[1].endswith("exit 0"))       # controls
        self.assertTrue(ask()[1].endswith("exit 0"))
        for not_text in (7, first.encode(), [first]):                                 # in the function: never a TypeError
            with self.subTest(not_text), self.assertRaises(ValueError):
                standalone.verify_ledger(EXAMPLE, expect_ledger_id=not_text)
        self.assertEqual(ask("--tip=-x")[0], 2)                                       # an option taken as a value
        with tempfile.TemporaryDirectory() as d:
            empty, broken = os.path.join(d, "empty.jsonl"), os.path.join(d, "broken.jsonl")
            with open(empty, "w", encoding="utf-8"):
                pass
            with open(broken, "w", encoding="utf-8") as f:
                f.write("x\n" * 30)                                                   # more errors than the receipt keeps
            for ledger in (empty, broken):
                with self.subTest(os.path.basename(ledger)):
                    code, text = said(lambda a: sys.stdout.write("exit %d" % standalone.main(a)),
                                      [ledger, "--expect-ledger-id", first])
                    self.assertEqual((code, text[-6:]), (None, "exit 1"), text[-200:])
                    self.assertIn("ledger_id_mismatch", text)

    def test_the_bounds_of_what_is_refused(self):
        """review of ef79b61: the number of --expect-count in ASCII digits, 18 of them at most; a ledger named "" is
        left to the command (FAIL, exit 1), it is not an option without a value"""
        for count in ("+3", " 3", "3 ", "1_0", "\uff13", "9" * 19):
            with self.subTest(count):
                code, text = said(ledger_verify.main, [EXAMPLE, "--expect-count", count])
                self.assertEqual(code, 2, text)
                self.assertIn("--expect-count: 1 or more", text)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ledger_verify.main([EXAMPLE, "--expect-count", "9" * 18]), 1)
            for main in (ledger_verify.main, standalone.main):
                self.assertEqual(main([""]), 1)


if __name__ == "__main__":
    unittest.main()
