"""check_tree.py --update writes FILE_LIST.tsv with LF on every system. Until 0.1.2 it opened the file in text mode
without newline=, which on Windows writes CRLF. Windows' text mode is reproduced here on every system with the pure
Python io (_pyio) and os.linesep = CRLF, so the test fails on Linux too if newline= is dropped."""
import _pyio
import importlib.util
import os
import tempfile
import unittest
from unittest import mock

CHECK_TREE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "check_tree.py")


@unittest.skipUnless(os.path.isfile(CHECK_TREE), "check_tree.py is not beside tests/ (not a checkout or an sdist)")
class UpdateWritesLf(unittest.TestCase):
    def test_update_writes_lf_under_windows_text_mode(self):
        spec = importlib.util.spec_from_file_location("check_tree_under_test", CHECK_TREE)
        ct = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ct)
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, ct.ELENCO), "wb") as f:
                f.write(b"# path\tsha256\tkind\torigin\n# second line\n")
            with open(os.path.join(d, "a.txt"), "wb") as f:
                f.write(b"x\n")
            with mock.patch.object(os, "linesep", "\r\n"), mock.patch.object(ct, "open", _pyio.open, create=True), \
                    mock.patch.object(ct, "file_del_repo", lambda radice: ["a.txt"]), mock.patch("builtins.print"):
                # positive control of the reproduction itself: this text mode does write CRLF without newline=
                with _pyio.open(os.path.join(d, "control"), "w", encoding="utf-8") as f:
                    f.write("a\n")
                ct.aggiorna(d)
            with open(os.path.join(d, "control"), "rb") as f:
                self.assertEqual(f.read(), b"a\r\n")
            with open(os.path.join(d, ct.ELENCO), "rb") as f:
                written = f.read()
        self.assertEqual(written.count(b"\n"), 3)
        self.assertNotIn(b"\r", written)
        self.assertIn(b"a.txt\t", written)


if __name__ == "__main__":
    unittest.main()
