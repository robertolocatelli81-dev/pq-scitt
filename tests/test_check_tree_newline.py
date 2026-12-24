"""check_tree.py --update writes FILE_LIST.tsv with LF on every system. Until 0.1.2 it opened the file in text mode
without newline=, which on Windows writes CRLF. Windows' text mode is reproduced here on every system with the pure
Python io (_pyio) and os.linesep = CRLF, so the test fails on Linux too if newline= is dropped."""
import _pyio
import importlib.util
import os
import shutil
import tempfile
import unittest
from unittest import mock

CHECK_TREE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "check_tree.py")


def _check_tree():
    spec = importlib.util.spec_from_file_location("check_tree_under_test", CHECK_TREE)
    ct = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ct)
    return ct


@unittest.skipUnless(os.path.isfile(CHECK_TREE), "check_tree.py is not beside tests/ (not a checkout or an sdist)")
class UpdateWritesLf(unittest.TestCase):
    def test_update_writes_lf_under_windows_text_mode(self):
        ct = _check_tree()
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


@unittest.skipUnless(os.path.isfile(CHECK_TREE), "check_tree.py is not beside tests/ (not a checkout or an sdist)")
@unittest.skipUnless(shutil.which("git"), "no git on PATH")
class ProgramsByAbsolutePath(unittest.TestCase):
    """0.5.0: git and gitleaks were started by name: with a relative folder in PATH (on Windows always, for
    shutil.which) the program of the current folder was the one run."""

    def test_a_program_of_the_current_folder_is_never_run(self):
        ct, ran = _check_tree(), []
        run = ct.subprocess.run

        def record(argv, *a, **kw):
            ran.append(argv[0])
            return run(argv, *a, **kw)
        before = os.getcwd()
        self.addCleanup(os.chdir, before)
        with tempfile.TemporaryDirectory() as repo, tempfile.TemporaryDirectory() as d, \
                tempfile.TemporaryDirectory() as tools:
            git = shutil.which("git")   # before the chdir: on Windows a search by name looks in the current folder first
            self.assertTrue(os.path.isabs(git), git)
            run([git, "-C", repo, "init", "-q"], check=True)
            planted = "@echo off\r\necho x > planted_ran\r\n" if os.name == "nt" else "#!/bin/sh\n: > planted_ran\n"
            quiet = "@exit /b 0\r\n" if os.name == "nt" else "#!/bin/sh\nexit 0\n"   # a gitleaks that finds nothing
            for folder, n, text in ((d, "git", planted), (d, "gitleaks", planted), (tools, "gitleaks", quiet)):
                p = os.path.join(folder, n + (".bat" if os.name == "nt" else ""))
                with open(p, "w", encoding="utf-8", newline="") as f:
                    f.write(text)
                os.chmod(p, 0o755)
            os.chdir(d)
            with mock.patch.dict(os.environ, PATH=os.pathsep.join((".", tools, os.path.dirname(git)))), \
                    mock.patch.object(ct.subprocess, "run", record):
                # positive control: a search by name finds the planted one
                self.assertFalse(os.path.isabs(shutil.which("gitleaks")))
                defects = []
                self.assertEqual(ct.file_del_repo(repo), [])
                ct.gitleaks(repo, defects)   # git rev-parse, then the gitleaks of `tools`
            was_run = os.path.exists("planted_ran")
            os.chdir(before)
        self.assertFalse(was_run)
        self.assertEqual(defects, [])
        self.assertEqual([x for x in ran if not os.path.isabs(x)], [])
        self.assertEqual([os.path.splitext(os.path.basename(x))[0].lower() for x in ran], ["git", "git", "gitleaks"])

    def test_git_missing_is_said(self):
        ct = _check_tree()
        with mock.patch.object(ct, "_programma", return_value=None), self.assertRaises(SystemExit) as c:
            ct.file_del_repo(".")
        self.assertIn("git not found", str(c.exception))


if __name__ == "__main__":
    unittest.main()
