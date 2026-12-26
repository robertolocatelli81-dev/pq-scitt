#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pq-scitt · tests/test_anchor_keytool.py
======================================
`pq-scitt anchor gen | verify | backfill` (pq_scitt/anchors/keytool.py, 2026-12-06).

The rotated ledger below is built here in the layout of OMEGA's PersistentLedger (`LEDGER.manifest.json`, segments
compressed with gzip, `sha3` = SHA3-256 of the compressed bytes, sidecar `<segment>.slhdsa-anchor.json`).
Needs slh-dsa (sha2_128f, the fastest set, is used); without it the tests that sign are skipped with the reason.

Official run: cd tests && python -m unittest test_anchor_keytool
"""

import contextlib
import gzip
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

from pq_scitt.anchors import keytool, slh_dsa

HAVE_SLH = slh_dsa._slhdsa_available()
NEED_SLH = unittest.skipUnless(HAVE_SLH, "slh-dsa not installed")
PARAM = "sha2_128f"


def rj(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def wj(path, obj):
    with open(path, "w", encoding="utf-8", newline="") as f:
        json.dump(obj, f)


def rb(path):
    with open(path, "rb") as f:
        return f.read()


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = keytool.main(list(argv))
        except SystemExit as e:   # argparse
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def rotated_ledger(folder, n_segments=2):
    """A ledger with n rotated segments and their manifest, as OMEGA's PersistentLedger writes them (no anchors)."""
    ledger = os.path.join(folder, "audit.jsonl")
    with open(ledger, "w", encoding="utf-8") as f:
        f.write("")
    segs = []
    for k in range(n_segments):
        name = "audit.jsonl.20261206_0800%02d.%06d.jsonl.gz" % (k, k + 1)
        raw = gzip.compress(("".join('{"idx":%d}\n' % i for i in range(3 * k, 3 * k + 3))).encode(), mtime=0)
        with open(os.path.join(folder, name), "wb") as f:
            f.write(raw)
        segs.append({"file": name, "entries": 3, "first_idx": 3 * k, "last_idx": 3 * k + 2, "last_hash": "0" * 64,
                     "sha3": hashlib.sha3_256(raw).hexdigest(), "rotated_at": "2026-12-06T08:00:00Z"})
    with open(ledger + ".manifest.json", "w", encoding="utf-8") as f:
        json.dump({"segments": segs, "total_count": 3 * n_segments, "last_hash": "0" * 64}, f)
    return ledger


class _Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="pqscitt-keytool-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.keys = os.path.join(self.d, "keys")

    def manifest(self, ledger):
        with open(ledger + ".manifest.json", encoding="utf-8") as f:
            return json.load(f)


class TestGen(_Base):
    @NEED_SLH
    def test_gen_private_secret_public_pub(self):
        rc, out, err = run("gen", "--keydir", self.keys, "--param", PARAM, "--backend", "slhdsa")
        self.assertEqual(rc, 0, err)
        r = json.loads(out)
        sec, pub = os.path.join(self.keys, keytool.SEC_NAME), os.path.join(self.keys, keytool.PUB_NAME)
        self.assertEqual((r["secret"], r["public"]), (sec, pub))
        self.assertEqual(keytool.load_pub(self.keys), r["pub_hex"])
        self.assertEqual(keytool.load_key(self.keys).pub_bytes().hex(), r["pub_hex"])
        self.assertNotIn("keypair_digest_hex", json.dumps(rj(pub)))
        if os.name == "nt":   # the equivalent of 0600 / 0700: one entry, this user, nothing inherited
            for p in (sec, self.keys):
                icacls = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "icacls.exe")
                acl = subprocess.run([icacls, p], capture_output=True, text=True).stdout
                self.assertNotIn("(I)", acl, acl)
                self.assertEqual(acl.count(":("), 1, acl)
        else:
            self.assertEqual(stat.S_IMODE(os.stat(sec).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(self.keys).st_mode), 0o700)
        self.assertEqual([x for x in os.listdir(self.keys) if x.endswith(".tmp")], [])

    @NEED_SLH
    def test_existing_secret_is_not_replaced_without_force(self):
        self.assertEqual(run("gen", "--keydir", self.keys, "--param", PARAM, "--backend", "slhdsa")[0], 0)
        first = keytool.load_pub(self.keys)
        rc, _, err = run("gen", "--keydir", self.keys, "--param", PARAM, "--backend", "slhdsa")
        self.assertEqual(rc, 2)
        self.assertIn("already", err)
        self.assertEqual(keytool.load_pub(self.keys), first)
        self.assertEqual(run("gen", "--keydir", self.keys, "--param", PARAM, "--backend", "slhdsa", "--force")[0], 0)
        self.assertNotEqual(keytool.load_pub(self.keys), first)

    @NEED_SLH
    @unittest.skipIf(os.name == "nt", "symbolic links need a privilege on Windows")
    def test_a_link_at_the_secret_is_replaced_never_written_through(self):
        os.makedirs(self.keys, 0o700)
        target = os.path.join(self.d, "elsewhere")
        with open(target, "w", encoding="utf-8") as f:
            f.write("untouched")
        os.symlink(target, os.path.join(self.keys, keytool.SEC_NAME))
        self.assertEqual(run("gen", "--keydir", self.keys, "--param", PARAM, "--backend", "slhdsa", "--force")[0], 0)
        with open(target, encoding="utf-8") as f:
            self.assertEqual(f.read(), "untouched")
        self.assertFalse(os.path.islink(os.path.join(self.keys, keytool.SEC_NAME)))

    @NEED_SLH
    @unittest.skipIf(os.name == "nt", "POSIX modes; the Windows access list is checked in test_gen_private_secret_public_pub")
    def test_a_secret_readable_by_others_is_refused(self):
        self.assertEqual(run("gen", "--keydir", self.keys, "--param", PARAM, "--backend", "slhdsa")[0], 0)
        os.chmod(os.path.join(self.keys, keytool.SEC_NAME), 0o644)
        with self.assertRaises(keytool.Refused) as cm:
            keytool.load_key(self.keys)
        self.assertIn("not private", str(cm.exception))

    def test_unknown_parameter_and_backend_are_refused(self):
        self.assertEqual(run("gen", "--keydir", self.keys, "--param", "sha2_999f")[0], 2)
        self.assertEqual(run("gen", "--keydir", self.keys, "--backend", "other")[0], 2)
        self.assertEqual(run("gen")[0], 2)   # --keydir is required: no default folder


@NEED_SLH
class TestBackfillVerify(_Base):
    def setUp(self):
        super().setUp()
        self.assertEqual(run("gen", "--keydir", self.keys, "--param", PARAM, "--backend", "slhdsa")[0], 0)
        self.ledger = rotated_ledger(self.d)

    def test_backfill_then_verify_pinned(self):
        before = rb(self.ledger)
        rc, out, err = run("backfill", self.ledger, "--keydir", self.keys)
        self.assertEqual(rc, 0, err + out)
        self.assertEqual(json.loads(out)["anchors_added"], 2)
        self.assertEqual(rb(self.ledger), before)   # the chain is not touched
        for args in (("--keydir", self.keys), ("--pub", keytool.load_pub(self.keys)), ("--embedded-pub",)):
            rc, out, _ = run("verify", self.ledger, *args)
            self.assertEqual(rc, 0, out)
            self.assertEqual((json.loads(out)["valid"], json.loads(out)["segments"]), (2, 2))
        rc, out, _ = run("backfill", self.ledger, "--keydir", self.keys)   # again: nothing to add, still valid
        self.assertEqual((rc, json.loads(out)["anchors_added"]), (0, 0))

    @unittest.skipUnless(slh_dsa._oqs_available(PARAM), "needs liboqs-python with SLH_DSA_PURE_SHA2_128F")
    def test_the_same_with_a_key_of_liboqs(self):
        """backfill signs with liboqs; verify answers the same through liboqs and through slh-dsa"""
        self.assertEqual(run("gen", "--keydir", self.keys, "--param", PARAM, "--backend", "oqs", "--force")[0], 0)
        rc, out, err = run("backfill", self.ledger, "--keydir", self.keys)
        self.assertEqual((rc, json.loads(out)["anchors_added"]), (0, 2), err)
        for oqs in (True, False):
            with unittest.mock.patch.object(slh_dsa, "_oqs_available", return_value=oqs):
                rc, out, _ = run("verify", self.ledger, "--keydir", self.keys)
                self.assertEqual((rc, json.loads(out)["valid"]), (0, 2), out)
        with open(os.path.join(self.d, self.manifest(self.ledger)["segments"][0]["file"]), "ab") as f:
            f.write(b"\0")
        self.assertEqual(run("verify", self.ledger, "--keydir", self.keys)[0], 1)

    def test_verify_without_pin_is_a_usage_error(self):
        self.assertEqual(run("verify", self.ledger)[0], 2)
        self.assertEqual(run("verify", self.ledger, "--pub", "ABC")[0], 2)

    def test_what_verify_must_refuse(self):   # positive controls: each one a FAIL, exit 1
        run("backfill", self.ledger, "--keydir", self.keys)
        man = self.manifest(self.ledger)
        seg0 = os.path.join(self.d, man["segments"][0]["file"])
        anchor0 = os.path.join(self.d, man["segments"][0]["slhdsa_anchor"])
        pristine = {p: rb(p) for p in (seg0, anchor0, self.ledger + ".manifest.json")}

        def restore():
            for p, b in pristine.items():
                with open(p, "wb") as f:
                    f.write(b)

        def changed_segment():
            with open(seg0, "ab") as f:
                f.write(b"\0")

        def changed_segment_and_manifest():   # the manifest's sha3 follows the bytes: the anchor's root does not
            changed_segment()
            m = self.manifest(self.ledger)
            m["segments"][0]["sha3"] = hashlib.sha3_256(rb(seg0)).hexdigest()
            with open(self.ledger + ".manifest.json", "w", encoding="utf-8") as f:
                json.dump(m, f)

        def other_root():
            a = rj(anchor0)
            a["root"] = "a" * 64
            wj(anchor0, a)

        def unknown_member():
            a = rj(anchor0)
            a["x"] = 1
            wj(anchor0, a)

        def no_anchor():
            m = self.manifest(self.ledger)
            del m["segments"][0]["slhdsa_anchor"]
            wj(self.ledger + ".manifest.json", m)

        def anchor_outside():
            m = self.manifest(self.ledger)
            m["segments"][0]["slhdsa_anchor"] = "../" + os.path.basename(anchor0)
            wj(self.ledger + ".manifest.json", m)

        for mutate in (changed_segment, changed_segment_and_manifest, other_root, unknown_member, no_anchor,
                       anchor_outside):
            with self.subTest(mutate.__name__):
                mutate()
                rc, out, _ = run("verify", self.ledger, "--keydir", self.keys)
                self.assertEqual(rc, 1, out)
                self.assertFalse(json.loads(out)["detail"][0]["ok"])
                restore()
                self.assertEqual(run("verify", self.ledger, "--keydir", self.keys)[0], 0)
        other = os.path.join(self.d, "other_keys")   # another key pinned
        self.assertEqual(run("gen", "--keydir", other, "--param", PARAM, "--backend", "slhdsa")[0], 0)
        self.assertEqual(run("verify", self.ledger, "--keydir", other)[0], 1)

    def test_backfill_leaves_alone_what_it_must_not_sign(self):
        m = self.manifest(self.ledger)
        with open(os.path.join(self.d, m["segments"][0]["file"]), "ab") as f:   # bytes no longer the manifest's sha3
            f.write(b"\0")
        squatter = os.path.join(self.d, m["segments"][1]["file"] + ".slhdsa-anchor.json")
        with open(squatter, "w", encoding="utf-8") as f:
            f.write("not ours")
        rc, out, _ = run("backfill", self.ledger, "--keydir", self.keys)
        self.assertEqual(rc, 1)
        r = json.loads(out)
        self.assertEqual(r["anchors_added"], 0)
        self.assertEqual([("not_anchored" in s) for s in r["segments"]], [True, True])
        with open(squatter, encoding="utf-8") as f:
            self.assertEqual(f.read(), "not ours")

    def test_a_rotation_made_during_the_backfill_stays_in_the_manifest(self):
        real = slh_dsa.create_anchor
        calls = []

        def create_and_rotate(*a, **kw):   # another writer rotates while the backfill signs
            if not calls:
                m = self.manifest(self.ledger)
                m["segments"].append({"file": "late.jsonl.gz", "sha3": "b" * 64})
                with open(self.ledger + ".manifest.json", "w", encoding="utf-8") as f:
                    json.dump(m, f)
            calls.append(1)
            return real(*a, **kw)
        slh_dsa.create_anchor = create_and_rotate
        self.addCleanup(setattr, slh_dsa, "create_anchor", real)
        run("backfill", self.ledger, "--keydir", self.keys)
        m = self.manifest(self.ledger)
        self.assertEqual([s["file"] for s in m["segments"]][-1], "late.jsonl.gz")
        self.assertEqual(sum(1 for s in m["segments"] if s.get("slhdsa_anchor")), 2)


class TestReview20261206(_Base):
    """Review of 8ff2903."""
    @NEED_SLH
    def test_an_empty_keydir_is_a_usage_error_never_the_embedded_key(self):
        # --keydir "$UNSET" read the key each anchor carries, as --embedded-pub does, and an anchor signed by ANOTHER key
        # was exit 0 (measured on 8ff2903)
        ledger = rotated_ledger(self.d, 1)
        other = os.path.join(self.d, "other")
        self.assertEqual(run("gen", "--keydir", other, "--param", PARAM, "--backend", "slhdsa")[0], 0)
        self.assertEqual(run("backfill", ledger, "--keydir", other)[0], 0)
        rc, out, err = run("verify", ledger, "--keydir", "")
        self.assertEqual((rc, out), (2, ""), err)
        self.assertIn("--keydir: needs a value", err)
        self.assertEqual(run("verify", ledger, "--pub", "")[0], 2)
        self.assertEqual(run("verify", ledger, "--embedded-pub")[0], 0)   # said, it is allowed

    @NEED_SLH
    def test_two_gen_at_once_leave_one_pair(self):
        # four processes start together: one makes the pair, the others are refused, and the public key kept is the one
        # of the secret kept (on 8ff2903 several succeeded and the two files could come from two runs)
        code = ("import sys, time; from pq_scitt.anchors import keytool; time.sleep(max(0, float(sys.argv[2]) - time.time()));"
                "sys.exit(keytool.main(['gen', '--keydir', sys.argv[1], '--param', '%s', '--backend', 'slhdsa']))" % PARAM)
        import time
        for round_ in range(3):
            keys = os.path.join(self.d, "race%d" % round_)
            go = repr(time.time() + 1.5)
            ps = [subprocess.Popen([sys.executable, "-c", code, keys, go], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                  for _ in range(4)]
            rcs = sorted(p.wait() for p in ps)
            for p in ps:
                p.stdout.close()
                p.stderr.close()
            self.assertEqual(rcs, [0, 2, 2, 2], round_)
            self.assertEqual(keytool.load_key(keys).pub_bytes().hex(), keytool.load_pub(keys), round_)
            self.assertEqual([x for x in os.listdir(keys) if x.endswith(".tmp")], [])

    def test_a_drive_relative_name_is_refused_where_it_is_a_path(self):
        # with the Windows path rules (ntpath) "C:seg.gz" has the base name "seg.gz" and join(folder, "C:seg.gz") leaves
        # the folder: the base-name check refuses it there; with the POSIX rules it is a file name
        import ntpath
        from unittest import mock
        self.assertEqual(keytool._basename_only("C:seg.gz", "segment") if os.name != "nt" else "C:seg.gz", "C:seg.gz")
        with mock.patch.object(keytool.os.path, "basename", ntpath.basename):
            for name in ("C:seg.gz", "c:x"):
                with self.assertRaises(keytool.Refused):
                    keytool._basename_only(name, "segment")
            self.assertEqual(keytool._basename_only("seg.gz", "segment"), "seg.gz")

    @NEED_SLH
    def test_an_empty_list_of_segments_is_not_verified(self):
        ledger = rotated_ledger(self.d, 0)
        rc, out, _ = run("verify", ledger, "--embedded-pub")
        self.assertEqual(rc, 1, out)
        self.assertIs(json.loads(out)["ok"], False)

    @NEED_SLH
    @unittest.skipIf(os.name == "nt", "POSIX modes; the Windows access list is checked in test_gen_private_secret_public_pub")
    def test_an_existing_folder_is_closed(self):
        os.mkdir(self.keys, 0o755)
        os.chmod(self.keys, 0o755)
        self.assertEqual(run("gen", "--keydir", self.keys, "--param", PARAM, "--backend", "slhdsa")[0], 0)
        self.assertEqual(stat.S_IMODE(os.stat(self.keys).st_mode), 0o700)
        rc, _, err = run("gen", "--keydir", self.keys, "--param", PARAM, "--backend", "slhdsa")
        self.assertEqual(rc, 2)
        self.assertIn("replacing it would leave the anchors it signed", err)   # refused before a new key is made

    @NEED_SLH
    def test_an_anchor_named_meanwhile_by_another_writer_stays(self):
        ledger = rotated_ledger(self.d, 1)
        self.assertEqual(run("gen", "--keydir", self.keys, "--param", PARAM, "--backend", "slhdsa")[0], 0)
        real = keytool.writers_lock

        @contextlib.contextmanager
        def lock_after_another_writer(led, *a, **k):
            m = self.manifest(led)
            m["segments"][0]["slhdsa_anchor"] = "theirs.json"
            wj(led + ".manifest.json", m)
            with real(led, *a, **k) as p:
                yield p
        keytool.writers_lock = lock_after_another_writer
        try:
            _, out, _ = run("backfill", ledger, "--keydir", self.keys)
        finally:
            keytool.writers_lock = real
        self.assertEqual(json.loads(out)["anchors_added"], 0)
        self.assertEqual(self.manifest(ledger)["segments"][0]["slhdsa_anchor"], "theirs.json")

    def test_a_folder_that_cannot_be_made_is_a_usage_error_not_a_traceback(self):
        for keydir in ("", os.path.join(self.d, "no", "keys")):
            with self.subTest(keydir=keydir):
                rc, out, err = run("gen", "--keydir", keydir, "--param", PARAM, "--backend", "slhdsa")
                self.assertEqual((rc, out), (2, ""), err)
                self.assertIn("pq-scitt anchor", err)
                self.assertNotIn("Traceback", err)

    @unittest.skipUnless(os.name == "nt", "a drive-relative name (C:x) is a path only on Windows; elsewhere it is a file name")
    def test_a_drive_relative_name_is_not_a_file_name_beside_the_ledger(self):
        for name in ("C:seg.gz", "c:x"):
            with self.assertRaises(keytool.Refused):
                keytool._basename_only(name, "segment")

    @NEED_SLH
    def test_a_manifest_without_a_list_under_the_lock_is_left_alone(self):
        # the manifest is read again under the writers' lock: if `segments` is no longer a list, nothing is added and
        # nothing is raised from the loop
        ledger = rotated_ledger(self.d, 1)
        self.assertEqual(run("gen", "--keydir", self.keys, "--param", PARAM, "--backend", "slhdsa")[0], 0)
        real = keytool.writers_lock

        @contextlib.contextmanager
        def lock_then_break(led, *a, **k):
            with real(led, *a, **k) as p:
                wj(led + ".manifest.json", {"segments": 5})
                yield p
        keytool.writers_lock = lock_then_break
        try:
            rc, out, err = run("backfill", ledger, "--keydir", self.keys)
        finally:
            keytool.writers_lock = real
        self.assertEqual(rc, 2, (out, err))
        self.assertNotIn("Traceback", err)
        self.assertEqual(self.manifest(ledger), {"segments": 5})


class TestPrivateReadBack(_Base):
    """0.5.0: the mode asked for is not always the mode a file gets (on vfat it comes from the mount) and on macOS an
    access list passes before it: what was made is read back, and nothing secret is written where it is not private."""

    def refused(self, patch, what):
        with patch, unittest.mock.patch.object(keytool.os, "fdopen") as wrapped, \
                self.assertRaises(keytool.Refused) as cm:
            keytool.write_whole(os.path.join(self.d, "s"), b"secret", private=True)
        wrapped.assert_not_called()   # refused before the file is opened for writing: not a byte of the secret
        self.assertIn("cannot be kept private", str(cm.exception), what)
        self.assertEqual(os.listdir(self.d), [], what)

    def setUp(self):
        super().setUp()
        keytool.write_whole(os.path.join(self.d, "s"), b"secret", private=True)   # positive control: private, written
        os.unlink(os.path.join(self.d, "s"))

    @unittest.skipIf(os.name == "nt", "POSIX modes; on Windows the access list is read back (the test below)")
    def test_a_volume_that_does_not_keep_the_mode(self):
        real = keytool.nfiles.create_private

        def as_vfat(*a):
            fd, p = real(*a)
            os.fchmod(fd, 0o755)
            return fd, p
        self.refused(unittest.mock.patch.object(keytool.nfiles, "create_private", as_vfat), "vfat")
        os.mkdir(self.keys)
        os.chmod(self.keys, 0o755)
        with unittest.mock.patch.object(keytool.os, "chmod", lambda p, m: None), \
                self.assertRaises(keytool.Refused) as cm:   # a chmod that changes nothing
            keytool.private_dir(self.keys)
        self.assertIn("is not private", str(cm.exception))
        keytool.private_dir(self.keys)   # positive control

    @unittest.skipIf(os.name == "nt", "POSIX: the folder is read back by descriptor; Windows sets its list by path")
    def test_the_folder_read_back_is_the_folder_closed(self):
        other = os.path.join(self.d, "other")
        os.mkdir(other, 0o700)
        for put in (lambda p: os.symlink(other, p), lambda p: os.close(os.open(p, os.O_WRONLY | os.O_CREAT, 0o600))):
            os.mkdir(self.keys)

            def swapped(p, mode, put=put):   # between the chmod and the read-back: a link, then a private file
                os.rmdir(p)
                put(p)
            with unittest.mock.patch.object(keytool.os, "chmod", swapped), self.assertRaises(OSError):
                keytool.private_dir(self.keys)
            os.unlink(self.keys)
        fds, real = [], os.open

        def record(*a, **kw):
            fds.append(real(*a, **kw))
            return fds[-1]
        with unittest.mock.patch.object(keytool.os, "open", record):
            keytool.private_dir(self.keys)
        self.assertEqual(len(fds), 1)
        with self.assertRaises(OSError):   # the descriptor of the folder is closed
            os.fstat(fds[0])

    def test_what_filepriv_refuses_is_not_written(self):
        self.refused(unittest.mock.patch.object(keytool.filepriv, "problema", lambda fd, st: "another account"), "any")

    def test_the_descriptor_is_closed_when_it_cannot_be_wrapped(self):
        fds = []

        def no_wrapper(fd, mode):
            fds.append(fd)
            raise MemoryError
        with unittest.mock.patch.object(keytool.os, "fdopen", no_wrapper), self.assertRaises(MemoryError):
            keytool.write_whole(os.path.join(self.d, "s"), b"secret", private=True)
        self.assertEqual(os.listdir(self.d), [])
        with self.assertRaises(OSError):
            os.fstat(fds[0])


class TestLockAndCli(_Base):
    def test_the_writers_lock_excludes_a_second_holder(self):
        ledger = os.path.join(self.d, "l.jsonl")
        with keytool.writers_lock(ledger):
            with self.assertRaises(keytool.Refused):
                with keytool.writers_lock(ledger, wait_s=0.2):
                    pass
        with keytool.writers_lock(ledger, wait_s=0.2):   # released when the first holder ends
            pass

    def test_no_manifest_is_named(self):
        ledger = os.path.join(self.d, "l.jsonl")
        rc, _, err = run("verify", ledger, "--embedded-pub")
        self.assertIn(rc, (2, 3))
        self.assertIn("manifest" if HAVE_SLH else "slh-dsa", err)

    def test_cli_entry_point(self):
        r = subprocess.run([sys.executable, "-m", "pq_scitt", "anchor", "--help"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("backfill", r.stdout)
        r = subprocess.run([sys.executable, "-m", "pq_scitt", "anchor", "nope"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


class TestBoundedReads(_Base):
    """Both reads of keytool go through strict_json.leggi_a_pezzi (2026-12-07): read(MAX_FILE + 1) asked the allocator
    for 256 MiB before reading a byte, even for a 9-byte file."""

    def private(self, data):
        os.makedirs(self.keys, exist_ok=True)
        p = os.path.join(self.keys, "s.json")
        from pq_scitt import filepriv
        with os.fdopen(filepriv.crea_privato(p), "wb") as f:
            f.write(data)
        return p

    def peak(self, fn, *args):
        import tracemalloc
        tracemalloc.start()
        try:
            fn(*args)
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    def test_a_small_file_costs_little_memory(self):
        pub = os.path.join(self.d, "p.json")
        with open(pub, "wb") as f:
            f.write(b'{"a": 1}\n')
        sec = self.private(b'{"a": 1}\n')
        for fn, p in ((keytool._read, pub), (keytool._json, pub), (keytool._private_json, sec)):
            self.assertLess(self.peak(fn, p), 4 << 20, fn.__name__)

    def test_the_bound_is_inclusive(self):
        pub = os.path.join(self.d, "p.json")
        with open(pub, "wb") as f:
            f.write(b"{}" + b" " * 6)   # 8 bytes
        self.assertEqual(keytool._read(pub, 8), b"{}      ")
        with self.assertRaises(OSError):
            keytool._read(pub, 7)
        sec = self.private(b"{}" + b" " * 6)
        with unittest.mock.patch.object(keytool, "MAX_FILE", 8):
            self.assertEqual(keytool._private_json(sec), {})
        with unittest.mock.patch.object(keytool, "MAX_FILE", 7), self.assertRaises(keytool.Refused) as cm:
            keytool._private_json(sec)
        self.assertIn("too large", str(cm.exception))

    def test_a_segment_is_hashed_in_pieces(self):
        # 2026-12-07: through _read a 200 MiB segment cost 442 MiB (it was 268 MiB): `anchor verify` ended in MemoryError
        # under a 400 MiB data limit, where 0.2.1 answered
        seg = os.path.join(self.d, "seg")
        with open(seg, "wb") as f:
            f.truncate(8 << 20)
        want = hashlib.sha3_256(bytes(8 << 20)).hexdigest()
        self.assertEqual(keytool._sha3_file(seg), want)
        self.assertLess(self.peak(keytool._sha3_file, seg), 4 << 20)
        with open(seg, "wb") as f:
            f.write(b"a" * ((1 << 20) + 1))      # one byte into the second piece
        self.assertEqual(keytool._sha3_file(seg, (1 << 20) + 1), hashlib.sha3_256(b"a" * ((1 << 20) + 1)).hexdigest())
        for limit in (1 << 20, 7):
            with self.assertRaises(OSError) as cm:
                keytool._sha3_file(seg, limit)
            self.assertIn("larger than %d bytes" % limit, str(cm.exception))

    def test_a_folder_is_refused_and_no_descriptor_stays_open(self):
        def lowest_free():
            fd = os.open(os.devnull, os.O_RDONLY)
            os.close(fd)
            return fd
        before = lowest_free()
        for fn in (keytool._read, keytool._json, keytool._sha3_file):
            for _ in range(3):
                with self.assertRaises(OSError) as cm:
                    fn(self.d)
                if os.name != "nt":          # on Windows os.open itself refuses a folder: another OSError, no descriptor
                    self.assertIn("not a regular file", str(cm.exception))
        self.assertEqual(lowest_free(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
