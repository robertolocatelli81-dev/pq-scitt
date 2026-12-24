# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""pq_scitt/anchors/keytool.py — the SLH-DSA anchor key and the anchors of a rotated ledger (2026-12-06).

From OMEGA `chain/anchor_keytool.py` (same author), brought here under this repository's licence and rebuilt on the
functions `pq_scitt.anchors.slh_dsa` already has (AnchorKey, create_anchor, verify_anchor). Three commands:

  pq-scitt anchor gen --keydir DIR [--param sha2_256f] [--backend auto|oqs|slhdsa] [--force]
      makes an anchor key pair: the secret `omega_anchor_slhdsa.sec.json` readable by its owner only (mode 0600 in a
      folder 0700; on Windows the equivalent access list: this user alone, nothing inherited) and the public
      `omega_anchor_slhdsa.pub.json`. Refuses to replace an existing secret without --force (the anchors already signed
      would no longer verify with the new public key). Each file is written whole or not at all; the public file is
      replaced only after the secret is in place.

  pq-scitt anchor verify LEDGER (--pub HEX | --keydir DIR | --embedded-pub)
      checks every segment of the ledger's rotation manifest (`LEDGER.manifest.json`, the layout of OMEGA's
      PersistentLedger: `segments[i].file` = the compressed segment beside the ledger, `.sha3` = SHA3-256 of its bytes,
      `.slhdsa_anchor` = the sidecar file of its anchor): the anchor's signature (FIPS 205 pure, with the pinned key)
      and its root equal to the SHA3-256 RECOMPUTED from the segment's bytes (not the manifest's value, which can be
      rewritten). Exit 0 only when every segment has a valid anchor; 1 otherwise; 2 for a usage error or a manifest
      that cannot be read. --embedded-pub verifies with the key each anchor carries: intact, not who signed it.

  pq-scitt anchor backfill LEDGER --keydir DIR
      anchors the segments that have none. Additive: new sidecar files (an existing file at a sidecar's name is left
      alone and the segment reported), then, under the ledger writers' lock (`LEDGER.scrittori.lock`, the one OMEGA's
      PersistentLedger takes), the manifest is READ AGAIN and only the anchor fields of those segments are added. A
      segment whose bytes do not hash to the manifest's `sha3` is not anchored. The chain is never touched.

Needs `slh-dsa` (or liboqs-python) for gen and backfill, and for verify; without them the command exits 3 and names it.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import sys
import time
from typing import Dict, List, Optional

from pq_scitt import filepriv, strict_json
from pq_scitt._nucleo import files as nfiles
from pq_scitt.anchors import slh_dsa

SEC_NAME = "omega_anchor_slhdsa.sec.json"
PUB_NAME = "omega_anchor_slhdsa.pub.json"
PAIR_SCHEMA = "omega-slhdsa-key-v1"
WRITERS_LOCK = ".scrittori.lock"      # the suffix of OMEGA's PersistentLedger writers' lock
MAX_FILE = 256 << 20


class Refused(Exception):
    """A usage or input error: exit 2 with the reason."""


def _open_regular(path: str):
    """A regular file, opened for reading in bytes (a FIFO, a device or a folder is refused, never waited on; the
    descriptor is closed on every refusal: os.fdopen on a folder raised and left it open)."""
    import stat
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("%s: not a regular file" % path)
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _read(path: str, limit: int = MAX_FILE) -> bytes:
    """A regular file, read once, bounded."""
    with _open_regular(path) as f:
        data = strict_json.leggi_a_pezzi(f, limit)   # read(limit + 1) allocated the whole bound first
    if len(data) > limit:
        raise OSError("%s: larger than %d bytes" % (path, limit))
    return data


def _json(path: str) -> dict:
    return strict_json.loads_object(_read(path))


def _private_json(path: str) -> dict:
    """The secret file: not a link, a regular file, readable by its owner only (pq_scitt.filepriv: mode & 0o077 == 0 on
    POSIX, the owner-only access list on Windows); anything else is refused with the reason."""
    import stat
    try:
        fd, before = filepriv.apri_in_lettura(path)
    except (filepriv.NonPrivato, filepriv.NonRegolare) as e:
        raise Refused("anchor secret %s: %s" % (path, e)) from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or not filepriv.stesso_file(before, st):
            raise Refused("anchor secret %s: not a regular file" % path)
        why = filepriv.problema(f.fileno(), st)
        if why:
            raise Refused("anchor secret %s is not private: %s" % (path, why))
        data = strict_json.leggi_a_pezzi(f, MAX_FILE)
    if len(data) > MAX_FILE:
        raise Refused("anchor secret %s: too large" % path)
    return strict_json.loads_object(data)


def private_dir(path: str) -> None:
    """A folder only its owner can enter: 0700 on POSIX, the owner-only access list on Windows (the equivalent: a mode
    there only sets the read-only attribute). An existing folder is closed the same way; a link is refused,
    and so is a folder that is not private after that (filepriv.problema: a volume without modes, a macOS access list)."""
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    if os.path.islink(path) or not os.path.isdir(path):
        raise Refused("%s is not a folder (or is a link)" % path)
    if os.name == "nt":
        nfiles._owner_only(path, folder=True)
    else:
        os.chmod(path, 0o700)
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            why = filepriv.problema(fd, os.fstat(fd))
        finally:
            os.close(fd)
        if why:
            raise Refused("folder %s is not private: %s" % (path, why))


def _prepare(path: str, data: bytes, private: bool) -> str:
    """A new complete file beside `path` (unpredictable name, O_EXCL, never through a link, fsync'ed). private: mode
    0600 on POSIX and the owner-only access list on Windows from the first byte (_nucleo.files.create_private);
    what the file really is is read back before a byte is written (filepriv.problema), and it is removed if not private."""
    folder, name = os.path.split(os.path.abspath(path))
    if private:
        fd, tmp = nfiles.create_private(folder, "." + name + ".", ".tmp")
    else:
        fd, tmp = nfiles.create_exclusive(folder, "." + name + ".", ".tmp", 0o644)
    f = None
    try:
        why = filepriv.problema(fd, os.fstat(fd)) if private else None
        if why:
            raise Refused("%s cannot be kept private in this folder: %s" % (name, why))
        f = os.fdopen(fd, "wb")
        with f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        if f is None:   # Windows does not remove a file still open
            with contextlib.suppress(OSError):   # fdopen may have closed it as it failed
                os.close(fd)
        _drop(tmp)
        raise
    return tmp


def _drop(tmp: str) -> None:
    try:
        os.unlink(tmp)
    except OSError:
        pass


def _commit(tmp: str, path: str) -> None:
    try:
        os.replace(tmp, path)   # a link, a FIFO or a half-written file at `path` is replaced, never written through
    except BaseException:
        _drop(tmp)
        raise


def write_whole(path: str, data: bytes, private: bool = False) -> None:
    _commit(_prepare(path, data, private), path)


def _commit_new(tmp: str, path: str) -> bool:
    """`tmp` becomes `path` only if nothing is at that name: False, and `tmp` removed, when something is. link() fails on
    an existing name, so of two writers one only gets the name."""
    try:
        os.link(tmp, path)
    except FileExistsError:
        return False
    except OSError:   # a file system without hard links (9p, some network shares): the name is checked just before;
        if os.path.lexists(path):   # a file put there between the two steps would be replaced
            return False
        os.replace(tmp, path)
    finally:
        _drop(tmp)
    return True


def _basename_only(name, what: str) -> str:
    if not isinstance(name, str) or not name or name in (".", "..") or os.path.basename(name) != name \
            or "/" in name or "\\" in name or "\0" in name:
        raise Refused("%s %r is not a file name beside the ledger" % (what, name))
    return name


def _sha3_file(path: str, limit: int = MAX_FILE) -> str:
    """SHA3-256 of a regular file of at most `limit` bytes, hashed in pieces of 1 MiB: a segment is never held whole
    (through _read a segment near the bound cost twice its size: the pieces and their copy)."""
    h, n = hashlib.sha3_256(), 0
    with _open_regular(path) as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                return h.hexdigest()
            n += len(b)
            if n > limit:
                raise OSError("%s: larger than %d bytes" % (path, limit))
            h.update(b)


@contextlib.contextmanager
def writers_lock(ledger: str, wait_s: float = 120.0):
    """Exclusive lock on `<real path of the ledger>.scrittori.lock` (POSIX flock; Windows msvcrt.locking on its first
    byte, the equivalent): the lock OMEGA's PersistentLedger takes before it appends or rotates. Fail-closed."""
    path = os.path.realpath(ledger) + WRITERS_LOCK
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)   # classe-ok: C112 lock file, nothing is written in it
    try:
        deadline = time.monotonic() + wait_s
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except (BlockingIOError, PermissionError):
                if time.monotonic() >= deadline:
                    raise Refused("the ledger's writers' lock was not taken in %g s" % wait_s) from None
                time.sleep(0.01)
        yield path
    finally:
        os.close(fd)   # closing the descriptor releases the lock


def _segments(ledger: str) -> List[dict]:
    try:
        man = _json(ledger + ".manifest.json")
    except FileNotFoundError:
        raise Refused("no rotation manifest (%s.manifest.json): no rotated segment" % ledger) from None
    except (OSError, ValueError) as e:
        raise Refused("manifest unreadable: %s" % e) from None
    segs = man.get("segments")
    if not isinstance(segs, list) or not all(isinstance(s, dict) for s in segs):
        raise Refused("manifest: `segments` is not a list of objects")
    return segs


def load_key(keydir: str) -> slh_dsa.AnchorKey:
    try:
        meta = _private_json(os.path.join(keydir, SEC_NAME))
    except FileNotFoundError:
        raise Refused("no anchor secret in %s: make one with `pq-scitt anchor gen --keydir`" % keydir) from None
    except (OSError, ValueError) as e:
        raise Refused("anchor secret unreadable: %s" % e) from None
    if meta.get("schema") != PAIR_SCHEMA or not isinstance(meta.get("key"), dict):
        raise Refused("anchor secret: schema is not %s" % PAIR_SCHEMA)
    try:
        return slh_dsa.AnchorKey.from_secret(meta["key"])
    except (KeyError, TypeError, ValueError) as e:
        raise Refused("anchor secret malformed: %s" % type(e).__name__) from None


def load_pub(keydir: str) -> str:
    try:
        meta = _json(os.path.join(keydir, PUB_NAME))
    except FileNotFoundError:
        raise Refused("no anchor public key in %s" % keydir) from None
    except (OSError, ValueError) as e:
        raise Refused("anchor public key unreadable: %s" % e) from None
    pub = meta.get("pub_hex")
    if meta.get("schema") != PAIR_SCHEMA or not slh_dsa._is_hex(pub):
        raise Refused("anchor public key: schema or pub_hex malformed")
    return pub


def gen(keydir: str, param: str = slh_dsa.DEFAULT_PARAM, backend: str = slh_dsa.DEFAULT_BACKEND,
        force: bool = False) -> Dict:
    if param not in slh_dsa.PARAMS:
        raise Refused("unknown SLH-DSA parameter %r (expected one of %s)" % (param, ", ".join(sorted(slh_dsa.PARAMS))))
    private_dir(keydir)
    sec_path, pub_path = os.path.join(keydir, SEC_NAME), os.path.join(keydir, PUB_NAME)
    if os.path.lexists(sec_path) and not force:
        raise Refused("an anchor secret is already in %s: replacing it would leave the anchors it signed without "
                      "their key (--force only if that is meant)" % sec_path)
    ak = slh_dsa.AnchorKey.generate(param, backend)
    sec = {"schema": PAIR_SCHEMA, "key": ak.export_secret(),
           "warning": "SECRET: signing material. Keep it as a private key (an HSM or a KMS in production)."}
    pub = {"schema": PAIR_SCHEMA, "backend": ak.backend, "param": ak.param_name, "pub_hex": ak.pub_bytes().hex()}
    pub_tmp = _prepare(pub_path, json.dumps(pub, indent=1).encode("utf-8"), private=False)
    try:   # the pair changes together: the secret first; if it is not written, the old secret and public stay
        sec_tmp = _prepare(sec_path, json.dumps(sec, indent=1).encode("utf-8"), private=True)
        if force:
            _commit(sec_tmp, sec_path)
        elif not _commit_new(sec_tmp, sec_path):   # two `gen` at once: one gets the name, the other is refused here
            raise Refused("an anchor secret is already in %s (made meanwhile): not replaced" % sec_path)
        _commit(pub_tmp, pub_path)
    except BaseException:
        _drop(pub_tmp)
        raise
    return {"secret": sec_path, "public": pub_path, "backend": ak.backend, "param": ak.param_name,
            "pub_hex": pub["pub_hex"]}


def verify(ledger: str, pub: Optional[str]) -> Dict:
    """pub: the pinned public key (hex), or None for the key each anchor carries."""
    if not (slh_dsa._slhdsa_available() or slh_dsa._oqs_available()):   # verify_anchor would say False: not a verdict
        raise RuntimeError("SLH-DSA verification needs slh-dsa or liboqs-python (pip install slh-dsa)")
    base = os.path.dirname(os.path.abspath(ledger))
    segs = _segments(ledger)
    out = {"ledger": ledger, "segments": len(segs), "anchored": 0, "valid": 0, "pinned": pub is not None,
           "detail": []}
    for seg in segs:
        row = {"file": seg.get("file"), "ok": False}
        out["detail"].append(row)
        try:
            name = _basename_only(seg.get("file"), "segment")
            anchor_name = seg.get("slhdsa_anchor")
            if not anchor_name:
                row["reason"] = "no anchor" + (": " + str(seg["slhdsa_anchor_error"])[:200]
                                               if seg.get("slhdsa_anchor_error") else "")
                continue
            anchor_name = _basename_only(anchor_name, "anchor")
            out["anchored"] += 1
            actual = _sha3_file(os.path.join(base, name))
            anchor = _json(os.path.join(base, anchor_name))
        except (Refused, OSError, ValueError) as e:
            row["reason"] = str(e)[:200]
            continue
        row["signature_valid"] = slh_dsa.verify_anchor(anchor, pub)
        row["root_is_the_segment_bytes"] = anchor.get("root") == actual
        row["manifest_sha3_matches"] = seg.get("sha3") == actual
        row["ok"] = row["signature_valid"] and row["root_is_the_segment_bytes"]
        if not row["ok"]:
            row["reason"] = "signature" if not row["signature_valid"] else "root is not the SHA3-256 of the segment"
        out["valid"] += int(row["ok"])
    out["ok"] = bool(segs) and out["valid"] == len(segs)
    return out


def backfill(ledger: str, keydir: str) -> Dict:
    base = os.path.dirname(os.path.abspath(ledger))
    ak = load_key(keydir)
    done, report = {}, []
    for seg in _segments(ledger):   # the slow signatures outside the lock, on a reading of the manifest
        if seg.get("slhdsa_anchor"):
            continue
        try:
            name = _basename_only(seg.get("file"), "segment")
            sha3 = seg.get("sha3")
            if not (isinstance(sha3, str) and len(sha3) == 64 and slh_dsa._is_hex(sha3)):
                raise Refused("no sha3 of 64 lowercase hex in the manifest")
            if _sha3_file(os.path.join(base, name)) != sha3:
                raise Refused("the segment's bytes do not hash to the manifest's sha3: not anchored")
            anchor_name = name + ".slhdsa-anchor.json"
            if os.path.lexists(os.path.join(base, anchor_name)):
                raise Refused("a file is already at %s: left alone" % anchor_name)
            anchor = slh_dsa.create_anchor(sha3, ak)
            path = os.path.join(base, anchor_name)
            tmp = _prepare(path, json.dumps(anchor, separators=(",", ":")).encode("utf-8"), private=False)
            if not _commit_new(tmp, path):   # never over a file that appeared meanwhile
                raise Refused("a file is already at %s: left alone" % anchor_name)
            done[(name, sha3)] = anchor_name
            report.append({"file": name, "anchored": anchor_name})
        except (Refused, OSError) as e:
            report.append({"file": seg.get("file"), "not_anchored": str(e)[:200]})
    added = 0
    if done:
        with writers_lock(ledger):
            man_path = ledger + ".manifest.json"
            man = _json(man_path)   # read AGAIN under the lock: a rotation made meanwhile stays
            segs = man.get("segments")
            for seg in segs if isinstance(segs, list) else []:
                if not isinstance(seg, dict):
                    continue
                name = done.get((seg.get("file"), seg.get("sha3")))
                if name and not seg.get("slhdsa_anchor"):
                    seg["slhdsa_anchor"] = name
                    seg.pop("slhdsa_anchor_error", None)
                    added += 1
            if added:
                write_whole(man_path, json.dumps(man, separators=(",", ":")).encode("utf-8"))
    return {"ledger": ledger, "anchors_added": added, "segments": report,
            "check": verify(ledger, ak.pub_bytes().hex())}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pq-scitt anchor", description="SLH-DSA anchor key and the anchors of a ledger")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen", help="make and keep an anchor key pair")
    g.add_argument("--keydir", required=True)
    g.add_argument("--param", default=slh_dsa.DEFAULT_PARAM)
    g.add_argument("--backend", default=slh_dsa.DEFAULT_BACKEND, choices=("auto", "oqs", "slhdsa"))
    g.add_argument("--force", action="store_true")
    v = sub.add_parser("verify", help="check every anchor of a rotated ledger")
    v.add_argument("ledger")
    who = v.add_mutually_exclusive_group(required=True)
    who.add_argument("--pub", help="the pinned public key, lowercase hex")
    who.add_argument("--keydir", help="pin the public key kept by `gen` in this folder")
    who.add_argument("--embedded-pub", action="store_true", help="the key each anchor carries (intact, not who signed)")
    b = sub.add_parser("backfill", help="anchor the segments that have none (additive)")
    b.add_argument("ledger")
    b.add_argument("--keydir", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "gen":
            r = gen(a.keydir, a.param, a.backend, a.force)
        elif a.cmd == "verify":
            if a.pub is not None and not slh_dsa._is_hex(a.pub):
                raise Refused("--pub must be lowercase hex")
            if a.keydir is not None and not a.keydir:   # --keydir "$UNSET": never the embedded key in silence
                raise Refused("--keydir is empty: name the folder of the pinned key (or say --embedded-pub)")
            r = verify(a.ledger, a.pub if a.pub is not None else (load_pub(a.keydir) if a.keydir is not None else None))
        else:
            r = backfill(a.ledger, a.keydir)
    except Refused as e:
        sys.stderr.write("pq-scitt anchor: %s\n" % e)
        return 2
    except RuntimeError as e:   # slh-dsa / liboqs-python missing (slh_dsa._require_slhdsa, _resolve_backend)
        sys.stderr.write("pq-scitt anchor: %s\n" % e)
        return 3
    except OSError as e:   # a folder that cannot be made or closed (no parent, another owner): named, never a traceback
        sys.stderr.write("pq-scitt anchor: %s: %s\n" % (type(e).__name__, e.strerror or e))
        return 2
    sys.stdout.write(json.dumps(r, indent=1) + "\n")
    if a.cmd == "verify":
        return 0 if r["ok"] else 1
    if a.cmd == "backfill":
        return 0 if r["check"]["ok"] else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
