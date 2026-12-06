#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pq-scitt · tests/test_missing_core_field.py
==========================================
The five fields of the verified schema {idx, ts, data, prev_hash, self_hash} are present in every entry (2026-12-06).

Measured on c5f8742 (0.1.2) on 2026-12-06: an entry without `ts` or without `data`, its self_hash recomputed over what
was left, was PASS in `pq-scitt verify-ledger` and in `pq-scitt verify-ledger-standalone`; a changed entry was FAIL.
Now such an entry is FAIL with the reason `missing_field:<keys>` (keys in code-point order) in `schema_failures`; and a
present `ts` that is not a JSON string, or a present `data` that is not a JSON object, is FAIL with `bad_type:<keys>`
(both were PASS on c5f8742). The content of `ts` is not checked (no rule makes ISO-8601 normative).

Generative: every non-empty subset of the five fields removed from every position of 3-entry chains, both hash
profiles, hashes recomputed; then unknown keys, null values, duplicates, key order and CRLF line ends.

Official run: cd tests && python -m unittest test_missing_core_field
"""

import hashlib
import itertools
import json
import os
import random
import tempfile
import unittest

from pq_scitt.ledger import standalone, verify

CORE = ("data", "idx", "prev_hash", "self_hash", "ts")   # code-point order, the order of the reason


def _h(algo, e):
    body = {k: v for k, v in e.items() if k not in ("self_hash", "signature", "signer", "signature_pq", "signer_pq",
                                                     "tsa_token")}
    f = hashlib.sha256 if algo == "sha256" else hashlib.sha3_256
    return f(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def chain(n=3, algo="sha256", drop=(), at=1, extra=None):
    out, prev = [], "0" * 64
    for i in range(n):
        e = {"idx": i, "ts": "2026-12-06T08:00:%02dZ" % i, "data": {"n": i}, "prev_hash": prev}
        if i == at:
            e.update(extra or {})
            for k in drop:
                e.pop(k, None)
        h = _h(algo, e)
        if not (i == at and "self_hash" in drop):
            e["self_hash"] = h
        prev = h
        out.append(e)
    return out


def text(entries, eol="\n"):
    return "".join(json.dumps(e) + eol for e in entries)


VERIFIERS = {"verify-ledger": verify.verify_ledger, "verify-ledger-standalone": standalone.verify_ledger}


class _Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="pqscitt-missing-")
        self.addCleanup(lambda: [os.remove(os.path.join(self.d, x)) for x in os.listdir(self.d)] and os.rmdir(self.d))

    def write(self, t):
        p = os.path.join(self.d, "l.jsonl")
        with open(p, "w", encoding="utf-8", newline="") as f:
            f.write(t)
        return p

    def run_all(self, t):
        p = self.write(t)
        return {name: fn(p) for name, fn in VERIFIERS.items()}


def reasons(r):
    return [x["reason"] for x in r.get("schema_failures", [])]


class TestEverySubset(_Base):
    def test_every_subset_every_position_both_profiles(self):
        n = 0
        for algo in ("sha256", "sha3_256"):
            for at in range(3):
                for r_ in range(1, len(CORE) + 1):
                    for drop in itertools.combinations(CORE, r_):
                        for name, r in self.run_all(text(chain(3, algo, drop, at))).items():
                            with self.subTest(name=name, algo=algo, at=at, drop=drop):
                                self.assertEqual(r["verdict"], "FAIL")
                                self.assertIn("missing_field:" + ",".join(drop), reasons(r))
                        n += 1
        self.assertEqual(n, 2 * 3 * 31)

    def test_complete_chains_pass_and_keep_their_receipt_shape(self):
        for algo in ("sha256", "sha3_256"):
            for name, r in self.run_all(text(chain(3, algo))).items():
                with self.subTest(name=name, algo=algo):
                    self.assertEqual(r["verdict"], "PASS")
                    if name == "verify-ledger":
                        self.assertNotIn("schema_failures", r)   # the receipt of 0.1.2 for a complete ledger
                    else:
                        self.assertEqual(r["schema_failures"], [])


class TestIdxBeyondTheThirdEntry(_Base):
    """verify-ledger chose its schema on the first three entries: a ledger whose first three entries had no `idx` went to
    the generic recompute, and an entry without `ts` after them was PASS (review of 8ff2903, 2026-12-06). The generic
    recompute is for a ledger in which NO entry carries `idx`."""
    def test_idx_only_after_the_third_entry_is_the_verified_schema(self):
        for drop_later in ((), ("ts",), ("data",)):
            out, prev = [], "0" * 64
            for i in range(6):
                e = {"idx": i, "ts": "t%d" % i, "data": {"n": i}, "prev_hash": prev}
                if i < 3:
                    del e["idx"]
                if i == 5:
                    for k in drop_later:
                        del e[k]
                e["self_hash"] = prev = _h("sha256", e)
                out.append(e)
            for name, r in self.run_all(text(out)).items():
                with self.subTest(name=name, drop_later=drop_later):
                    self.assertEqual(r["verdict"], "FAIL")
                    self.assertNotEqual(r.get("mode"), "full_recompute_generic")
                    self.assertIn("missing_field:idx", reasons(r))
                    if drop_later:
                        self.assertIn("missing_field:" + drop_later[0], reasons(r))

    def test_the_failure_carries_the_idx_the_entry_declares_and_the_list_is_cut_at_ten(self):
        for name, r in self.run_all(text(chain(3, drop=("ts",), extra={"idx": 7}))).items():
            with self.subTest(name=name):
                self.assertIn({"idx": 7, "reason": "missing_field:ts"}, r["schema_failures"])
        out, prev = [], "0" * 64
        for i in range(12):
            e = {"idx": i, "data": {"n": i}, "prev_hash": prev}
            e["self_hash"] = prev = _h("sha256", e)
            out.append(e)
        r = verify.verify_ledger(self.write(text(out)))
        self.assertEqual([x["idx"] for x in r["schema_failures"]], list(range(10)))

    def test_no_idx_anywhere_stays_the_generic_recompute(self):
        out, prev = [], "0" * 64
        for i in range(6):
            e = {"ts": "t%d" % i, "data": {"n": i}, "prev_hash": prev}
            e["self_hash"] = prev = _h("sha256", e)
            out.append(e)
        r = self.run_all(text(out))["verify-ledger"]
        self.assertEqual((r["verdict"], r["mode"]), ("PASS", "full_recompute_generic"))


class TestGenerative(_Base):
    SEED = 20261206

    def test_extra_keys_do_not_stand_in_for_a_missing_one(self):
        rng = random.Random(self.SEED)
        for _ in range(60):
            drop = tuple(k for k in CORE if rng.random() < 0.4) or (rng.choice(CORE),)
            key = rng.choice(["TS", "Data", "x", "", "__proto__", "ts ", "idx2", "\U0001F511"])
            for name, r in self.run_all(text(chain(3, "sha256", drop, 1, {key: rng.choice([1, None, "v"])}))).items():
                with self.subTest(name=name, drop=drop, key=key):
                    self.assertEqual(r["verdict"], "FAIL")
                    self.assertIn("missing_field:" + ",".join(drop), reasons(r))

    def test_present_with_null_or_another_type_is_not_missing(self):
        for k in ("ts", "data"):
            for v in (None, 0, "", [], {}):
                for name, r in self.run_all(text(chain(3, extra={k: v}))).items():
                    with self.subTest(name=name, k=k, v=v):
                        self.assertFalse([x for x in reasons(r) if x.startswith("missing_field:")])

    def test_wrong_types_are_named(self):
        wrong = {"ts": [None, 0, True, [], ["t"], {}], "data": [None, 0, True, "", "x", [], [1]]}
        n = 0
        for algo in ("sha256", "sha3_256"):
            for at in range(3):
                for k, vals in wrong.items():
                    for v in vals:
                        for name, r in self.run_all(text(chain(3, algo, at=at, extra={k: v}))).items():
                            with self.subTest(name=name, algo=algo, at=at, k=k, v=v):
                                self.assertEqual(r["verdict"], "FAIL")
                                self.assertEqual(reasons(r), ["bad_type:" + k])
                        n += 1
        self.assertEqual(n, 2 * 3 * 13)
        for name, r in self.run_all(text(chain(3, extra={"ts": 1, "data": "x"}))).items():
            self.assertEqual(reasons(r), ["bad_type:data,ts"], name)
        for extra in ({"ts": ""}, {"ts": "not a date"}, {"data": {}}):   # right types, any content: PASS
            for name, r in self.run_all(text(chain(3, extra=extra))).items():
                self.assertEqual(r["verdict"], "PASS", (name, extra))

    def test_duplicate_order_crlf(self):
        es = chain(3, drop=("ts",))
        dup = json.dumps(es[1]).replace('"idx": 1', '"idx": 1, "idx": 1', 1)
        for name, r in self.run_all(text(es[:1]) + dup + "\n" + text(es[2:])).items():
            with self.subTest(name=name, case="duplicate"):
                self.assertEqual(r["verdict"], "FAIL")
        rng = random.Random(self.SEED + 1)
        for _ in range(20):
            for drop in ((), ("data",), ("data", "ts")):
                es = []
                for e in chain(3, drop=drop):
                    items = list(e.items())
                    rng.shuffle(items)
                    es.append(dict(items))
                for name, r in self.run_all(text(es)).items():
                    with self.subTest(name=name, drop=drop):
                        self.assertEqual(r["verdict"], "FAIL" if drop else "PASS")
        for drop in ((), ("data",)):
            for name, r in self.run_all(text(chain(3, drop=drop), eol="\r\n")).items():
                with self.subTest(name=name, case="crlf", drop=drop):
                    self.assertEqual(r["verdict"], "FAIL" if drop else "PASS")


if __name__ == "__main__":
    unittest.main(verbosity=2)
