"""x509-limbo (C2SP/x509-limbo, Apache-2.0; NOTICE), the whole suite, on the certification paths of a time-stamp token
(rule 6 of docs/TIMESTAMP.md, pq_scitt.scitt.timestamp._catena).

The suite (42 MB) is not in this repository: PQ_LIMBO names a limbo.json of the commit pinned in SOURCES.json. The CI
downloads it (job `limbo`) and there a skip is a failure. Its certificates are those of TLS servers; what follows is the
closed list of the answers that differ from limbo's, each with its reason. One more or one less is a failure."""
import collections
import datetime
import hashlib
import json
import os
import re
import unittest
import warnings
from fractions import Fraction

from pq_scitt.scitt import timestamp as tm

LIMBO = os.environ.get("PQ_LIMBO")
SHA256 = "5251fb2c621b3d3e46fb2ed618ee4a93097751479eb2d234306d487d99fac540"   # limbo.json at 5a527272, 9810 cases
ORA = datetime.datetime(2026, 12, 24, tzinfo=datetime.timezone.utc)            # for the cases without a time

# limbo refuses, the path stands. The path asks nothing of a server's name, and nothing of the kind and purpose of the
# signer: verifica_token does, the critical, only purpose time-stamping (test_timestamp.py); a TSA has no host name
NOMI = {"bettertls::nameconstraints": 74, "webpki::san": 14, "webpki::cn": 9, "rfc5280::san": 3}
SCOPO = {"rfc5280::eku::ee-wrong-eku", "webpki::eku::ee-anyeku", "webpki::eku::ee-critical-eku",
         "webpki::eku::ee-without-eku", "rfc5280::ca-as-leaf-wrong-san", "webpki::ca-as-leaf", "webpki::v1-cert",
         "webpki::ee-basicconstraints-ca", "rfc5280::leaf-ku-keycertsign"}
# what RFC 5280 section 4, or the CA/Browser Forum, asks of who issues; the algorithm of section 6.1 does not read it, and
# "this profile RECOMMENDS against including such checks"
EMISSIONE = {
    "rfc5280::aki::leaf-missing-aki", "rfc5280::aki::intermediate-missing-aki",
    "rfc5280::aki::cross-signed-root-missing-aki", "rfc5280::pc::ica-noncritical-pc", "rfc5280::serial::too-long",
    "rfc5280::serial::zero", "rfc5280::ski::root-missing-ski", "rfc5280::ski::intermediate-missing-ski",
    "rfc5280::ca-empty-subject", "rfc5280::root-non-critical-basic-constraints",
    "webpki::aki::root-with-aki-missing-keyidentifier", "webpki::aki::root-with-aki-all-fields",
    "webpki::aki::root-with-aki-ski-mismatch", "webpki::forbidden-rsa-not-divisible-by-8-in-root",
    "webpki::forbidden-rsa-key-not-divisible-by-8-in-leaf"}
# limbo accepts, rule 6 refuses: name constraints (not applied, so refused), issuers for TLS only, a critical
# subjectAltName, keys of ML-DSA
RIFIUTI = {"extension 2.5.29.30 is not applied by this verifier": 801, "extKeyUsage without time-stamping": 15,
           "extension 2.5.29.17 is not applied by this verifier": 1,
           "key not admitted (RSA of 2048 bits or more, or ECDSA on P-256, P-384 or P-521)": 3}


@unittest.skipUnless(LIMBO, "PQ_LIMBO does not name limbo.json: the suite is not kept in this repository")
class TestLimbo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(LIMBO, "rb") as f:
            dati = f.read()
        if hashlib.sha256(dati).hexdigest() != SHA256:
            raise AssertionError("PQ_LIMBO is not the limbo.json pinned here")
        cls.casi = json.loads(dati)["testcases"]

    @staticmethod
    def esito(caso):
        """None = a path stands, else the reason"""
        quando = datetime.datetime.fromisoformat(caso["validation_time"].replace("Z", "+00:00")) \
            if caso["validation_time"] else ORA
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")                        # serial numbers of zero, on purpose
                foglia, *altri = (tm.carica_radici(p.encode())[0] for p in
                                  [caso["peer_certificate"]] + caso["untrusted_intermediates"])
                radici = tm.carica_radici("".join(caso["trusted_certs"]).encode()) if caso["trusted_certs"] else []
                tm._catena(foglia, altri, radici, Fraction(int(quando.timestamp())), quando.date().isoformat())
        except tm.MarcaError as e:
            return re.sub(r"^(issuer certificate [0-9a-f]+|the TSA's certificate): ", "", e.dettaglio)
        return None

    def test_every_case(self):
        fuori = accordo = 0
        accettati, rifiutati = set(), collections.Counter()
        for caso in self.casi:
            if caso["crls"] or caso["max_chain_depth"] is not None:    # inputs rule 6 does not have
                fuori += 1
                continue
            e = self.esito(caso)
            if (e is None) == (caso["expected_result"] == "SUCCESS"):
                accordo += 1
            elif e is None:
                accettati.add(caso["id"])
            else:
                rifiutati[e] += 1
        nomi = collections.Counter(i.rpartition("::")[0] for i in accettati - SCOPO - EMISSIONE)
        self.assertEqual(nomi, NOMI)
        self.assertEqual(SCOPO | EMISSIONE, accettati & (SCOPO | EMISSIONE))
        self.assertEqual(rifiutati, RIFIUTI)
        self.assertEqual((len(self.casi), fuori, accordo), (9810, 28, 8838))


if __name__ == "__main__":
    unittest.main()
