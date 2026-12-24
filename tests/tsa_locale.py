"""A TSA made on the spot, for the tests: no network and no openssl. The DER writers come from tools/testpki.py of
work-acceptance-check-omega (same author, Apache-2.0 OR MIT)."""
import datetime
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SHA = {"sha1": "1.3.14.3.2.26", "sha256": "2.16.840.1.101.3.4.2.1", "sha384": "2.16.840.1.101.3.4.2.2",
       "sha512": "2.16.840.1.101.3.4.2.3"}
TSTINFO = "1.2.840.113549.1.9.16.1.4"


def tlv(tag, v):
    n = len(v)
    k = b"" if n < 128 else n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 128 | len(k) if k else n]) + k + v


def seq(*v):
    return tlv(0x30, b"".join(v))


def set_of(*v):
    return tlv(0x31, b"".join(sorted(v)))


def intero(n, tag=2):
    return tlv(tag, n.to_bytes(n.bit_length() // 8 + 1, "big", signed=True))


def oid(testo):
    a = [int(x) for x in testo.split(".")]
    out = b""
    for x in [a[0] * 40 + a[1]] + a[2:]:
        b = [x & 127]
        while x > 127:
            x >>= 7
            b.append(128 | x & 127)
        out += bytes(reversed(b))
    return tlv(6, out)


def alg(o):
    return seq(oid(o), b"\x05\x00")


class RsaGrezza:
    """An RSA key (n, e, d) no library would make (n a prime, n with small factors, ...), to sign with: the arithmetic of
    RFC 8017 8.2.1, EMSA-PKCS1-v1_5 with SHA-256 or SHA-512. A test key: no protection of any kind."""
    INFO = {"sha256": "3031300d060960864801650304020105000420", "sha512": "3051300d060960864801650304020305000440"}
    _presta = None

    def __init__(self, n, ordine, e=65537):
        self.n, self.e, self.d = n, e, pow(e, -1, ordine)

    def public_key(self):
        return rsa.RSAPublicNumbers(self.e, self.n).public_key()

    def sign(self, dati, _padding, h):
        k = (self.n.bit_length() + 7) // 8
        t = bytes.fromhex(self.INFO[h.name]) + hashlib.new(h.name, dati).digest()
        m = b"\x00\x01" + b"\xff" * (k - 3 - len(t)) + b"\x00" + t
        return pow(int.from_bytes(m, "big"), self.d, self.n).to_bytes(k, "big")

    def certifica(self, builder):
        """`builder` signed by another RSA key, then the signature replaced: CertificateBuilder signs only with its own."""
        RsaGrezza._presta = RsaGrezza._presta or rsa.generate_private_key(65537, 2048)
        tbs = builder.sign(RsaGrezza._presta, hashes.SHA256()).tbs_certificate_bytes
        return x509.load_der_x509_certificate(seq(tbs, alg("1.2.840.113549.1.1.11"),
                                                  tlv(3, b"\x00" + self.sign(tbs, None, hashes.SHA256()))))


def data(secondi):
    return datetime.datetime.fromtimestamp(secondi, datetime.timezone.utc)


def certificato(nome, emittente=None, dal=0, fino=4102444800, ca=False, eku=(ExtendedKeyUsageOID.TIME_STAMPING,),
                eku_critico=True, chiave=None, lunghezza=None, altre=(), ku_ca=None, ku_firma=True, bc=True):
    """→ (key, certificate); emittente = (key, certificate), None = self-signed."""
    chiave = chiave or ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nome)])
    b = (x509.CertificateBuilder().subject_name(n).issuer_name(emittente[1].subject if emittente else n)
         .public_key(chiave.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(data(dal)).not_valid_after(data(fino))
         .add_extension(x509.KeyUsage(not ca and ku_firma, False, False, False, False, ca if ku_ca is None else ku_ca, ca, False, False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(chiave.public_key()), critical=False))
    if bc:
        b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=lunghezza), critical=True)
    if eku and not ca:
        b = b.add_extension(x509.ExtendedKeyUsage(list(eku)), critical=eku_critico)
    for e, critica in altre:
        b = b.add_extension(e, critical=critica)
    k = emittente[0] if emittente else chiave
    if isinstance(k, RsaGrezza):
        return chiave, k.certifica(b)
    return chiave, b.sign(k, None if isinstance(k, ed25519.Ed25519PrivateKey) else hashes.SHA256())


def der(c):
    return c.public_bytes(serialization.Encoding.DER)


def pem(*cc):
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in cc)


def tstinfo(impronta, quando, nome_hash="sha512", accuratezza=None, coda=b"", tempo=None):
    t = data(quando).strftime("%Y%m%d%H%M%SZ").encode() if tempo is None else tempo
    parti = [intero(1), oid("1.2.3.4"), seq(alg(SHA[nome_hash]), tlv(4, impronta)), intero(7), tlv(0x18, t)]
    if accuratezza is not None:
        parti.append(seq(intero(accuratezza)))
    return seq(*parti, coda)


def token(tst, tsa, certi=(), ess="v2", md=None, firma_xor=0, firmatari=1, includi=True, tipo=TSTINFO, econtent=TSTINFO, versione=3, tipo_ci="1.2.840.113549.1.7.2", crls=b"", ski=False,
          chiave=None, ess_di=None, non_firmati=b"", h="sha256", extra=(),
          contenuti=1, h_elenco=None, si_versione=None, altri_certi=()):
    """A time-stamp token (CMS SignedData) over `tst` by tsa = (key, certificate). ess: "v1", "v2", None, or the DER of
    the members of an ESSCertIDv2; extra: more signed attributes, DER."""
    k, c = tsa
    k = chiave or k
    bersaglio = der(ess_di or c)
    attributi = [seq(oid("1.2.840.113549.1.9.3"), set_of(oid(tipo))),
                 seq(oid("1.2.840.113549.1.9.4"), set_of(tlv(4, md or hashlib.new(h, tst).digest())))]
    if ess == "v2":
        attributi.append(seq(oid("1.2.840.113549.1.9.16.2.47"),
                             set_of(seq(seq(seq(tlv(4, hashlib.sha256(bersaglio).digest())))))))
    elif ess == "v1":
        attributi.append(seq(oid("1.2.840.113549.1.9.16.2.12"),
                             set_of(seq(seq(seq(tlv(4, hashlib.sha1(bersaglio).digest())))))))
    elif ess is not None:
        attributi.append(seq(oid("1.2.840.113549.1.9.16.2.47"), set_of(seq(seq(ess)))))
    attr = set_of(*attributi, *extra)
    H = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha512": hashes.SHA512}[h]()
    if isinstance(k, (rsa.RSAPrivateKey, RsaGrezza)):
        f, a = k.sign(attr, padding.PKCS1v15(), H), alg("1.2.840.113549.1.1.1")
    else:
        f, a = k.sign(attr, ec.ECDSA(hashes.SHA256())), seq(oid("1.2.840.10045.4.3.2"))
    f = f[:-1] + bytes([f[-1] ^ firma_xor])
    sid = (intero(3), tlv(0x80, c.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest)) if ski \
        else (intero(1), seq(c.issuer.public_bytes(), intero(c.serial_number)))
    if si_versione is not None:
        sid = (intero(si_versione), sid[1])
    si = seq(*sid, alg(SHA[h]), b"\xa0" + attr[1:], a, tlv(4, f), non_firmati)
    corpo = intero(versione) + set_of(alg(SHA[h_elenco or h])) + seq(oid(econtent), tlv(0xA0, tlv(4, tst) * contenuti))
    if includi or altri_certi:
        corpo += tlv(0xA0, b"".join(map(der, altri_certi or (c, *certi))))
    corpo += crls + tlv(0x31, si * firmatari)
    return seq(oid(tipo_ci), tlv(0xA0, seq(corpo)))


def risposta(tok, stato=0):
    return seq(seq(intero(stato)), tok)
