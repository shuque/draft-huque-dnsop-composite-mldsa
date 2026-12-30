import os
import re
import stat

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

import composite_vectors as cv

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures",
                       "westerbaan-05-sec7.txt")
SEED = bytes(range(32))


@pytest.fixture(scope="module")
def openssl():
    return cv.find_openssl()


def test_openssl_seed_matches_cryptography(openssl):
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        pem = os.path.join(tmp, "k.pem")
        subprocess.run([openssl, "genpkey", "-algorithm", "ML-DSA-44",
                        "-pkeyopt", "hexseed:" + SEED.hex(), "-out", pem],
                       check=True, capture_output=True)
        out = subprocess.run([openssl, "pkey", "-in", pem, "-pubout",
                              "-outform", "DER"], check=True,
                             capture_output=True).stdout
    expected = mldsa.MLDSA44PrivateKey.from_seed_bytes(SEED).public_key() \
        .public_bytes_raw()
    assert out.endswith(expected)


def _fixture_rrsig():
    with open(FIXTURE) as fh:
        text = fh.read()
    m = re.search(r"IN RRSIG (.*?\))", text, re.S)
    rdata_text = m.group(1).replace("(", " ").replace(")", " ")
    rrsig = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.RRSIG,
                                " ".join(rdata_text.split()))
    mx = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.MX,
                             "10 mail.example.com.")
    rds = dns.rdataset.from_rdata(3600, mx)
    return (dns.name.from_text("example.com."), rds), rrsig


def test_reproduces_westerbaan_rrsig(openssl):
    rrset, rrsig = _fixture_rrsig()
    msg = dns.dnssec._make_rrsig_signature_data(rrset, rrsig)
    assert len(rrsig.signature) == 2420
    assert cv.mldsa_sign(SEED, msg, b"", openssl) == rrsig.signature


def test_mldsa_ctx_separation(openssl):
    msg = b"hello"
    p238, p239 = cv.ALGORITHMS[238], cv.ALGORITHMS[239]
    sig = cv.mldsa_sign(SEED, msg, p238.ctx, openssl)
    pub = mldsa.MLDSA44PrivateKey.from_seed_bytes(SEED).public_key()
    pub.verify(sig, msg, context=p238.ctx)
    for other in (b"", p239.ctx):
        with pytest.raises(Exception):
            pub.verify(sig, msg, context=other)


@pytest.mark.parametrize("num", [238, 239])
def test_deterministic(num, openssl):
    key = cv.CompositeKey.example(cv.ALGORITHMS[num])
    assert (cv.composite_sign(key, b"m", openssl)
            == cv.composite_sign(key, b"m", openssl))


@pytest.mark.parametrize("num,privlen", [(238, 80), (239, 89)])
def test_sizes(num, privlen, openssl):
    p = cv.ALGORITHMS[num]
    key = cv.CompositeKey.example(p)
    sig = cv.composite_sign(key, b"m", openssl)
    assert len(key.public_key) == p.pub_len
    assert len(sig) == p.sig_len
    assert len(key.private_key) == privlen
    assert cv.composite_verify(p, key.public_key, b"m", sig)
    assert not cv.composite_verify(p, key.public_key, b"x", sig)


@pytest.mark.parametrize("num", [238, 239])
def test_private_key_file_round_trip(num):
    p = cv.ALGORITHMS[num]
    key = cv.CompositeKey.example(p)
    text = key.private_key_file()
    assert len(text.splitlines()) == 3
    lines = text.splitlines()
    assert lines[0] == "Private-key-format: v1.3"
    assert lines[1] == "Algorithm: %d (%s)" % (num, p.mnemonic)
    assert lines[2].startswith("PrivateKey: ")
    back = cv.CompositeKey.from_private_key_file(p, text)
    assert back.public_key == key.public_key


def test_example_keys_distinct():
    k238 = cv.CompositeKey.example(cv.ALGORITHMS[238])
    k239 = cv.CompositeKey.example(cv.ALGORITHMS[239])
    assert k238.mldsa_seed != k239.mldsa_seed
    assert SEED not in (k238.mldsa_seed, k239.mldsa_seed)


def test_int_to_fixed_pads():
    assert cv.int_to_fixed(1, 48) == b"\x00" * 47 + b"\x01"


def test_p384_leading_zero_scalar_stays_48_octets(openssl):
    p = cv.ALGORITHMS[238]
    scalar = b"\x00\x00" + b"\x11" * 46
    key = cv.CompositeKey.from_seeds(p, SEED, scalar)
    assert len(key.private_key) == 80
    assert len(cv.classical_sign(p, scalar, b"m")) == 96


def test_find_openssl_rejects_old(tmp_path, monkeypatch):
    stub = tmp_path / "fakessl"
    stub.write_text("#!/bin/sh\necho 'LibreSSL 3.3.6'\n")
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("OPENSSL", str(stub))
    with pytest.raises(cv.OpenSSLError) as exc:
        cv.find_openssl()
    assert str(stub) in str(exc.value)
    assert "3.5" in str(exc.value)


def test_verify_rejects_bad_lengths(openssl):
    p = cv.ALGORITHMS[238]
    key = cv.CompositeKey.example(p)
    sig = cv.composite_sign(key, b"m", openssl)
    assert cv.composite_verify(p, key.public_key, b"m", sig)
    assert not cv.composite_verify(p, key.public_key, b"m", sig[:-1])
    assert not cv.composite_verify(p, key.public_key + b"\x00", b"m", sig)


def test_private_key_file_missing_field():
    p = cv.ALGORITHMS[238]
    text = ("Private-key-format: v1.3\nAlgorithm: 238 (X)\n")
    with pytest.raises(ValueError, match="PrivateKey"):
        cv.CompositeKey.from_private_key_file(p, text)
