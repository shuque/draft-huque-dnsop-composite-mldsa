import json
import os
import subprocess
import sys

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import pytest

import composite_vectors as cv

SCRIPT = os.path.join(os.path.dirname(__file__), "..",
                      "composite_vectors.py")


@pytest.fixture(scope="module")
def openssl():
    return cv.find_openssl()


@pytest.fixture(scope="module")
def doc(openssl):
    return cv.build_all(openssl)


def _rdata(rdtype, text):
    return dns.rdata.from_text(dns.rdataclass.IN, rdtype, text)


def _rr_rdata(rdtype, line):
    """Rdata part of a one-line RR: owner ttl IN TYPE rdata..."""
    return _rdata(rdtype, line.split(None, 4)[4])


def _recompute_m(vec):
    rrsig = _rr_rdata(dns.rdatatype.RRSIG, vec["rrsig"])
    rds = dns.rdataset.Rdataset(dns.rdataclass.IN, dns.rdatatype.MX, 3600)
    for line in vec["rrset"]:
        rds.add(_rr_rdata(dns.rdatatype.MX, line))
    return cv.signed_data(rrsig, (dns.name.from_text("example.com."), rds))


def test_document_shape(doc):
    assert doc["format"] == 1
    assert [a["number"] for a in doc["algorithms"]] == [238, 239]
    assert doc["algorithms"][0]["ctx"] == "DNSSEC-MLDSA44-ECDSAP384SHA384"
    positives = [v for v in doc["vectors"] if v["expect"] == "valid"]
    assert [v["name"] for v in positives] == ["238-example",
                                              "239-example"]
    for v in positives:
        assert v["deterministic"] is True


def test_positive_vectors_verify(doc):
    for vec in doc["vectors"]:
        if vec["expect"] != "valid":
            continue
        params = cv.ALGORITHMS[vec["algorithm"]]
        dnskey = _rr_rdata(dns.rdatatype.DNSKEY, vec["dnskey"])
        rrsig = _rr_rdata(dns.rdatatype.RRSIG, vec["rrsig"])
        m = bytes.fromhex(vec["signed_data_hex"])
        assert m == _recompute_m(vec)
        assert len(dnskey.key) == params.pub_len
        assert len(rrsig.signature) == params.sig_len
        assert cv.composite_verify(params, dnskey.key, m, rrsig.signature)


def test_record_fields(doc):
    for vec in doc["vectors"]:
        num = vec["algorithm"]
        dnskey = _rr_rdata(dns.rdatatype.DNSKEY, vec["dnskey"])
        rrsig = _rr_rdata(dns.rdatatype.RRSIG, vec["rrsig"])
        ds = _rr_rdata(dns.rdatatype.DS, vec["ds"])
        tag = dns.dnssec.key_id(dnskey)
        assert (dnskey.algorithm, dnskey.flags, dnskey.protocol) \
            == (num, 257, 3)
        assert (rrsig.algorithm, rrsig.key_tag, rrsig.labels,
                rrsig.original_ttl) == (num, tag, 2, 3600)
        assert (rrsig.expiration, rrsig.inception) == (1440021600,
                                                       1438207200)
        assert str(rrsig.signer) == "example.com."
        assert (ds.key_tag, ds.algorithm, ds.digest_type) == (tag, num, 2)
        assert ds == dns.dnssec.make_ds(
            dns.name.from_text("example.com."), dnskey, "SHA256")
        for field in ("dnskey", "ds", "rrsig"):
            assert "\n" not in vec[field]


def test_mixed_case_same_signed_data(doc):
    vec = doc["vectors"][0]
    rrsig = _rr_rdata(dns.rdatatype.RRSIG, vec["rrsig"])
    upper_rrsig = rrsig.replace(signer=dns.name.from_text("Example.COM."))

    def m(owner, rdata_text, sig):
        rds = dns.rdataset.from_rdata(3600, _rdata(dns.rdatatype.MX,
                                                   rdata_text))
        return cv.signed_data(sig, (dns.name.from_text(owner), rds))

    assert m("EXAMPLE.COM.", "10 MAIL.Example.com.", upper_rrsig) \
        == m("example.com.", "10 mail.example.com.", rrsig) \
        == bytes.fromhex(vec["signed_data_hex"])


def test_make_vector_overrides(openssl):
    p = cv.ALGORITHMS[238]
    key = cv.CompositeKey.example(p)
    good = cv.make_vector(key, name="x", expect="valid", reason="r",
                          openssl=openssl)
    short = cv.make_vector(key, name="y", expect="invalid", reason="r",
                           sig_override=b"\x00" * 10, openssl=openssl)
    rrsig = _rr_rdata(dns.rdatatype.RRSIG, short["rrsig"])
    assert rrsig.signature == b"\x00" * 10
    assert short["deterministic"] is False
    assert good["deterministic"] is True
    other = cv.CompositeKey.example(cv.ALGORITHMS[239])
    wrong = cv.make_vector(key, name="z", expect="invalid", reason="r",
                           dnskey=cv.make_dnskey(other), openssl=openssl)
    assert wrong["dnskey"] != good["dnskey"]
    assert wrong["mldsa_seed_hex"] == good["mldsa_seed_hex"]


def _run_cli(out):
    subprocess.run([sys.executable, "-I", SCRIPT, "--out-dir", str(out)],
                   check=True, capture_output=True)


def test_reproducible(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    _run_cli(a)
    _run_cli(b)
    for fname in ("vectors.json", "section7.txt"):
        assert (a / fname).read_bytes() == (b / fname).read_bytes()
    text = (a / "vectors.json").read_text()
    assert text.endswith("}\n")
    assert json.loads(text)["format"] == 1


def test_artwork_width(tmp_path):
    _run_cli(tmp_path)
    text = (tmp_path / "section7.txt").read_text()
    lines = text.splitlines()
    assert max(len(line) for line in lines) <= 69
    heads = [ln for ln in lines if ln.startswith("; Algorithm ")]
    assert heads == ["; Algorithm 238 (MLDSA44-ECDSAP384SHA384)",
                     "; Algorithm 239 (MLDSA44-ED448)"]
    assert text.count("IN DNSKEY 257 3 238 (") == 1
    assert text.count("IN RRSIG MX 239 2 3600 (") == 1
