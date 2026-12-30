import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.dnssec
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    encode_dss_signature,
)

import composite_vectors as cv

SUFFIXES = ["example", "empty-ctx", "other-ctx", "swapped", "bad-classical",
            "bad-mldsa", "sig-short", "sig-long", "key-short"]


@pytest.fixture(scope="module")
def doc():
    return cv.build_all(cv.find_openssl())


def _fields(vec):
    return cv._rr_fields(vec)


def _by_name(doc):
    return {v["name"]: v for v in doc["vectors"]}


def _pq_ok(params, key, msg, sig):
    try:
        mldsa.MLDSA44PublicKey.from_public_bytes(
            key[:cv.MLDSA_PUB_LEN]).verify(
                sig[:cv.MLDSA_SIG_LEN], msg, context=params.ctx)
        return True
    except Exception:
        return False


def _classical_ok(params, key, msg, sig):
    pk_t, sig_t = key[cv.MLDSA_PUB_LEN:], sig[cv.MLDSA_SIG_LEN:]
    try:
        if params.classical == "p384":
            pub = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP384R1(), b"\x04" + pk_t)
            pub.verify(encode_dss_signature(
                int.from_bytes(sig_t[:48], "big"),
                int.from_bytes(sig_t[48:], "big")),
                msg, ec.ECDSA(hashes.SHA384()))
        else:
            ed448.Ed448PublicKey.from_public_bytes(pk_t).verify(sig_t, msg)
        return True
    except Exception:
        return False


def test_negative_names(doc):
    want = ["%d-%s" % (n, s) for n in (238, 239) for s in SUFFIXES]
    assert [v["name"] for v in doc["vectors"]] == want
    assert len(doc["vectors"]) == 18


def test_negative_metadata(doc):
    for v in doc["vectors"]:
        if v["name"].endswith("-example"):
            assert v["expect"] == "valid" and v["deterministic"]
        else:
            assert v["expect"] == "invalid" and not v["deterministic"]
            assert v["reason"].startswith("Section ")
            assert "\n" not in v["reason"]
            v["reason"].encode("ascii")


def test_negatives_fail(doc):
    for v in doc["vectors"]:
        if v["expect"] != "invalid":
            continue
        rr = _fields(v)
        p = cv.ALGORITHMS[v["algorithm"]]
        assert not cv.composite_verify(
            p, rr["dnskey"].key, bytes.fromhex(v["signed_data_hex"]),
            rr["rrsig"].signature), v["name"]


def test_signed_data_is_own_m(doc):
    pos = _by_name(doc)
    for v in doc["vectors"]:
        n = v["algorithm"]
        if v["name"].endswith("-key-short"):
            assert v["signed_data_hex"] != pos["%d-example" % n][
                "signed_data_hex"]
        else:
            assert v["signed_data_hex"] == pos["%d-example" % n][
                "signed_data_hex"]


def test_single_defect(doc):
    vecs = _by_name(doc)
    for n in (238, 239):
        p = cv.ALGORITHMS[n]
        for suffix in ("empty-ctx", "other-ctx", "bad-classical",
                       "bad-mldsa"):
            v = vecs["%d-%s" % (n, suffix)]
            rr = _fields(v)
            key, sig = rr["dnskey"].key, rr["rrsig"].signature
            msg = bytes.fromhex(v["signed_data_hex"])
            assert len(sig) == p.sig_len
            pq, cl = _pq_ok(p, key, msg, sig), _classical_ok(p, key, msg,
                                                             sig)
            if suffix == "bad-classical":
                assert pq and not cl
            else:
                assert cl and not pq
        v = vecs["%d-key-short" % n]
        rr = _fields(v)
        assert len(rr["dnskey"].key) == p.pub_len - 1
        assert rr["rrsig"].key_tag == dns.dnssec.key_id(rr["dnskey"])
        sig = rr["rrsig"].signature
        msg = bytes.fromhex(v["signed_data_hex"])
        full = cv.CompositeKey.example(p).public_key
        assert cv.composite_verify(p, full, msg, sig)


def test_swapped_and_lengths(doc):
    vecs = _by_name(doc)
    for n in (238, 239):
        p = cv.ALGORITHMS[n]
        good = _fields(vecs["%d-example" % n])["rrsig"].signature
        sw = _fields(vecs["%d-swapped" % n])["rrsig"].signature
        assert sw == good[cv.MLDSA_SIG_LEN:] + good[:cv.MLDSA_SIG_LEN]
        assert len(sw) == p.sig_len
        short = _fields(vecs["%d-sig-short" % n])["rrsig"].signature
        long_ = _fields(vecs["%d-sig-long" % n])["rrsig"].signature
        assert short == good[:-1] and long_ == good + b"\x00"


ED448_L = 2**446 - int("13818066809895115352007386748515426880336692"
                       "474882178609894547503885")


def test_bad_classical_flip_offsets(doc):
    vecs = _by_name(doc)
    for n, offset in ((238, 2515), (239, 2420 + 57)):
        good = _fields(vecs["%d-example" % n])["rrsig"].signature
        bad = _fields(vecs["%d-bad-classical" % n])["rrsig"].signature
        diffs = [i for i in range(len(good)) if good[i] != bad[i]]
        assert diffs == [offset]
        assert good[offset] ^ bad[offset] == 0x01
    # Ed448: S must still be a canonical scalar (< L), so that the
    # signature fails the verification equation, not the range check.
    s_octets = bad[2420 + 57:]
    assert int.from_bytes(s_octets, "little") < ED448_L


def test_section7_matches_working_tree(doc):
    vdir = cv.os.path.join(cv.os.path.dirname(cv.os.path.abspath(
        cv.__file__)), "vectors")
    with open(cv.os.path.join(vdir, "section7.txt"), "rb") as fh:
        assert cv.section7_text(doc).encode("utf-8") == fh.read()


def test_vectors_json_matches_working_tree(doc):
    vdir = cv.os.path.join(cv.os.path.dirname(cv.os.path.abspath(
        cv.__file__)), "vectors")
    with open(cv.os.path.join(vdir, "vectors.json"), "rb") as fh:
        assert cv.vectors_json_text(doc).encode("utf-8") == fh.read()
