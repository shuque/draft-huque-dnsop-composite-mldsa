#!/usr/bin/env python3
"""Generator for composite ML-DSA-44 DNSSEC test vectors.

Python 3.9 syntax; needs dnspython, cryptography (with ML-DSA) and an
OpenSSL >= 3.5 command line tool (for deterministic ML-DSA signing).
"""

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import sys
from typing import Callable, Dict, List, NamedTuple, Optional, Union

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rdtypes.ANY.DNSKEY
import dns.rdtypes.ANY.RRSIG
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

# --------------------------------------------------------------------------
# Constants: the adjustable algorithm parameters
# --------------------------------------------------------------------------

MLDSA_SEED_LEN = 32
MLDSA_PUB_LEN = 1312
MLDSA_SIG_LEN = 2420
P384_SCALAR_LEN = 48
ED448_SEED_LEN = 57


class AlgParams(NamedTuple):
    number: int
    mnemonic: str
    ctx: bytes            # ML-DSA context string
    classical: str        # "p384" or "ed448"
    classical_ctx: bytes  # Ed448 context (empty)
    pub_len: int          # composite public key length
    sig_len: int          # composite signature length


ALGORITHMS: Dict[int, AlgParams] = {
    238: AlgParams(238, "MLDSA44-ECDSAP384SHA384",
                   b"DNSSEC-MLDSA44-ECDSAP384SHA384", "p384", b"",
                   MLDSA_PUB_LEN + 96, MLDSA_SIG_LEN + 96),
    239: AlgParams(239, "MLDSA44-ED448",
                   b"DNSSEC-MLDSA44-ED448", "ed448", b"",
                   MLDSA_PUB_LEN + 57, MLDSA_SIG_LEN + 114),
}

_CLASSICAL_SEED_LEN = {"p384": P384_SCALAR_LEN, "ed448": ED448_SEED_LEN}
_P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffff"
    "c7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)


# --------------------------------------------------------------------------
# Helpers and key derivation
# --------------------------------------------------------------------------

def int_to_fixed(n: int, length: int) -> bytes:
    """Big-endian n, left-padded with zero octets to exactly length."""
    return n.to_bytes(length, "big")


def derive(label: str, length: int) -> bytes:
    """SHAKE256 of the ASCII label, expanded to length octets."""
    return hashlib.shake_256(label.encode("ascii")).digest(length)


def _p384_public_xy(scalar: bytes) -> bytes:
    key = ec.derive_private_key(int.from_bytes(scalar, "big"),
                                ec.SECP384R1())
    nums = key.public_key().public_numbers()
    return int_to_fixed(nums.x, 48) + int_to_fixed(nums.y, 48)


def _classical_public(params: AlgParams, classical: bytes) -> bytes:
    if params.classical == "p384":
        return _p384_public_xy(classical)
    key = ed448.Ed448PrivateKey.from_private_bytes(classical)
    return key.public_key().public_bytes_raw()


class CompositeKey:
    """A composite key pair: ML-DSA-44 seed plus a classical private key."""

    def __init__(self, params: AlgParams, mldsa_seed: bytes,
                 classical: bytes):
        want = _CLASSICAL_SEED_LEN[params.classical]
        if len(mldsa_seed) != MLDSA_SEED_LEN or len(classical) != want:
            raise ValueError("bad component key length for %s"
                             % params.mnemonic)
        self.params = params
        self.mldsa_seed = mldsa_seed
        self.classical = classical

    @classmethod
    def from_seeds(cls, params: AlgParams, mldsa_seed: bytes,
                   classical: bytes) -> "CompositeKey":
        return cls(params, mldsa_seed, classical)

    @classmethod
    def example(cls, params: AlgParams) -> "CompositeKey":
        mldsa_seed = derive("%s ML-DSA example seed" % params.mnemonic,
                            MLDSA_SEED_LEN)
        label = "%s classical example key" % params.mnemonic
        if params.classical == "p384":
            scalar = int.from_bytes(derive(label, 64), "big")
            scalar = scalar % (_P384_ORDER - 1) + 1
            classical = int_to_fixed(scalar, P384_SCALAR_LEN)
        else:
            classical = derive(label, ED448_SEED_LEN)
        return cls(params, mldsa_seed, classical)

    @property
    def public_key(self) -> bytes:
        pq = mldsa.MLDSA44PrivateKey.from_seed_bytes(self.mldsa_seed)
        return (pq.public_key().public_bytes_raw()
                + _classical_public(self.params, self.classical))

    @property
    def private_key(self) -> bytes:
        return self.mldsa_seed + self.classical

    def private_key_file(self) -> str:
        return ("Private-key-format: v1.3\n"
                "Algorithm: %d (%s)\n"
                "PrivateKey: %s\n"
                % (self.params.number, self.params.mnemonic,
                   base64.b64encode(self.private_key).decode("ascii")))

    @classmethod
    def from_private_key_file(cls, params: AlgParams,
                              text: str) -> "CompositeKey":
        fields = {}
        for line in text.splitlines():
            if ":" in line:
                name, _, value = line.partition(":")
                fields[name.strip()] = value.strip()
        if fields.get("Private-key-format") != "v1.3":
            raise ValueError("unsupported private key format")
        if not fields.get("Algorithm", "").startswith(
                "%d " % params.number):
            raise ValueError("private key is not for algorithm %d"
                             % params.number)
        if "PrivateKey" not in fields:
            raise ValueError("private key file has no PrivateKey field")
        raw = base64.b64decode(fields["PrivateKey"])
        return cls(params, raw[:MLDSA_SEED_LEN], raw[MLDSA_SEED_LEN:])


# --------------------------------------------------------------------------
# OpenSSL helpers (deterministic ML-DSA)
# --------------------------------------------------------------------------

class OpenSSLError(Exception):
    pass


def find_openssl() -> str:
    """Return the OpenSSL binary to use ($OPENSSL, else "openssl").

    Raises OpenSSLError unless it reports itself as OpenSSL >= 3.5.
    """
    binary = os.environ.get("OPENSSL") or "openssl"
    try:
        out = subprocess.run([binary, "version"], capture_output=True,
                             text=True, check=False).stdout.strip()
    except OSError as exc:
        raise OpenSSLError("cannot run OpenSSL binary %r (need OpenSSL "
                           ">= 3.5): %s" % (binary, exc))
    match = re.match(r"OpenSSL (\d+)\.(\d+)", out)
    if not match or (int(match.group(1)), int(match.group(2))) < (3, 5):
        raise OpenSSLError("%s is not usable: need OpenSSL >= 3.5 for "
                           "deterministic ML-DSA, found %r"
                           % (binary, out or "no version output"))
    return binary


def _run(argv):
    res = subprocess.run(argv, capture_output=True, check=False)
    if res.returncode != 0:
        raise OpenSSLError("%s failed: %s" % (" ".join(argv[:3]),
                           res.stderr.decode("utf-8", "replace").strip()))


def mldsa_sign(seed: bytes, msg: bytes, ctx: bytes, openssl: str) -> bytes:
    """Deterministic pure ML-DSA-44 signature of msg with context ctx."""
    with tempfile.TemporaryDirectory() as tmp:
        keyf = os.path.join(tmp, "key.pem")
        msgf = os.path.join(tmp, "msg")
        sigf = os.path.join(tmp, "sig")
        with open(msgf, "wb") as fh:
            fh.write(msg)
        _run([openssl, "genpkey", "-algorithm", "ML-DSA-44",
              "-pkeyopt", "hexseed:" + seed.hex(), "-out", keyf])
        argv = [openssl, "pkeyutl", "-sign", "-inkey", keyf, "-rawin",
                "-in", msgf, "-out", sigf, "-pkeyopt", "deterministic:1"]
        if ctx:
            argv += ["-pkeyopt", "hexcontext-string:" + ctx.hex()]
        _run(argv)
        with open(sigf, "rb") as fh:
            return fh.read()


# --------------------------------------------------------------------------
# Component and composite signing / verification
# --------------------------------------------------------------------------

def classical_sign(params: AlgParams, classical: bytes,
                   msg: bytes) -> bytes:
    if params.classical == "p384":
        key = ec.derive_private_key(int.from_bytes(classical, "big"),
                                    ec.SECP384R1())
        der = key.sign(msg, ec.ECDSA(hashes.SHA384(),
                                     deterministic_signing=True))
        r, s = decode_dss_signature(der)
        return int_to_fixed(r, 48) + int_to_fixed(s, 48)
    return ed448.Ed448PrivateKey.from_private_bytes(classical).sign(msg)


def composite_sign(key: CompositeKey, msg: bytes, openssl: str) -> bytes:
    """Composite signature: sigPQ || sigT."""
    sig_pq = mldsa_sign(key.mldsa_seed, msg, key.params.ctx, openssl)
    sig_t = classical_sign(key.params, key.classical, msg)
    return sig_pq + sig_t


def composite_verify(params: AlgParams, public_key: bytes, msg: bytes,
                     sig: bytes) -> bool:
    """Verify with cryptography only; False (never an exception) on failure."""
    try:
        if len(public_key) != params.pub_len or len(sig) != params.sig_len:
            return False
        pk_pq, pk_t = public_key[:MLDSA_PUB_LEN], public_key[MLDSA_PUB_LEN:]
        sig_pq, sig_t = sig[:MLDSA_SIG_LEN], sig[MLDSA_SIG_LEN:]
        mldsa.MLDSA44PublicKey.from_public_bytes(pk_pq).verify(
            sig_pq, msg, context=params.ctx)
        if params.classical == "p384":
            pub = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP384R1(), b"\x04" + pk_t)
            der = encode_dss_signature(int.from_bytes(sig_t[:48], "big"),
                                       int.from_bytes(sig_t[48:], "big"))
            pub.verify(der, msg, ec.ECDSA(hashes.SHA384()))
        else:
            ed448.Ed448PublicKey.from_public_bytes(pk_t).verify(sig_t, msg)
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------
# Example inputs (fixed, published in the draft)
# --------------------------------------------------------------------------

OWNER = "example.com."
TTL = 3600
DNSKEY_FLAGS = 257
RRSET_LINES = ["example.com. 3600 IN MX 10 mail.example.com."]
RRSIG_LABELS = 2
RRSIG_EXPIRATION = 1440021600
RRSIG_INCEPTION = 1438207200
SIGNER = "example.com."
ARTWORK_INDENT = 13
ARTWORK_CHUNK = 54      # per line: 13 + 54 + 2 (closing " )") = 69


def _example_rdataset() -> dns.rdataset.Rdataset:
    rds = dns.rdataset.Rdataset(dns.rdataclass.IN, dns.rdatatype.MX, TTL)
    for line in RRSET_LINES:
        rds.add(dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.MX,
                                    line.split(None, 4)[4]))
    return rds


# --------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------

def make_dnskey(key: CompositeKey) -> dns.rdtypes.ANY.DNSKEY.DNSKEY:
    return dns.rdtypes.ANY.DNSKEY.DNSKEY(
        dns.rdataclass.IN, dns.rdatatype.DNSKEY, DNSKEY_FLAGS, 3,
        key.params.number, key.public_key)


def _rrsig_template(algorithm: int, key_tag: int, signature: bytes):
    return dns.rdtypes.ANY.RRSIG.RRSIG(
        dns.rdataclass.IN, dns.rdatatype.RRSIG, dns.rdatatype.MX,
        algorithm, RRSIG_LABELS, TTL, RRSIG_EXPIRATION, RRSIG_INCEPTION,
        key_tag, dns.name.from_text(SIGNER), signature)


def signed_data(rrsig_template, rrset) -> bytes:
    """M of RFC 4034 section 3.1.8.1 (names lowercased per 6.2).

    rrset is an RRset or a (name, rdataset) tuple. This is the only use
    of dnspython's private _make_rrsig_signature_data.
    """
    return dns.dnssec._make_rrsig_signature_data(rrset, rrsig_template)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _rrsig_text(rrsig) -> str:
    """One-line RRSIG RR; times are numeric (epoch), as in westerbaan."""
    return "%s %d IN RRSIG %s %d %d %d %d %d %d %s %s" % (
        OWNER, TTL, dns.rdatatype.to_text(rrsig.type_covered),
        rrsig.algorithm, rrsig.labels, rrsig.original_ttl,
        rrsig.expiration, rrsig.inception, rrsig.key_tag,
        rrsig.signer.to_text(), _b64(rrsig.signature))


def make_vector(key: CompositeKey, *, name: str, expect: str, reason: str,
                dnskey=None, sig_override: Union[None, bytes,
                                    Callable[[bytes], bytes]] = None,
                openssl: Optional[str] = None) -> dict:
    """Build one vector.

    dnskey replaces the DNSKEY published (and used for the key tag and
    DS); sig_override replaces the signature octets, either as bytes
    or as a callable taking this vector's M and returning them (so a
    defective signature can be made over the vector's own M). With neither, the
    vector's signature is regenerable from the seeds (deterministic).
    """
    if dnskey is None:
        dnskey = make_dnskey(key)
    tag = dns.dnssec.key_id(dnskey)
    owner = dns.name.from_text(OWNER)
    ds = dns.dnssec.make_ds(owner, dnskey, "SHA256")
    rds = _example_rdataset()
    template = _rrsig_template(key.params.number, tag, b"")
    msg = signed_data(template, (owner, rds))
    if sig_override is None:
        sig = composite_sign(key, msg, openssl or find_openssl())
    elif callable(sig_override):
        sig = sig_override(msg)
    else:
        sig = sig_override
    rrsig = _rrsig_template(key.params.number, tag, sig)
    return {
        "name": name,
        "algorithm": key.params.number,
        "expect": expect,
        "reason": reason,
        "mldsa_seed_hex": key.mldsa_seed.hex(),
        "classical_private_hex": key.classical.hex(),
        "private_key_file": key.private_key_file(),
        "dnskey": "%s %d IN DNSKEY %d %d %d %s" % (
            OWNER, TTL, dnskey.flags, dnskey.protocol, dnskey.algorithm,
            _b64(dnskey.key)),
        "ds": "%s %d IN DS %s" % (OWNER, TTL, ds.to_text().lower()),
        "rrset": list(RRSET_LINES),
        "rrsig": _rrsig_text(rrsig),
        "signed_data_hex": msg.hex(),
        "deterministic": sig_override is None
        and dnskey.key == key.public_key,
    }


def _negatives(key: CompositeKey, openssl: str) -> list:
    """(suffix, reason, sig_override, dnskey) for each negative vector."""
    p = key.params
    other = [q for n, q in sorted(ALGORITHMS.items()) if n != p.number][0]

    def parts(msg, ctx=None):
        sig_pq = mldsa_sign(key.mldsa_seed, msg,
                            p.ctx if ctx is None else ctx, openssl)
        return sig_pq, classical_sign(p, key.classical, msg)

    def flip(data, index):
        out = bytearray(data)
        out[index] ^= 0x01
        return bytes(out)

    def good(msg):
        return b"".join(parts(msg))

    # Index into the classical signature of the octet to corrupt: the
    # low-order octet of S.  For Ed448 (R || S, S little-endian) that is
    # octet 57; for P-384 (r || s, big-endian) it is the last octet.
    bad_idx = 57 if p.classical == "ed448" else -1
    short_key = dns.rdtypes.ANY.DNSKEY.DNSKEY(
        dns.rdataclass.IN, dns.rdatatype.DNSKEY, DNSKEY_FLAGS, 3,
        p.number, key.public_key[:-1])
    return [
        ("empty-ctx", "Section 4.2 step 4: ML-DSA half made with the empty "
         "context string (as for algorithm 18)",
         lambda m: parts(m, b"")[0] + parts(m)[1], None),
        ("other-ctx", "Section 4.2 step 4: ML-DSA half made with the context "
         "string of algorithm %d" % other.number,
         lambda m: parts(m, other.ctx)[0] + parts(m)[1], None),
        ("swapped", "Section 4.2 step 4: halves in the wrong order "
         "(sigT || sigPQ instead of sigPQ || sigT)",
         lambda m: (lambda pq, t: t + pq)(*parts(m)), None),
        ("bad-classical", "Section 4.2 step 5: classical half corrupted in "
         "its low-order octet (still well-formed), ML-DSA half valid",
         lambda m: (lambda pq, t: pq + flip(t, bad_idx))(*parts(m)),
         None),
        ("bad-mldsa", "Section 4.2 step 4: ML-DSA half corrupted, classical "
         "half valid",
         lambda m: (lambda pq, t: flip(pq, 0) + t)(*parts(m)), None),
        ("sig-short", "Section 4.2 step 1: signature length, one octet short",
         lambda m: good(m)[:-1], None),
        ("sig-long", "Section 4.2 step 1: signature length, one octet long",
         lambda m: good(m) + b"\x00", None),
        ("key-short", "Section 3: DNSKEY public key one octet short; the "
         "signature verifies under the full-length key", good, short_key),
    ]


def build_all(openssl: str) -> dict:
    algorithms = []
    vectors = []
    for num, p in sorted(ALGORITHMS.items()):
        algorithms.append({
            "number": num, "mnemonic": p.mnemonic,
            "ctx": p.ctx.decode("ascii"), "classical": p.classical,
            "pub_len": p.pub_len, "sig_len": p.sig_len})
        key = CompositeKey.example(p)
        vec = make_vector(
            key, name="%d-example" % num, expect="valid",
            reason="valid composite signature over the example RRset",
            openssl=openssl)
        rr = _rr_fields(vec)
        if not composite_verify(p, rr["dnskey"].key,
                                bytes.fromhex(vec["signed_data_hex"]),
                                rr["rrsig"].signature):
            raise RuntimeError("self-check failed for %s" % vec["name"])
        vectors.append(vec)
        for suffix, reason, override, dnskey in _negatives(key, openssl):
            neg = make_vector(
                key, name="%d-%s" % (num, suffix), expect="invalid",
                reason=reason, dnskey=dnskey, sig_override=override,
                openssl=openssl)
            rr = _rr_fields(neg)
            if composite_verify(p, rr["dnskey"].key,
                                bytes.fromhex(neg["signed_data_hex"]),
                                rr["rrsig"].signature):
                raise RuntimeError("negative %s verified" % neg["name"])
            vectors.append(neg)
    return {"format": 1, "algorithms": algorithms, "vectors": vectors}


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def _rr_fields(vec: dict) -> dict:
    def rd(rdtype, line):
        return dns.rdata.from_text(dns.rdataclass.IN, rdtype,
                                   line.split(None, 4)[4])
    return {"dnskey": rd(dns.rdatatype.DNSKEY, vec["dnskey"]),
            "ds": rd(dns.rdatatype.DS, vec["ds"]),
            "rrsig": rd(dns.rdatatype.RRSIG, vec["rrsig"])}


def _wrap(text: str, first_prefix: str, indent: int = ARTWORK_INDENT,
          chunk: int = ARTWORK_CHUNK) -> List[str]:
    pieces = [text[i:i + chunk] for i in range(0, len(text), chunk)]
    lines = [first_prefix + pieces[0]]
    lines += [" " * indent + piece for piece in pieces[1:]]
    return lines


def _artwork_private_key(vec: dict) -> List[str]:
    lines = vec["private_key_file"].splitlines()
    value = lines[2].split(": ", 1)[1]
    return lines[:2] + _wrap(value, "PrivateKey: ", indent=12)


def _artwork_algorithm(vec: dict) -> str:
    p = ALGORITHMS[vec["algorithm"]]
    rr = _rr_fields(vec)
    dnskey, ds, rrsig = rr["dnskey"], rr["ds"], rr["rrsig"]
    out = ["; Algorithm %d (%s)" % (p.number, p.mnemonic), ""]
    out += _artwork_private_key(vec) + [""]
    out += ["%s %d IN DNSKEY %d %d %d (" % (
        OWNER, TTL, dnskey.flags, dnskey.protocol, dnskey.algorithm)]
    out += _wrap(_b64(dnskey.key), " " * ARTWORK_INDENT)
    out[-1] += " )"
    out += [""]
    head = "%s %d IN DS %d %d %d (" % (OWNER, TTL, ds.key_tag,
                                       ds.algorithm, ds.digest_type)
    out += [head] + _wrap(ds.digest.hex(), " " * ARTWORK_INDENT)
    out[-1] += " )"
    out += ["", vec["rrset"][0], ""]
    out += ["%s %d IN RRSIG %s %d %d %d (" % (
        OWNER, TTL, dns.rdatatype.to_text(rrsig.type_covered),
        rrsig.algorithm, rrsig.labels, rrsig.original_ttl)]
    out += [" " * ARTWORK_INDENT + "%d %d %d %s" % (
        rrsig.expiration, rrsig.inception, rrsig.key_tag,
        rrsig.signer.to_text())]
    out += _wrap(_b64(rrsig.signature), " " * ARTWORK_INDENT)
    out[-1] += " )"
    return "\n".join(out) + "\n"


def section7_text(doc: dict) -> str:
    """Artwork for the draft: one block per positive vector.

    Each block starts with a line "; Algorithm N (MNEMONIC)"; blocks
    are separated by one blank line.
    """
    blocks = [_artwork_algorithm(v) for v in doc["vectors"]
              if v["expect"] == "valid"]
    return "\n".join(blocks)


def vectors_json_text(doc: dict) -> str:
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def write_outputs(doc: dict, out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "vectors.json"), "w",
              encoding="utf-8") as fh:
        fh.write(vectors_json_text(doc))
    with open(os.path.join(out_dir, "section7.txt"), "w",
              encoding="utf-8") as fh:
        fh.write(section7_text(doc))


def main(argv=None) -> int:
    default_out = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "vectors")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out-dir", default=default_out,
                    help="output directory (default: scripts/vectors)")
    args = ap.parse_args(argv)
    try:
        doc = build_all(find_openssl())
    except OpenSSLError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 1
    write_outputs(doc, args.out_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
