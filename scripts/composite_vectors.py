#!/usr/bin/env python3
"""Generator for composite ML-DSA-44 DNSSEC test vectors.

Python 3.9 syntax; needs dnspython, cryptography (with ML-DSA) and an
OpenSSL >= 3.5 command line tool (for deterministic ML-DSA signing).
"""

import base64
import hashlib
import os
import re
import subprocess
import tempfile
from typing import Dict, NamedTuple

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
