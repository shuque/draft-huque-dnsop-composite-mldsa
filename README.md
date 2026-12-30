# draft-huque-dnsop-composite-mldsa

Concatenated ML-DSA Composite Signature Algorithms for DNSSEC

This Internet-Draft defines two DNSSEC signature algorithms that pair
ML-DSA-44 with a classical algorithm (ECDSA P-384 or Ed448). A composite
signature is the concatenation of the two component signatures, and it is
valid only if both components verify.

The current version is on the IETF Datatracker:
https://datatracker.ietf.org/doc/draft-huque-dnsop-composite-mldsa/

## Building

The draft is written in xml2rfc v3 format. With
[xml2rfc](https://pypi.org/project/xml2rfc/) 3.x installed, run `make` to
build the text and HTML versions. References are fetched from
bib.ietf.org, so the build needs network access.

## Timings

`scripts/sigspeed.sh` produces the signing and verification timings used
in the draft's Computational Costs section, with `openssl speed` (OpenSSL
3.5 or later):

    sh scripts/sigspeed.sh [path-to-openssl] [seconds-per-test]

## Test vectors

`scripts/composite_vectors.py` generates the examples in Section 7 of the
draft (`scripts/vectors/section7.txt`) and the machine-readable test
vectors, including negative ones (`scripts/vectors/vectors.json`). It needs
Python 3.9 or later, dnspython, a version of cryptography that has
`cryptography.hazmat.primitives.asymmetric.mldsa` (tested with 50.0.0),
and the OpenSSL command-line tool, version 3.5 or later (set `OPENSSL` to its path if `openssl` on your
PATH is older or is LibreSSL):

    python3 scripts/composite_vectors.py

The tests are run with:

    python3 -m pytest scripts/tests

`scripts/verify` is an independent verifier written in Go. It checks every
vector in `vectors.json` and regenerates the deterministic signatures to
compare them. It needs Go 1.27 (it uses `crypto/mldsa`):

    cd scripts/verify && go run .
