#!/bin/sh
# sigspeed.sh: single-core signing/verification timings for the DNSSEC
# algorithms relevant to draft-huque-dnsop-composite-mldsa, using
# "openssl speed". Composite times are the sum of the two components.
#
# Usage: sh sigspeed.sh [path-to-openssl] [seconds-per-test]
# Needs OpenSSL 3.5 or later for ML-DSA.

OPENSSL=${1:-openssl}
SECS=${2:-3}

echo "== host"
uname -srm
if command -v lscpu >/dev/null 2>&1; then
    lscpu | grep -E '^(Model name|Architecture|CPU\(s\)|Thread\(s\) per core):'
fi
if [ -r /proc/cpuinfo ]; then
    echo "SIMD: $(grep -o -w -E 'avx2|avx512f|avx512ifma' /proc/cpuinfo | sort -u | tr '\n' ' ')"
fi
echo "== openssl"
"$OPENSSL" version -a | head -3
echo "== ML-DSA support"
"$OPENSSL" list -signature-algorithms 2>/dev/null | grep -i 'ml-dsa' || echo "none found"
echo

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT

echo "== raw: classical"
"$OPENSSL" speed -seconds "$SECS" ecdsap256 ecdsap384 ed25519 ed448 2>/dev/null |
    grep ' bits ' | tee -a "$TMP"
echo "== raw: ML-DSA-44"
"$OPENSSL" speed -seconds "$SECS" ML-DSA-44 2>/dev/null |
    grep 'ML-DSA-44' | tee -a "$TMP"
echo

# The last two fields of each result line are sign/s and verify/s.
awk '
function us(rate) { return rate > 0 ? 1e6 / rate : 0 }
function row(name, sg, vf) { printf "%-30s %10.1f %10.1f\n", name, sg, vf }
/prime256v1|nistp256/ { s["p256"]=us($(NF-1)); v["p256"]=us($NF) }
/secp384r1|nistp384/ { s["p384"]=us($(NF-1)); v["p384"]=us($NF) }
/Ed25519/    { s["ed25519"]=us($(NF-1)); v["ed25519"]=us($NF) }
/Ed448/      { s["ed448"]=us($(NF-1)); v["ed448"]=us($NF) }
/ML-DSA-44/  { s["mldsa"]=us($(NF-1)); v["mldsa"]=us($NF) }
END {
    printf "%-30s %10s %10s\n", "== summary (microseconds)", "sign", "verify"
    row("13 ECDSAP256SHA256", s["p256"], v["p256"])
    row("14 ECDSAP384SHA384", s["p384"], v["p384"])
    row("15 ED25519", s["ed25519"], v["ed25519"])
    row("16 ED448", s["ed448"], v["ed448"])
    if (!("mldsa" in s)) { print "ML-DSA-44 result missing; composites not computed"; exit }
    row("18 ML-DSA-44", s["mldsa"], v["mldsa"])
    row("TBD1 MLDSA44-ECDSAP384SHA384", s["mldsa"]+s["p384"], v["mldsa"]+v["p384"])
    row("TBD2 MLDSA44-ED448", s["mldsa"]+s["ed448"], v["mldsa"]+v["ed448"])
    printf "%-30s %10.1f %10s\n", "dual 18+13 (signing only)", s["mldsa"]+s["p256"], "-"
}' "$TMP"
