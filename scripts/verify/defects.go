package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
)

// checkSingleDefect confirms that a negative vector contains exactly the
// defect its name claims, measured against the example vector ex of the same
// algorithm. p and m are the parsed vector and its signed data. On success it
// returns a short description of the defect that was confirmed.
func checkSingleDefect(v Vector, p *parsed, m []byte, ex Vector) (string, error) {
	prefix := fmt.Sprintf("%d-", v.Algorithm)
	if !strings.HasPrefix(v.Name, prefix) || ex.Algorithm != v.Algorithm {
		return "", fmt.Errorf("name %q does not match algorithm %d", v.Name, v.Algorithm)
	}
	kind := strings.TrimPrefix(v.Name, prefix)
	ep, err := parseVector(ex)
	if err != nil {
		return "", fmt.Errorf("example: %w", err)
	}
	em, err := SignedData(ep.rrsig, ep.rrset)
	if err != nil {
		return "", fmt.Errorf("example signed data: %w", err)
	}
	alg := p.alg

	// Everything except the claimed defect equals the example: the keys, the
	// RRset, and the RRSIG fields other than the signature (and, for
	// key-short, the key tag that follows from the changed DNSKEY).
	if v.MLDSASeedHex != ex.MLDSASeedHex || v.ClassicalPrivateHex != ex.ClassicalPrivateHex {
		return "", fmt.Errorf("component private keys differ from the example's")
	}
	if strings.Join(v.RRset, "\n") != strings.Join(ex.RRset, "\n") {
		return "", fmt.Errorf("RRset differs from the example's")
	}
	a, b := *p.rrsig, *ep.rrsig
	a.Signature, b.Signature = "", ""
	if kind == "key-short" {
		a.KeyTag = b.KeyTag
	}
	if a.String() != b.String() {
		return "", fmt.Errorf("RRSIG fields other than signature differ from the example's")
	}
	if kind != "key-short" {
		if v.DNSKEY != ex.DNSKEY || v.DS != ex.DS {
			return "", fmt.Errorf("DNSKEY or DS differs from the example's")
		}
		if !bytes.Equal(m, em) {
			return "", fmt.Errorf("signed data differs from the example's")
		}
	}
	if bytes.Equal(p.sig, ep.sig) {
		return "", fmt.Errorf("signature equals the example's")
	}

	// Split the example (always well formed) and, where the vector's own
	// lengths are correct, the vector.
	exPQ, exT := ep.sig[:mldsaSigLen], ep.sig[mldsaSigLen:]
	var sigPQ, sigT, pkPQ, pkT []byte
	if kind != "sig-short" && kind != "sig-long" && kind != "key-short" {
		var err error
		pkPQ, pkT, sigPQ, sigT, err = splitComposite(alg, p.pub, p.sig)
		if err != nil {
			return "", err
		}
	}

	switch kind {
	case "empty-ctx", "other-ctx":
		ctx := ""
		if kind == "other-ctx" {
			other := Alg238
			if alg.Number == 238 {
				other = Alg239
			}
			ctx = other.Ctx
		}
		if ctx == alg.Ctx {
			return "", fmt.Errorf("test context equals the algorithm's own")
		}
		if err := verifyPQ(pkPQ, m, sigPQ, ctx); err != nil {
			return "", fmt.Errorf("ML-DSA half does not verify under context %q: %w", ctx, err)
		}
		if verifyPQ(pkPQ, m, sigPQ, alg.Ctx) == nil {
			return "", fmt.Errorf("ML-DSA half also verifies under the correct context")
		}
		if !bytes.Equal(sigT, exT) {
			return "", fmt.Errorf("classical half differs from the example's")
		}
		if err := verifyClassical(alg, pkT, m, sigT); err != nil {
			return "", fmt.Errorf("classical half: %w", err)
		}
		seed, _ := hex.DecodeString(v.MLDSASeedHex)
		priv, _ := hex.DecodeString(v.ClassicalPrivateHex)
		regen := alg
		regen.Ctx = ctx
		want, err := Regenerate(regen, seed, priv, m)
		if err != nil {
			return "", fmt.Errorf("regenerate: %w", err)
		}
		if !bytes.Equal(want, p.sig) {
			return "", fmt.Errorf("deterministic regeneration with context %q does not reproduce the signature", ctx)
		}
		return fmt.Sprintf("ML-DSA half made with context %q, reproduced by regeneration; classical half is the example's", ctx), nil

	case "swapped":
		// sigT || sigPQ of the example.
		if !bytes.Equal(p.sig, append(append([]byte(nil), exT...), exPQ...)) {
			return "", fmt.Errorf("signature is not the example's sigT || sigPQ")
		}
		return "signature is the example's sigT || sigPQ", nil

	case "bad-classical", "bad-mldsa":
		n, first := bitDiff(p.sig, ep.sig)
		if n != 1 {
			return "", fmt.Errorf("signature differs from the example's in %d bits, want exactly 1", n)
		}
		pqErr := verifyPQ(pkPQ, m, sigPQ, alg.Ctx)
		tErr := verifyClassical(alg, pkT, m, sigT)
		if kind == "bad-classical" {
			if first < mldsaSigLen {
				return "", fmt.Errorf("flipped bit is at octet %d, inside the ML-DSA half", first)
			}
			if pqErr != nil {
				return "", fmt.Errorf("ML-DSA half should verify: %w", pqErr)
			}
			if tErr == nil {
				return "", fmt.Errorf("classical half should fail")
			}
			return "one bit flipped in the classical half; ML-DSA half verifies", nil
		}
		if first >= mldsaSigLen {
			return "", fmt.Errorf("flipped bit is at octet %d, inside the classical half", first)
		}
		if tErr != nil {
			return "", fmt.Errorf("classical half should verify: %w", tErr)
		}
		if pqErr == nil {
			return "", fmt.Errorf("ML-DSA half should fail")
		}
		return "one bit flipped in the ML-DSA half; classical half verifies", nil

	case "sig-short":
		// The data shows the example's signature with its last octet removed.
		if !bytes.Equal(p.sig, ep.sig[:len(ep.sig)-1]) {
			return "", fmt.Errorf("signature is not the example's with the last octet removed")
		}
		return "the example's signature with the last octet removed", nil

	case "sig-long":
		// The data shows the example's signature with one 0x00 octet appended.
		if !bytes.Equal(p.sig, append(append([]byte(nil), ep.sig...), 0x00)) {
			return "", fmt.Errorf("signature is not the example's with one 0x00 octet appended")
		}
		return "the example's signature with one 0x00 octet appended", nil

	case "key-short":
		// The data shows the example's key with its last octet removed.
		if !bytes.Equal(p.pub, ep.pub[:len(ep.pub)-1]) {
			return "", fmt.Errorf("public key is not the example's with the last octet removed")
		}
		if p.dnskey.KeyTag() == ep.dnskey.KeyTag() {
			return "", fmt.Errorf("key tag equals the example's")
		}
		k := *p.dnskey
		k.PublicKey = ep.dnskey.PublicKey
		if k.String() != ep.dnskey.String() {
			return "", fmt.Errorf("DNSKEY fields other than the public key differ from the example's")
		}
		if err := Verify(alg, ep.pub, m, p.sig); err != nil {
			return "", fmt.Errorf("signature should verify under the example's full key over this vector's M: %w", err)
		}
		return "the example's key with the last octet removed; signature valid under the full key", nil
	}
	return "", fmt.Errorf("unknown negative vector kind %q", kind)
}
