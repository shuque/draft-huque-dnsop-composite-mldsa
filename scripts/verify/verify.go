package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"sort"
	"strings"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/miekg/dns"
)

// Alg holds the parameters of one composite algorithm. The values are
// taken from the draft (Tables 1 and 2 and Sections 3 and 4), not from the
// JSON input.
type Alg struct {
	Number    int
	Mnemonic  string
	Ctx       string // ML-DSA context string (Table 2)
	Classical string // "p384" or "ed448"
	PubLen    int
	SigLen    int
}

// Component sizes in octets (draft Sections 3 and 4).
const (
	mldsaPubLen  = 1312 // ML-DSA-44 public key
	mldsaSigLen  = 2420 // ML-DSA-44 signature
	mldsaSeedLen = 32   // ML-DSA-44 seed (xi)

	p384CoordLen  = 48               // P-384 field element / scalar
	p384PubLen    = 2 * p384CoordLen // x || y, no 0x04 prefix
	p384SigLen    = 2 * p384CoordLen // r || s
	p384PrivLen   = p384CoordLen
	ed448PrivLen  = ed448.SeedSize // 57
	ed448PubLen   = ed448.PublicKeySize
	ed448SigLen   = ed448.SignatureSize // 114
	formatVersion = 1
)

var (
	Alg238 = Alg{238, "MLDSA44-ECDSAP384SHA384", "DNSSEC-MLDSA44-ECDSAP384SHA384", "p384",
		mldsaPubLen + p384PubLen, mldsaSigLen + p384SigLen}
	Alg239 = Alg{239, "MLDSA44-ED448", "DNSSEC-MLDSA44-ED448", "ed448",
		mldsaPubLen + ed448PubLen, mldsaSigLen + ed448SigLen}
)

// privLen returns the classical private key length for the algorithm.
func (a Alg) privLen() int {
	if a.Classical == "p384" {
		return p384PrivLen
	}
	return ed448PrivLen
}

// LookupAlg returns the parameters for a composite algorithm number.
func LookupAlg(n int) (Alg, bool) {
	switch n {
	case 238:
		return Alg238, true
	case 239:
		return Alg239, true
	}
	return Alg{}, false
}

// AlgInfo is an "algorithms" entry of the JSON file.
type AlgInfo struct {
	Number    int    `json:"number"`
	Mnemonic  string `json:"mnemonic"`
	Ctx       string `json:"ctx"`
	Classical string `json:"classical"`
	PubLen    int    `json:"pub_len"`
	SigLen    int    `json:"sig_len"`
}

// Vector is one entry of the JSON file (the fields the verifier uses).
type Vector struct {
	Name                string   `json:"name"`
	Algorithm           int      `json:"algorithm"`
	Expect              string   `json:"expect"`
	Reason              string   `json:"reason"`
	MLDSASeedHex        string   `json:"mldsa_seed_hex"`
	ClassicalPrivateHex string   `json:"classical_private_hex"`
	DNSKEY              string   `json:"dnskey"`
	DS                  string   `json:"ds"`
	RRset               []string `json:"rrset"`
	RRSIG               string   `json:"rrsig"`
	PrivateKeyFile      string   `json:"private_key_file"`
	SignedDataHex       string   `json:"signed_data_hex"`
	Deterministic       bool     `json:"deterministic"`
}

// Document is the whole JSON file.
type Document struct {
	Format     int       `json:"format"`
	Algorithms []AlgInfo `json:"algorithms"`
	Vectors    []Vector  `json:"vectors"`
}

// Result is the outcome for one vector (or a file-level problem).
type Result struct {
	Name string
	OK   bool
	Msg  string
}

func (r Result) String() string {
	if r.OK {
		if r.Msg != "" {
			return fmt.Sprintf("PASS %s (%s)", r.Name, r.Msg)
		}
		return "PASS " + r.Name
	}
	return fmt.Sprintf("FAIL %s: %s", r.Name, r.Msg)
}

type parsed struct {
	alg    Alg
	dnskey *dns.DNSKEY
	ds     *dns.DS
	rrsig  *dns.RRSIG
	rrset  []dns.RR
	pub    []byte
	sig    []byte
}

func b64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
}

func parseOne[T dns.RR](s string) (T, error) {
	var zero T
	rr, err := dns.NewRR(s)
	if err != nil {
		return zero, err
	}
	t, ok := rr.(T)
	if !ok {
		return zero, fmt.Errorf("unexpected record type in %q", s)
	}
	return t, nil
}

// parseVector parses the presentation-format records of a vector. Parsing
// problems are file errors, not signature rejections.
func parseVector(v Vector) (*parsed, error) {
	alg, ok := LookupAlg(v.Algorithm)
	if !ok {
		return nil, fmt.Errorf("unknown algorithm %d", v.Algorithm)
	}
	p := &parsed{alg: alg}
	var err error
	if p.dnskey, err = parseOne[*dns.DNSKEY](v.DNSKEY); err != nil {
		return nil, fmt.Errorf("dnskey: %w", err)
	}
	if p.ds, err = parseOne[*dns.DS](v.DS); err != nil {
		return nil, fmt.Errorf("ds: %w", err)
	}
	// miekg/dns accepts the numeric (epoch seconds) inception and expiration
	// of the RRSIG presentation format directly.
	if p.rrsig, err = parseOne[*dns.RRSIG](v.RRSIG); err != nil {
		return nil, fmt.Errorf("rrsig: %w", err)
	}
	for _, s := range v.RRset {
		rr, err := dns.NewRR(s)
		if err != nil {
			return nil, fmt.Errorf("rrset: %w", err)
		}
		p.rrset = append(p.rrset, rr)
	}
	if p.pub, err = b64(p.dnskey.PublicKey); err != nil {
		return nil, fmt.Errorf("dnskey public key: %w", err)
	}
	if p.sig, err = b64(p.rrsig.Signature); err != nil {
		return nil, fmt.Errorf("rrsig signature: %w", err)
	}
	return p, nil
}

func wireName(name string) ([]byte, error) {
	buf := make([]byte, 256)
	n, err := dns.PackDomainName(strings.ToLower(name), buf, 0, nil, false)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// SignedData builds the data to be signed (RFC 4034 section 3.1.8.1): the
// RRSIG RDATA without the signature, then the RRset in canonical form
// (section 6.2: lowercased owner and embedded names, original TTL; section
// 6.3: sorted by canonical RDATA). Only RR types whose RDATA has no embedded
// names, or MX, are supported, and wildcard expansion is not.
func SignedData(rrsig *dns.RRSIG, rrset []dns.RR) ([]byte, error) {
	signer, err := wireName(rrsig.SignerName)
	if err != nil {
		return nil, fmt.Errorf("signer name: %w", err)
	}
	var m []byte
	m = binary.BigEndian.AppendUint16(m, rrsig.TypeCovered)
	m = append(m, rrsig.Algorithm, rrsig.Labels)
	m = binary.BigEndian.AppendUint32(m, rrsig.OrigTtl)
	m = binary.BigEndian.AppendUint32(m, rrsig.Expiration)
	m = binary.BigEndian.AppendUint32(m, rrsig.Inception)
	m = binary.BigEndian.AppendUint16(m, rrsig.KeyTag)
	m = append(m, signer...)

	type canon struct{ head, rdata []byte }
	var rrs []canon
	for _, rr := range rrset {
		h := rr.Header()
		if h.Rrtype != rrsig.TypeCovered || h.Class != dns.ClassINET {
			return nil, fmt.Errorf("RR %q is not class IN type %d", h.Name, rrsig.TypeCovered)
		}
		if got := dns.CountLabel(h.Name); got != int(rrsig.Labels) {
			return nil, fmt.Errorf("owner %q has %d labels, RRSIG says %d (wildcards unsupported)", h.Name, got, rrsig.Labels)
		}
		c := dns.Copy(rr)
		c.Header().Name = strings.ToLower(h.Name)
		c.Header().Ttl = rrsig.OrigTtl
		switch t := c.(type) {
		case *dns.MX:
			t.Mx = strings.ToLower(t.Mx)
		case *dns.A, *dns.AAAA, *dns.TXT:
		default:
			return nil, fmt.Errorf("RR type %s not supported by this verifier", dns.TypeToString[h.Rrtype])
		}
		buf := make([]byte, 65535)
		n, err := dns.PackRR(c, buf, 0, nil, false)
		if err != nil {
			return nil, err
		}
		owner, err := wireName(c.Header().Name)
		if err != nil {
			return nil, err
		}
		hl := len(owner) + 10
		rrs = append(rrs, canon{buf[:hl], buf[hl:n]})
	}
	sort.Slice(rrs, func(i, j int) bool { return bytes.Compare(rrs[i].rdata, rrs[j].rdata) < 0 })
	for _, r := range rrs {
		m = append(m, r.head...)
		m = append(m, r.rdata...)
	}
	return m, nil
}

func ed448Pub(pk []byte) (ed448.PublicKey, error) {
	if len(pk) != ed448.PublicKeySize {
		return nil, errors.New("bad Ed448 public key length")
	}
	return ed448.PublicKey(pk), nil
}

func p384Pub(pk []byte) (*ecdsa.PublicKey, error) {
	if len(pk) != p384PubLen {
		return nil, errors.New("bad P-384 public key length")
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P384(), append([]byte{4}, pk...))
}

// splitComposite checks the lengths (draft Section 4.2 step 1) and splits
// a composite key and signature into their halves.
func splitComposite(alg Alg, pub, sig []byte) (pkPQ, pkT, sigPQ, sigT []byte, err error) {
	if len(sig) != alg.SigLen {
		return nil, nil, nil, nil, fmt.Errorf("signature length %d, want %d", len(sig), alg.SigLen)
	}
	if len(pub) != alg.PubLen {
		return nil, nil, nil, nil, fmt.Errorf("public key length %d, want %d", len(pub), alg.PubLen)
	}
	return pub[:mldsaPubLen], pub[mldsaPubLen:], sig[:mldsaSigLen], sig[mldsaSigLen:], nil
}

// verifyPQ verifies the ML-DSA-44 half under the given context string.
func verifyPQ(pkPQ, msg, sigPQ []byte, ctx string) error {
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pkPQ)
	if err != nil {
		return fmt.Errorf("ML-DSA public key: %w", err)
	}
	if err := mldsa.Verify(pk, msg, sigPQ, &mldsa.Options{Context: ctx}); err != nil {
		return errors.New("ML-DSA verify failed")
	}
	return nil
}

// verifyClassical verifies the traditional half over the message.
func verifyClassical(alg Alg, pkT, msg, sigT []byte) error {
	switch alg.Classical {
	case "p384":
		key, err := p384Pub(pkT)
		if err != nil {
			return err
		}
		if len(sigT) != p384SigLen {
			return errors.New("bad P-384 signature length")
		}
		digest := sha512.Sum384(msg)
		r := new(big.Int).SetBytes(sigT[:p384CoordLen])
		s := new(big.Int).SetBytes(sigT[p384CoordLen:])
		if !ecdsa.Verify(key, digest[:], r, s) {
			return errors.New("ECDSA P-384 verify failed")
		}
	case "ed448":
		key, err := ed448Pub(pkT)
		if err != nil {
			return err
		}
		if len(sigT) != ed448SigLen {
			return errors.New("bad Ed448 signature length")
		}
		if !ed448.Verify(key, msg, sigT, "") {
			return errors.New("Ed448 verify failed")
		}
	default:
		return errors.New("unknown classical algorithm")
	}
	return nil
}

// Verify checks a composite signature (draft Section 4.2).
func Verify(alg Alg, pub, msg, sig []byte) error {
	pkPQ, pkT, sigPQ, sigT, err := splitComposite(alg, pub, sig)
	if err != nil {
		return err
	}
	if err := verifyPQ(pkPQ, msg, sigPQ, alg.Ctx); err != nil {
		return err
	}
	return verifyClassical(alg, pkT, msg, sigT)
}

// asn1ToRS converts an ASN.1 ECDSA signature to r || s with each value
// left-padded to n octets.
func asn1ToRS(der []byte, n int) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing data after ECDSA signature")
	}
	if sig.R.BitLen() > 8*n || sig.S.BitLen() > 8*n {
		return nil, errors.New("ECDSA value too large")
	}
	out := make([]byte, 2*n)
	sig.R.FillBytes(out[:n])
	sig.S.FillBytes(out[n:])
	return out, nil
}

// Regenerate makes the deterministic composite signature from the seeds.
func Regenerate(alg Alg, mldsaSeed, classical, msg []byte) ([]byte, error) {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), mldsaSeed)
	if err != nil {
		return nil, err
	}
	sigPQ, err := sk.SignDeterministic(msg, &mldsa.Options{Context: alg.Ctx})
	if err != nil {
		return nil, err
	}
	var sigT []byte
	switch alg.Classical {
	case "p384":
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), classical)
		if err != nil {
			return nil, err
		}
		digest := sha512.Sum384(msg)
		der, err := key.Sign(nil, digest[:], crypto.SHA384) // RFC 6979
		if err != nil {
			return nil, err
		}
		if sigT, err = asn1ToRS(der, p384CoordLen); err != nil {
			return nil, err
		}
	case "ed448":
		if len(classical) != ed448PrivLen {
			return nil, errors.New("bad Ed448 seed length")
		}
		sigT = ed448.Sign(ed448.NewKeyFromSeed(classical), msg, "")
	default:
		return nil, errors.New("unknown classical algorithm")
	}
	return append(sigPQ, sigT...), nil
}

// checkAlgorithms checks the file format version and compares the file's
// "algorithms" entries with the hardcoded parameters. It returns a FAIL
// result for each problem, including a missing entry for 238 or 239.
func checkAlgorithms(doc Document) []Result {
	var out []Result
	if doc.Format != formatVersion {
		out = append(out, Result{"format", false, fmt.Sprintf("format %d, want %d", doc.Format, formatVersion)})
	}
	seen := map[int]bool{}
	for _, a := range doc.Algorithms {
		want, ok := LookupAlg(a.Number)
		if !ok {
			out = append(out, Result{"algorithms", false, fmt.Sprintf("unknown algorithm %d", a.Number)})
			continue
		}
		seen[a.Number] = true
		if a.Mnemonic != want.Mnemonic || a.Ctx != want.Ctx || a.Classical != want.Classical ||
			a.PubLen != want.PubLen || a.SigLen != want.SigLen {
			out = append(out, Result{"algorithms", false,
				fmt.Sprintf("entry for %d disagrees with the draft: %+v", a.Number, a)})
		}
	}
	for _, a := range []Alg{Alg238, Alg239} {
		if !seen[a.Number] {
			out = append(out, Result{"algorithms", false, fmt.Sprintf("no entry for algorithm %d", a.Number)})
		}
	}
	return out
}

// checkPrivateKeyFile checks the private_key_file field against the draft's
// Private Key Format section: a BIND-style file whose PrivateKey field is
// the ML-DSA-44 seed followed by the classical private key.
func checkPrivateKeyFile(v Vector, alg Alg, seed, priv []byte) error {
	var format, algLine, key string
	for _, line := range strings.Split(v.PrivateKeyFile, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Private-key-format:"):
			format = strings.TrimSpace(strings.TrimPrefix(line, "Private-key-format:"))
		case strings.HasPrefix(line, "Algorithm:"):
			algLine = strings.TrimSpace(strings.TrimPrefix(line, "Algorithm:"))
		case strings.HasPrefix(line, "PrivateKey:"):
			key = strings.TrimSpace(strings.TrimPrefix(line, "PrivateKey:"))
		}
	}
	if format != "v1.3" {
		return fmt.Errorf("private key file: Private-key-format %q, want v1.3", format)
	}
	if want := fmt.Sprintf("%d (%s)", alg.Number, alg.Mnemonic); algLine != want {
		return fmt.Errorf("private key file: Algorithm %q, want %q", algLine, want)
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return fmt.Errorf("private key file: PrivateKey: %v", err)
	}
	if !bytes.Equal(raw, append(append([]byte(nil), seed...), priv...)) {
		return errors.New("private key file: PrivateKey is not mldsa seed || classical private key of this vector")
	}
	return nil
}

func checkVector(v Vector, ex *Vector) Result {
	fail := func(f string, a ...any) Result { return Result{v.Name, false, fmt.Sprintf(f, a...)} }
	if v.Expect != "valid" && v.Expect != "invalid" {
		return fail("bad expect %q", v.Expect)
	}
	p, err := parseVector(v)
	if err != nil {
		return fail("%v", err)
	}
	if int(p.dnskey.Algorithm) != p.alg.Number || int(p.rrsig.Algorithm) != p.alg.Number {
		return fail("DNSKEY/RRSIG algorithm does not match vector algorithm %d", p.alg.Number)
	}
	if tag := p.dnskey.KeyTag(); p.rrsig.KeyTag != tag {
		return fail("RRSIG key tag %d does not match DNSKEY key tag %d", p.rrsig.KeyTag, tag)
	}
	if want, err := hex.DecodeString(strings.ToLower(p.ds.Digest)); err != nil {
		return fail("DS digest: %v", err)
	} else if got := p.dnskey.ToDS(dns.SHA256); got == nil || p.ds.KeyTag != p.dnskey.KeyTag() ||
		!strings.EqualFold(got.Digest, hex.EncodeToString(want)) {
		return fail("DS does not match DNSKEY")
	}
	seed, err1 := hex.DecodeString(v.MLDSASeedHex)
	priv, err2 := hex.DecodeString(v.ClassicalPrivateHex)
	if err1 != nil || err2 != nil || len(seed) != mldsaSeedLen || len(priv) != p.alg.privLen() {
		return fail("bad private key hex")
	}
	if err := checkPrivateKeyFile(v, p.alg, seed, priv); err != nil {
		return fail("%v", err)
	}
	m, err := SignedData(p.rrsig, p.rrset)
	if err != nil {
		return fail("signed data: %v", err)
	}
	if hex.EncodeToString(m) != strings.ToLower(v.SignedDataHex) {
		return fail("signed_data_hex differs from independently built M (lengths %d vs %d)",
			len(m), len(v.SignedDataHex)/2)
	}
	verr := Verify(p.alg, p.pub, m, p.sig)
	if v.Expect == "valid" && verr != nil {
		return fail("valid vector rejected: %v", verr)
	}
	if v.Expect == "invalid" {
		if verr == nil {
			return fail("invalid vector accepted (%s)", v.Reason)
		}
		if ex == nil {
			return fail("rejected (%v), but the defect cannot be checked: no example vector", verr)
		}
		defect, derr := checkSingleDefect(v, p, m, *ex)
		if derr != nil {
			return fail("rejected (%v), but the claimed defect is not what the vector contains: %v", verr, derr)
		}
		return Result{v.Name, true, "rejected: " + verr.Error() + "; defect confirmed: " + defect}
	}
	if !v.Deterministic {
		return fail("valid vector is not marked deterministic; regeneration cannot be checked")
	}
	sig, err := Regenerate(p.alg, seed, priv, m)
	if err != nil {
		return fail("regenerate: %v", err)
	}
	if !bytes.Equal(sig, p.sig) {
		return fail("regenerated signature differs from published signature")
	}
	return Result{v.Name, true, "verified; regenerated signature identical"}
}

// negativeSuffixes are the negative vector names, "<N>-<suffix>".
var negativeSuffixes = []string{
	"empty-ctx", "other-ctx", "swapped", "bad-classical", "bad-mldsa",
	"sig-short", "sig-long", "key-short",
}

// requiredNames lists the 18 vector names that must be present.
func requiredNames() []string {
	var names []string
	for _, a := range []Alg{Alg238, Alg239} {
		names = append(names, fmt.Sprintf("%d-example", a.Number))
		for _, s := range negativeSuffixes {
			names = append(names, fmt.Sprintf("%d-%s", a.Number, s))
		}
	}
	return names
}

// missingNames returns the required vector names absent from the document.
func missingNames(doc Document) []string {
	have := map[string]bool{}
	for _, v := range doc.Vectors {
		have[v.Name] = true
	}
	var out []string
	for _, n := range requiredNames() {
		if !have[n] {
			out = append(out, n)
		}
	}
	return out
}

// Check verifies every vector in the document. Each negative vector must be
// rejected and must contain exactly the defect its name claims, measured
// against the example vector of the same algorithm.
func Check(doc Document) []Result {
	results := checkAlgorithms(doc)
	examples := map[int]*Vector{}
	for i, v := range doc.Vectors {
		if v.Name == fmt.Sprintf("%d-example", v.Algorithm) && examples[v.Algorithm] == nil {
			examples[v.Algorithm] = &doc.Vectors[i]
		}
	}
	for _, v := range doc.Vectors {
		r := checkVector(v, examples[v.Algorithm])
		if r.OK && v.Name != fmt.Sprintf("%d-example", v.Algorithm) {
			// Negative vectors are named by defect; the data must say so too.
			if v.Expect != "invalid" {
				r = Result{v.Name, false, "negative vector is not marked invalid"}
			}
		}
		results = append(results, r)
	}
	for _, n := range missingNames(doc) {
		results = append(results, Result{n, false, "required vector is missing"})
	}
	return results
}

// ExitStatus returns the process exit status for a set of results and, when
// it is nonzero, the reason.
func ExitStatus(results []Result, doc Document) (int, string) {
	if len(doc.Vectors) == 0 {
		return 1, "no vectors"
	}
	if doc.Format != formatVersion {
		return 1, fmt.Sprintf("format %d, want %d", doc.Format, formatVersion)
	}
	for _, a := range []Alg{Alg238, Alg239} {
		found := false
		for _, e := range doc.Algorithms {
			if e.Number == a.Number {
				found = true
			}
		}
		if !found {
			return 1, fmt.Sprintf("no algorithms entry for %d", a.Number)
		}
	}
	if missing := missingNames(doc); len(missing) > 0 {
		return 1, "missing required vectors: " + strings.Join(missing, ", ")
	}
	for _, r := range results {
		if !r.OK {
			return 1, fmt.Sprintf("%s: %s", r.Name, r.Msg)
		}
	}
	for _, a := range []Alg{Alg238, Alg239} {
		found := false
		for _, v := range doc.Vectors {
			if v.Name == fmt.Sprintf("%d-example", a.Number) && v.Algorithm == a.Number && v.Expect == "valid" && v.Deterministic {
				found = true
			}
		}
		if !found {
			return 1, fmt.Sprintf("positive vector %d-example is missing, not valid, or not deterministic", a.Number)
		}
	}
	return 0, ""
}

// Exit returns the process exit status for a set of results.
func Exit(results []Result, doc Document) int {
	code, _ := ExitStatus(results, doc)
	return code
}

// bitDiff returns the number of differing bits between equal-length slices
// and the index of the first differing octet (-1 if none).
func bitDiff(a, b []byte) (n, first int) {
	first = -1
	for i := range a {
		if d := a[i] ^ b[i]; d != 0 {
			if first < 0 {
				first = i
			}
			n += bits.OnesCount8(d)
		}
	}
	return n, first
}
