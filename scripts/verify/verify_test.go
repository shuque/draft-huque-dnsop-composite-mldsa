package main

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/miekg/dns"
)

const vectorsPath = "../vectors/vectors.json"

func loadDoc(t *testing.T) Document {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestVectorsFile(t *testing.T) {
	doc := loadDoc(t)
	results := Check(doc)
	if len(results) != 18 {
		t.Fatalf("got %d results, want 18", len(results))
	}
	byName := map[string]Result{}
	for _, r := range results {
		byName[r.Name] = r
		if !r.OK {
			t.Errorf("FAIL %s: %s", r.Name, r.Msg)
		}
	}
	// Every negative must be rejected and show its single claimed defect.
	for _, n := range requiredNames() {
		r, ok := byName[n]
		if !ok {
			t.Errorf("no result for %s", n)
			continue
		}
		if strings.HasSuffix(n, "-example") {
			continue
		}
		if !strings.Contains(r.Msg, "rejected:") || !strings.Contains(r.Msg, "defect confirmed:") {
			t.Errorf("%s: result does not show a confirmed defect: %q", n, r.Msg)
		}
	}
	if code, reason := ExitStatus(results, doc); code != 0 {
		t.Errorf("Exit != 0 for the real vectors file: %s", reason)
	}
}

// cloneDoc copies a document deeply enough to modify its vectors.
func cloneDoc(doc Document) Document {
	out := doc
	out.Algorithms = append([]AlgInfo(nil), doc.Algorithms...)
	out.Vectors = make([]Vector, len(doc.Vectors))
	for i, v := range doc.Vectors {
		v.RRset = append([]string(nil), v.RRset...)
		out.Vectors[i] = v
	}
	return out
}

func vecIndex(t *testing.T, doc Document, name string) int {
	t.Helper()
	for i, v := range doc.Vectors {
		if v.Name == name {
			return i
		}
	}
	t.Fatalf("vector %s not found", name)
	return -1
}

// sigOf returns the decoded RRSIG signature of a vector.
func sigOf(t *testing.T, v Vector) []byte {
	t.Helper()
	p, err := parseVector(v)
	if err != nil {
		t.Fatalf("%s: %v", v.Name, err)
	}
	return p.sig
}

// withSig returns the vector with its RRSIG signature replaced.
func withSig(t *testing.T, v Vector, sig []byte) Vector {
	t.Helper()
	f := strings.Fields(v.RRSIG)
	if len(f) < 13 {
		t.Fatalf("%s: RRSIG has %d fields", v.Name, len(f))
	}
	v.RRSIG = strings.Join(f[:12], " ") + " " + base64.StdEncoding.EncodeToString(sig)
	return v
}

func resultFor(results []Result, name string) (Result, bool) {
	for _, r := range results {
		if r.Name == name {
			return r, true
		}
	}
	return Result{}, false
}

// TestDoctoredNegativesFail changes each negative so that it is still
// rejected but no longer has exactly the claimed defect. Each must FAIL.
func TestDoctoredNegativesFail(t *testing.T) {
	doc0 := loadDoc(t)
	garbage := func(n int) []byte { return bytes.Repeat([]byte{0xa5}, n) }
	type doctor struct {
		name string
		do   func(t *testing.T, v *Vector, ex Vector)
	}
	doctors := []doctor{
		{"238-empty-ctx", func(t *testing.T, v *Vector, ex Vector) {
			// ML-DSA half is garbage: rejected, but not made with the empty context.
			s := sigOf(t, *v)
			copy(s, garbage(mldsaSigLen))
			*v = withSig(t, *v, s)
		}},
		{"239-other-ctx", func(t *testing.T, v *Vector, ex Vector) {
			// Made with the empty context instead of the other composite's.
			e := sigOf(t, ex)
			s := sigOf(t, *v)
			copy(s[:mldsaSigLen], e[:mldsaSigLen]) // the example's own-context ML-DSA half
			*v = withSig(t, *v, s)
		}},
		{"238-swapped", func(t *testing.T, v *Vector, ex Vector) {
			s := sigOf(t, ex) // not swapped: the example's own halves, with a bit flipped
			s[0] ^= 1
			*v = withSig(t, *v, s)
		}},
		{"239-bad-classical", func(t *testing.T, v *Vector, ex Vector) {
			s := sigOf(t, *v)
			s[len(s)-2] ^= 1 // a second flipped bit
			*v = withSig(t, *v, s)
		}},
		{"238-bad-mldsa", func(t *testing.T, v *Vector, ex Vector) {
			s := sigOf(t, *v)
			s[len(s)-1] ^= 1 // flipped in the classical half as well
			*v = withSig(t, *v, s)
		}},
		{"238-sig-short", func(t *testing.T, v *Vector, ex Vector) {
			s := sigOf(t, *v)
			*v = withSig(t, *v, s[:len(s)-1]) // two octets short
		}},
		{"239-sig-long", func(t *testing.T, v *Vector, ex Vector) {
			s := sigOf(t, *v)
			s[len(s)-1] = 0x01 // appended octet is not 0x00
			*v = withSig(t, *v, s)
		}},
		{"239-key-short", func(t *testing.T, v *Vector, ex Vector) {
			*v = withSig(t, *v, sigOf(t, ex)) // example's signature, over a different M
		}},
		{"238-bad-classical", func(t *testing.T, v *Vector, ex Vector) {
			v.MLDSASeedHex = strings.Repeat("00", mldsaSeedLen) // wrong component key
		}},
		{"239-bad-mldsa", func(t *testing.T, v *Vector, ex Vector) {
			v.RRset = []string{"example.com. 3600 IN MX 20 mail.example.com."} // M changed
		}},
	}
	for _, d := range doctors {
		t.Run(d.name, func(t *testing.T) {
			doc := cloneDoc(doc0)
			i := vecIndex(t, doc, d.name)
			ex := doc.Vectors[vecIndex(t, doc, d.name[:3]+"-example")]
			d.do(t, &doc.Vectors[i], ex)
			results := Check(doc)
			r, ok := resultFor(results, d.name)
			if !ok {
				t.Fatal("no result")
			}
			if r.OK {
				t.Fatalf("doctored vector passed: %s", r.Msg)
			}
			if code, reason := ExitStatus(results, doc); code != 1 || reason == "" {
				t.Errorf("exit status %d, reason %q", code, reason)
			}
		})
	}
}

// TestRejectedButWrongDefect is the case from the review: an empty-ctx
// vector whose ML-DSA half is garbage is still rejected by Verify, yet the
// defect check must fail it, with a message saying so.
func TestRejectedButWrongDefect(t *testing.T) {
	doc := cloneDoc(loadDoc(t))
	i := vecIndex(t, doc, "238-empty-ctx")
	s := sigOf(t, doc.Vectors[i])
	copy(s, bytes.Repeat([]byte{0x5a}, mldsaSigLen))
	doc.Vectors[i] = withSig(t, doc.Vectors[i], s)
	p, err := parseVector(doc.Vectors[i])
	if err != nil {
		t.Fatal(err)
	}
	m, err := SignedData(p.rrsig, p.rrset)
	if err != nil {
		t.Fatal(err)
	}
	if Verify(p.alg, p.pub, m, p.sig) == nil {
		t.Fatal("garbage signature was accepted")
	}
	r, _ := resultFor(Check(doc), "238-empty-ctx")
	if r.OK || !strings.Contains(r.Msg, "claimed defect") {
		t.Errorf("want a defect FAIL, got %+v", r)
	}
}

func TestMissingNegativeFails(t *testing.T) {
	doc := cloneDoc(loadDoc(t))
	i := vecIndex(t, doc, "239-bad-mldsa")
	doc.Vectors = append(doc.Vectors[:i], doc.Vectors[i+1:]...)
	results := Check(doc)
	code, reason := ExitStatus(results, doc)
	if code != 1 || !strings.Contains(reason, "239-bad-mldsa") {
		t.Errorf("code %d, reason %q; want exit 1 naming 239-bad-mldsa", code, reason)
	}
	// Even with stale results, Exit alone must catch it.
	if code, reason := ExitStatus(nil, doc); code != 1 || !strings.Contains(reason, "239-bad-mldsa") {
		t.Errorf("stale results: code %d, reason %q", code, reason)
	}
}

func TestFormatAndAlgorithmEntriesRequired(t *testing.T) {
	doc := cloneDoc(loadDoc(t))
	doc.Format = 2
	if code, reason := ExitStatus(Check(doc), doc); code != 1 || !strings.Contains(reason, "format") {
		t.Errorf("format 2: code %d, reason %q", code, reason)
	}
	doc = cloneDoc(loadDoc(t))
	doc.Algorithms = doc.Algorithms[:1]
	results := Check(doc)
	if code, reason := ExitStatus(results, doc); code != 1 || reason == "" {
		t.Errorf("missing algorithms entry: code %d, reason %q", code, reason)
	}
	if code, _ := ExitStatus(nil, doc); code != 1 {
		t.Error("missing algorithms entry must fail Exit even with stale results")
	}
}

func TestPrivateKeyFileChecked(t *testing.T) {
	doc0 := loadDoc(t)
	mods := map[string]func(v *Vector){
		"version":   func(v *Vector) { v.PrivateKeyFile = strings.Replace(v.PrivateKeyFile, "v1.3", "v1.2", 1) },
		"algorithm": func(v *Vector) { v.PrivateKeyFile = strings.Replace(v.PrivateKeyFile, "238 (", "239 (", 1) },
		"mnemonic":  func(v *Vector) { v.PrivateKeyFile = strings.Replace(v.PrivateKeyFile, "ECDSAP384", "ECDSAP256", 1) },
		"key": func(v *Vector) {
			raw, _ := base64.StdEncoding.DecodeString(v.PrivateKeyFile[strings.Index(v.PrivateKeyFile, "PrivateKey: ")+12:])
			raw[0] ^= 1
			v.PrivateKeyFile = "Private-key-format: v1.3\nAlgorithm: 238 (MLDSA44-ECDSAP384SHA384)\nPrivateKey: " +
				base64.StdEncoding.EncodeToString(raw) + "\n"
		},
	}
	for name, mod := range mods {
		doc := cloneDoc(doc0)
		i := vecIndex(t, doc, "238-example")
		mod(&doc.Vectors[i])
		if r, _ := resultFor(Check(doc), "238-example"); r.OK {
			t.Errorf("%s: bad private_key_file accepted", name)
		}
	}
}

func TestSignedDataMatchesPython(t *testing.T) {
	doc := loadDoc(t)
	for _, v := range doc.Vectors {
		p, err := parseVector(v)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		m, err := SignedData(p.rrsig, p.rrset)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if got := hex.EncodeToString(m); got != v.SignedDataHex {
			t.Errorf("%s: M differs from signed_data_hex", v.Name)
		}
	}
}

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

func TestMixedCase(t *testing.T) {
	sig := func(signer string) *dns.RRSIG {
		return mustRR(t, "example.com. 3600 IN RRSIG MX 238 2 3600 1440021600 1438207200 1234 "+signer+" AAAA").(*dns.RRSIG)
	}
	mixed, err := SignedData(sig("Example.COM."),
		[]dns.RR{mustRR(t, "EXAMPLE.COM. 3600 IN MX 10 MAIL.Example.com.")})
	if err != nil {
		t.Fatal(err)
	}
	lower, err := SignedData(sig("example.com."),
		[]dns.RR{mustRR(t, "example.com. 3600 IN MX 10 mail.example.com.")})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mixed, lower) {
		t.Errorf("mixed-case M differs:\n%x\n%x", mixed, lower)
	}
}

func TestSortAndOriginalTTL(t *testing.T) {
	sig := mustRR(t, "example.com. 3600 IN RRSIG MX 238 2 3600 1440021600 1438207200 1234 example.com. AAAA").(*dns.RRSIG)
	a := mustRR(t, "example.com. 100 IN MX 20 b.example.com.")
	b := mustRR(t, "example.com. 100 IN MX 10 z.example.com.")
	m1, err := SignedData(sig, []dns.RR{a, b})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := SignedData(sig, []dns.RR{b, a})
	if err != nil {
		t.Fatal(err)
	}
	if len(m1) < 18+13+13+10+2 {
		t.Fatalf("M too short: %d octets", len(m1))
	}
	if !bytes.Equal(m1, m2) {
		t.Error("M depends on RRset order")
	}
	// 18 octets of RRSIG fields + 13 of signer name, then the first RR (MX 10).
	// Its TTL field sits after owner(13) + type(2) + class(2).
	off := 18 + 13 + 13 + 4
	if ttl := m1[off : off+4]; !bytes.Equal(ttl, []byte{0, 0, 0x0e, 0x10}) {
		t.Errorf("TTL in M is %x, want original TTL 3600", ttl)
	}
	if m1[18+13+13+10+1] != 10 {
		t.Error("RRs not sorted by canonical RDATA")
	}
}

func TestRSPadding(t *testing.T) {
	der, err := asn1.Marshal(struct{ R, S *big.Int }{big.NewInt(1), big.NewInt(1)})
	if err != nil {
		t.Fatal(err)
	}
	rs, err := asn1ToRS(der, p384CoordLen)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != p384SigLen {
		t.Fatalf("bad r||s length %d", len(rs))
	}
	if rs[47] != 1 || rs[95] != 1 {
		t.Errorf("bad r||s: len %d", len(rs))
	}
	for i, b := range rs {
		if b != 0 && i != 47 && i != 95 {
			t.Fatalf("nonzero padding at %d", i)
		}
	}
}

// ed448L is the order of the Ed448 base point (RFC 8032 section 5.2).
var ed448L, _ = new(big.Int).SetString(
	"3fffffffffffffffffffffffffffffffffffffffffffffffffffffff"+
		"7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3", 16)

func TestEd448RejectsHighS(t *testing.T) {
	doc := loadDoc(t)
	i := vecIndex(t, doc, "239-example")
	p, err := parseVector(doc.Vectors[i])
	if err != nil {
		t.Fatal(err)
	}
	m, err := SignedData(p.rrsig, p.rrset)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(Alg239, p.pub, m, p.sig); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if len(p.pub) != Alg239.PubLen || len(p.sig) != Alg239.SigLen {
		t.Fatalf("lengths pub %d sig %d", len(p.pub), len(p.sig))
	}
	pkT := p.pub[mldsaPubLen:]
	sigT := p.sig[mldsaSigLen:]
	if len(sigT) != ed448SigLen || len(pkT) != ed448PubLen {
		t.Fatalf("classical lengths sig %d pub %d", len(sigT), len(pkT))
	}
	if !ed448.Verify(pkT, m, sigT, "") {
		t.Fatal("ed448 baseline failed")
	}
	// sigT = R (57 octets) || S (57 octets, little-endian). S' = S + L is
	// the same scalar mod L but S' >= L, so RFC 8032 requires rejection.
	const half = ed448SigLen / 2
	le := func(b []byte) *big.Int { // little-endian to big.Int
		r := make([]byte, len(b))
		for i := range b {
			r[len(b)-1-i] = b[i]
		}
		return new(big.Int).SetBytes(r)
	}
	s := le(sigT[half:])
	if s.Cmp(ed448L) >= 0 {
		t.Fatal("baseline S is not reduced")
	}
	sPrime := new(big.Int).Add(s, ed448L)
	be := make([]byte, half)
	sPrime.FillBytes(be) // 57 octets; S+L < 2^447 so it fits
	bad := append([]byte(nil), sigT[:half]...)
	for i := half - 1; i >= 0; i-- {
		bad = append(bad, be[i])
	}
	if len(bad) != ed448SigLen {
		t.Fatalf("S' signature length %d", len(bad))
	}
	if ed448.Verify(pkT, m, bad, "") {
		t.Error("CIRCL accepted S' = S + L (S >= L)")
	}
	full := append(append([]byte(nil), p.sig[:mldsaSigLen]...), bad...)
	if Verify(Alg239, p.pub, m, full) == nil {
		t.Error("Verify accepted S' = S + L")
	}
}

func TestEmptyDocumentFails(t *testing.T) {
	if Exit(nil, Document{}) != 1 {
		t.Error("empty document should exit 1")
	}
}

func TestMissingPositiveFails(t *testing.T) {
	doc := loadDoc(t)
	var kept []Vector
	for _, v := range doc.Vectors {
		if v.Name != "239-example" {
			kept = append(kept, v)
		}
	}
	doc.Vectors = kept
	code, reason := ExitStatus(Check(doc), doc)
	if code != 1 || !strings.Contains(reason, "239-example") {
		t.Errorf("code %d, reason %q; want exit 1 naming 239-example", code, reason)
	}
}

func TestAlgorithmMismatchFails(t *testing.T) {
	doc := loadDoc(t)
	doc.Algorithms[0].Ctx = "other"
	results := Check(doc)
	if Exit(results, doc) != 1 {
		t.Error("ctx mismatch in algorithms should exit 1")
	}
}

func TestPositiveAcceptedNegativeRejected(t *testing.T) {
	doc := loadDoc(t)
	for i := range doc.Vectors {
		if doc.Vectors[i].Name == "238-example" {
			doc.Vectors[i].Expect = "invalid"
		}
		if doc.Vectors[i].Name == "238-swapped" {
			doc.Vectors[i].Expect = "valid"
		}
	}
	failed := map[string]bool{}
	for _, r := range Check(doc) {
		if !r.OK {
			failed[r.Name] = true
		}
	}
	if !failed["238-example"] || !failed["238-swapped"] {
		t.Errorf("expected both flipped vectors to FAIL, got %v", failed)
	}
}

func TestNonDeterministicPositiveFails(t *testing.T) {
	doc := loadDoc(t)
	results := Check(doc)
	for i := range doc.Vectors {
		if doc.Vectors[i].Name == "238-example" {
			doc.Vectors[i].Deterministic = false
		}
	}
	// Exit alone must catch it, even with results computed from the original file.
	if Exit(results, doc) != 1 {
		t.Error("Exit should be 1 when 238-example is not deterministic")
	}
	// And Check must report it as a FAIL.
	failed := false
	for _, r := range Check(doc) {
		if r.Name == "238-example" && !r.OK {
			failed = true
		}
	}
	if !failed {
		t.Error("Check should FAIL a valid vector that is not deterministic")
	}
}
