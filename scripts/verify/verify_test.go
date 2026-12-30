package main

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"github.com/cloudflare/circl/sign/ed448"
	"math/big"
	"os"
	"testing"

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
	for _, r := range results {
		if !r.OK {
			t.Errorf("FAIL %s: %s", r.Name, r.Msg)
		}
	}
	if Exit(results, doc) != 0 {
		t.Error("Exit != 0 for the real vectors file")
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
	m2, _ := SignedData(sig, []dns.RR{b, a})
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
	rs, err := asn1ToRS(der, 48)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 96 || rs[47] != 1 || rs[95] != 1 {
		t.Errorf("bad r||s: len %d", len(rs))
	}
	for i, b := range rs {
		if b != 0 && i != 47 && i != 95 {
			t.Fatalf("nonzero padding at %d", i)
		}
	}
}

func TestEd448RejectsHighS(t *testing.T) {
	doc := loadDoc(t)
	for _, v := range doc.Vectors {
		if v.Name != "239-example" {
			continue
		}
		p, err := parseVector(v)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := SignedData(p.rrsig, p.rrset)
		pub, sig := p.pub, append([]byte(nil), p.sig...)
		if err := Verify(Alg239, pub, m, sig); err != nil {
			t.Fatalf("baseline: %v", err)
		}
		pkT := pub[1312:]
		sigT := sig[2420:]
		if !ed448.Verify(pkT, m, sigT, "") {
			t.Fatal("ed448 baseline failed")
		}
		bad := append([]byte(nil), sigT...)
		bad[113] ^= 0xff // top octet of S: S >= L
		if ed448.Verify(pkT, m, bad, "") {
			t.Error("CIRCL accepted S >= L")
		}
		return
	}
	t.Fatal("239-example not found")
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
	if Exit(Check(doc), doc) != 1 {
		t.Error("document without 239-example should exit 1")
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
