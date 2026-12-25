package dnstest

import (
	"bytes"
	"testing"
	"time"
)

// The example from RFC 6605, section 6.1.
func TestSignatureFormatMatchesRFC6605(t *testing.T) {
	key := MustRR("example.net. 3600 IN DNSKEY 257 3 13 GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==")
	ds := MustRR("example.net. 3600 IN DS 55648 13 2 b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17")
	a := MustRR("www.example.net. 3600 IN A 192.0.2.1")
	sig := MustRR("www.example.net. 3600 IN RRSIG A 13 3 3600 20100909100439 20100812100439 55648 example.net. qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==")

	if got := KeyTag(key.Data); got != 55648 {
		t.Errorf("key tag %d", got)
	}
	if !bytes.Equal(dsFor(key, digestSHA256).Data, ds.Data) {
		t.Error("wrong DS record")
	}
	if !verify([]RR{a}, sig, key) {
		t.Error("published signature does not verify")
	}
	a.Data[3]++
	if verify([]RR{a}, sig, key) {
		t.Error("changed record verifies")
	}
}

// The examples from RFC 6605, section 6.2 (P-384) and RFC 8080, section 6.1.
func TestPublishedSignatures(t *testing.T) {
	for _, x := range []struct{ key, record, sig string }{
		{"example.net. 3600 IN DNSKEY 257 3 14 xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40",
			"www.example.net. 3600 IN A 192.0.2.1",
			"www.example.net. 3600 IN RRSIG A 14 3 3600 20100909102025 20100812102025 10771 example.net. /L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuzWTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm"},
		{"example.com. 3600 IN DNSKEY 257 3 15 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
			"example.com. 3600 IN MX 10 mail.example.com.",
			"example.com. 3600 IN RRSIG MX 15 2 3600 1440021600 1438207200 3613 example.com. oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg=="},
	} {
		key, record, sig := MustRR(x.key), MustRR(x.record), MustRR(x.sig)
		if !verify([]RR{record}, sig, key) {
			t.Errorf("algorithm %d: published signature does not verify", key.Data[3])
		}
	}
}

func TestSignWithEveryAlgorithm(t *testing.T) {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, a := range []uint8{algRSASHA1, algRSASHA1NSEC3, algRSASHA256, algRSASHA512, algECDSAP256, algECDSAP384, algED25519} {
		k := NewKeyWith(MustName("example."), KSK, a)
		set := []RR{MustRR("a.example. A 1.2.3.4")}
		sig := k.Sign(set, from, from.AddDate(0, 1, 0))
		if !verify(set, sig, k.Record(0)) {
			t.Errorf("algorithm %d: signature does not verify", a)
		}
		set[0].Data[0]++
		if verify(set, sig, k.Record(0)) {
			t.Errorf("algorithm %d: changed record verifies", a)
		}
		set[0].Data[0]--

		// From a wildcard, any name has the same signature.
		sig = k.signLabels(set, 1, from, from.AddDate(0, 1, 0))
		if !verify([]RR{MustRR("b.example. A 1.2.3.4")}, sig, k.Record(0)) {
			t.Errorf("algorithm %d: wildcard signature does not verify", a)
		}
	}
}

func TestSign(t *testing.T) {
	k := NewKey(MustName("Example."), KSK)
	set := []RR{MustRR("*.b.example. MX 2 B."), MustRR("*.b.example. MX 1 a.")}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sig := k.Sign(set, from, from.AddDate(0, 1, 0))
	if sig.Data[3] != 2 {
		t.Errorf("labels = %d", sig.Data[3])
	}
	reversed := []RR{set[1], set[0]}
	if !verify(reversed, sig, k.Record(0)) {
		t.Error("signature does not verify")
	}
	if verify(set, sig, NewKey(k.Zone, KSK).Record(0)) {
		t.Error("signature verifies with another key")
	}
}
