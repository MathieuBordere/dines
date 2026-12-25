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
	if !bytes.Equal(dsFor(key).Data, ds.Data) {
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
