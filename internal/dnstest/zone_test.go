package dnstest

import (
	"slices"
	"testing"
	"time"
)

// The order in RFC 4034, section 6.1.
func TestCanonicalNameOrder(t *testing.T) {
	want := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.", "z.example.", `\001.z.example.`, "*.z.example.", `\200.z.example.`}
	var names []Name
	for _, s := range want {
		names = append(names, MustName(s))
	}
	slices.Reverse(names)
	slices.SortFunc(names, compareNames)
	for i, n := range names {
		if n.String() != want[i] {
			t.Errorf("position %d: %s, expected %s", i, n, want[i])
		}
	}
}

func TestZoneAnswers(t *testing.T) {
	now := time.Now()
	k := NewKey(MustName("z."), KSK)
	z := NewZone("z.", k, now, "a.z. A 1.1.1.1", "b.c.z. A 2.2.2.2", "d.z. NS ns.d.z.", "ns.d.z. A 3.3.3.3")
	ask := func(name string, typ uint16) *Msg {
		return z.Answer(&Msg{Question: []Question{{MustName(name), typ, ClassIN}}})
	}
	types := func(rrs []RR) string { return typeSet(rrs, true) }

	if m := ask("A.z.", TypeA); m.Rcode != 0 || types(m.Answer) != "A RRSIG(A)" || !verify(m.Answer[:1], m.Answer[1], k.Record(0)) {
		t.Errorf("positive: %s", m)
	}
	if m := ask("a.z.", TypeMX); m.Rcode != 0 || len(m.Answer) != 0 || types(m.Authority) != "NSEC RRSIG(NSEC) RRSIG(SOA) SOA" {
		t.Errorf("no data: %s", m)
	}
	if m := ask("c.z.", TypeA); m.Rcode != 0 {
		t.Errorf("empty non-terminal: %s", m)
	}
	if m := ask("bb.z.", TypeA); m.Rcode != RcodeNXDomain || m.Authority[2].Name != MustName("a.z.") || m.Authority[4].Name != MustName("z.") {
		t.Errorf("no name: %s", m)
	}
	if m := ask("x.d.z.", TypeA); m.Flags&FlagAA != 0 || types(m.Authority) != "NS NSEC RRSIG(NSEC)" || len(m.Additional) != 1 {
		t.Errorf("referral: %s", m)
	}
	if m := ask("d.z.", TypeDS); m.Flags&FlagAA == 0 || len(m.Answer) != 0 || types(m.Authority) != "NSEC RRSIG(NSEC) RRSIG(SOA) SOA" {
		t.Errorf("DS of an unsigned delegation: %s", m)
	}
	if m := ask("other.", TypeA); m.Rcode != RcodeRefused {
		t.Errorf("foreign name: %s", m)
	}
}
