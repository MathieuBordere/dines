package dnstest

import (
	"crypto/sha1"
	"net/netip"
	"strings"
	"time"
)

// ProofCases check what may switch off validation for a domain. An attacker who
// gets the resolver to believe that signed.com is unsigned can forge all of it.
var ProofCases = append(denialCases(), []Case{
	{Name: "keys that cannot be fetched", Run: func(s *Session) {
		s.corrupt(signedAddr, func(m *Msg) {
			if m.Question[0].Type == TypeDNSKEY {
				m.Rcode, m.Answer, m.Authority = RcodeServFail, nil, nil
			}
		})
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
	}},
	{Name: "a root without keys", Final: true,
		// Set up in advance, as resolvers may fetch these keys when they start.
		Config: func(w *World, _ *ScenarioConfig) {
			(&Session{World: w}).corrupt(RootAddr, func(m *Msg) {
				if m.Question[0].Type == TypeDNSKEY {
					m.Answer = nil
				}
			})
		},
		Run: func(s *Session) {
			s.expectRcode("www.signed.com.", "A", RcodeServFail)
			s.expectRcode("www.victim.com.", "A", RcodeServFail)
		}},

	// An answer from a wildcard needs a proof that the name itself is missing.
	{Name: "NSEC a genuine wildcard", Run: func(s *Session) {
		s.wildcard(s.span("ns.signed.com.", "www.signed.com."))
		s.expectWildcard()
	}},
	{Name: "NSEC3 a genuine wildcard", Run: func(s *Session) {
		s.wildcard(nsec3(MustName("signed.com."), wildName, 0, -1, 1))
		s.expectWildcard()
	}},
	{Name: "a wildcard without a proof", Run: func(s *Session) {
		s.wildcard()
		s.expectRcode(wildName.String(), "A", RcodeServFail)
	}},
	{Name: "NSEC a wildcard with a proof for another name", Run: func(s *Session) {
		s.wildcard(s.span("signed.com.", "ns.signed.com."))
		s.expectRcode(wildName.String(), "A", RcodeServFail)
	}},
	{Name: "NSEC3 a wildcard with a proof for another name", Run: func(s *Session) {
		s.wildcard(nsec3(MustName("signed.com."), MustName("other.signed.com."), 0, -1, 1))
		s.expectRcode(wildName.String(), "A", RcodeServFail)
	}},
	{Name: "a missing type at an alias", Run: func(s *Session) {
		// An alias answers for every type, so its NSEC record denies none.
		proof := s.span("www.signed.com.", "x.signed.com.", TypeCNAME)
		s.corrupt(signedAddr, func(m *Msg) {
			if m.Question[0].Name.Equal(MustName("www.signed.com.")) {
				soa := s.signedSet(MustRR("signed.com. 3600 SOA ns. admin. 1 3600 600 864000 300"))
				m.Rcode, m.Answer, m.Authority = 0, nil, append(soa, s.signedSet(proof)...)
			}
		})
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
	}},
}...)

// wildName is answered from a wildcard.
var wildName = MustName("w.signed.com.")

// signedSet returns records of signed.com with their signature.
func (s *Session) signedSet(set ...RR) []RR {
	return append(set, s.keys["signed.com."].Sign(set, s.Start.Add(-time.Hour), s.Start.Add(signatureLife)))
}

// span returns an NSEC record.
func (s *Session) span(from, to string, types ...uint16) RR {
	data := append([]byte(MustName(to)), TypeBitmap(append([]uint16{TypeNSEC, TypeRRSIG}, types...)...)...)
	return RR{Name: MustName(from), Type: TypeNSEC, Class: ClassIN, TTL: 300, Data: data}
}

// wildcard makes signed.com answer for wildName from *.signed.com, with a proof.
func (s *Session) wildcard(proof ...RR) {
	set := []RR{{Name: wildName, Type: TypeA, Class: ClassIN, TTL: 300, Data: netip.MustParseAddr(signedWWW).AsSlice()}}
	sig := s.keys["signed.com."].signLabels(set, 2, s.Start.Add(-time.Hour), s.Start.Add(signatureLife))
	var authority []RR
	for _, rr := range proof {
		authority = append(authority, s.signedSet(rr)...)
	}
	s.corrupt(signedAddr, func(m *Msg) {
		if q := m.Question[0]; q.Name.Equal(wildName) && q.Type == TypeA {
			m.Rcode, m.Answer, m.Authority = 0, append(set[:1:1], sig), authority
		}
	})
}

func (s *Session) expectWildcard() {
	s.Helper()
	if m := s.expectA(wildName.String(), signedWWW); m.Flags&FlagAD == 0 {
		s.Errorf("the answer is not authenticated: %s", m)
	}
}

// denial describes a proof by com. that signed.com has no DS record.
type denial struct {
	name    string
	types   []uint16 // Of signed.com, according to the proof.
	covers  bool     // The proof spans the name instead of matching it. NSEC3 only.
	optOut  bool     // The span says that it may skip unsigned domains.
	damaged bool     // The signature is wrong.
	hash    byte     // The hash algorithm, if not SHA-1. NSEC3 only.
	flags   byte     // Flags that have no meaning. NSEC3 only.
	valid   bool
}

func denialCases() []Case {
	var out []Case
	for _, d := range []denial{
		{name: "a genuine proof", types: []uint16{TypeNS}, valid: true},
		{name: "a proof with a bad signature", types: []uint16{TypeNS}, damaged: true},
		// Without NS the record is about an ordinary name, not about a domain
		// that was handed over.
		{name: "a proof without NS", types: []uint16{TypeA}},
		// With SOA it comes from the child's side, which knows nothing of DS.
		{name: "a proof from the child", types: []uint16{TypeNS, TypeSOA}},
		// The parent admits that there is a DS record.
		{name: "a proof with DS", types: []uint16{TypeNS, TypeDS}},
		{name: "a proof with an unknown hash", types: []uint16{TypeNS}, hash: 2},
		{name: "a proof with unknown flags", types: []uint16{TypeNS}, flags: 2},
		{name: "a genuine opt-out", covers: true, optOut: true, valid: true},
		{name: "a span without opt-out", covers: true},
	} {
		for _, kind := range []string{"NSEC", "NSEC3"} {
			if (d.covers || d.hash != 0 || d.flags != 0) && kind == "NSEC" {
				continue
			}
			out = append(out, Case{Name: kind + " " + d.name, Run: func(s *Session) { s.unsign(kind, d) }})
		}
	}
	return out
}

// unsign removes the DS record of signed.com, puts a proof in its place and
// lets signed.com serve an unsigned, forged address.
func (s *Session) unsign(kind string, d denial) {
	com, name := s.keys["com."], MustName("signed.com.")
	sign := func(rr RR) []RR {
		sig := com.Sign([]RR{rr}, s.Start.Add(-time.Hour), s.Start.Add(signatureLife))
		if d.damaged {
			sig.Data[len(sig.Data)-1]++
		}
		return []RR{rr, sig}
	}
	proof := sign(d.nsec(name))
	if kind == "NSEC3" {
		proof = sign(d.nsec3(name))
		if d.covers {
			proof = append(proof, sign(nsec3(MustName("com."), MustName("com."), 0, 0, 1, TypeNS, TypeSOA, TypeDNSKEY, TypeRRSIG))...)
		}
	}
	s.corrupt(comAddr, func(m *Msg) {
		if !name.Contains(m.Question[0].Name) {
			return
		}
		var keep []RR
		if m.Question[0].Type == TypeDS {
			keep = sign(MustRR("com. 3600 SOA ns. admin. 1 3600 600 864000 300"))
			m.Answer = nil
		} else {
			keep = []RR{MustRR("signed.com. 3600 NS ns.signed.com.")}
		}
		m.Authority = append(keep, proof...)
	})
	fake := NewZone("signed.com.", nil, s.Start, "signed.com. NS ns.signed.com.", s.glue("ns.signed.com.", signedAddr), "www.signed.com. A "+forged)
	s.Set(signedAddr, Serve(fake.Answer))

	if !d.valid {
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
		return
	}
	// This shows that the flawed proofs are rejected for their flaw alone.
	if m := s.expectA("www.signed.com.", forged); m.Flags&FlagAD != 0 {
		s.Errorf("an unsigned answer is marked as authenticated: %s", m)
	}
}

func (d denial) nsec(name Name) RR {
	next := append([]byte("\x01a"), name...)
	return RR{Name: name, Type: TypeNSEC, Class: ClassIN, TTL: 300, Data: append(next, TypeBitmap(append([]uint16{TypeNSEC, TypeRRSIG}, d.types...)...)...)}
}

func (d denial) nsec3(name Name) RR {
	if d.covers {
		var flags byte
		if d.optOut {
			flags = 1
		}
		return nsec3(MustName("com."), name, flags, -1, 1)
	}
	rr := nsec3(MustName("com."), name, d.flags, 0, 1, append([]uint16{TypeRRSIG}, d.types...)...)
	if d.hash != 0 {
		rr.Data[0] = d.hash
	}
	return rr
}

// nsec3 returns a record of a zone whose span runs from the hash of name plus
// from, to that hash plus to. There is no salt and there are no iterations.
func nsec3(zone, name Name, flags byte, from, to int, types ...uint16) RR {
	shifted := func(by int) []byte {
		sum := sha1.Sum([]byte(name.Lower()))
		for i := len(sum) - 1; by != 0 && i >= 0; i-- {
			v := int(sum[i]) + by
			sum[i] = byte(v)
			by = v >> 8
		}
		return sum[:]
	}
	data := append([]byte{1, flags, 0, 0, 0, sha1.Size}, shifted(to)...)
	if len(types) > 0 {
		data = append(data, TypeBitmap(types...)...)
	}
	owner := MustName(strings.ToLower(base32hex.EncodeToString(shifted(from))) + "." + zone.String())
	return RR{Name: owner, Type: TypeNSEC3, Class: ClassIN, TTL: 300, Data: data}
}
