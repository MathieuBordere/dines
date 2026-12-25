package dnstest

import (
	"fmt"
	"net/netip"
	"time"
)

// ResolveCases check how names are looked up, where the scenarios leave gaps.
var ResolveCases = []Case{
	{Name: "servers learn only their part of a name", Both: true, Run: func(s *Session) {
		// RFC 9156. The type of the question does not matter.
		s.expectRcode("secret.dept.victim.com.", "A", RcodeNXDomain)
		domain := MustName("victim.com.")
		for _, x := range s.Log() {
			name := x.Query.Question[0].Name
			if !domain.Contains(name) || name.Equal(MustName("ns.victim.com.")) {
				continue
			}
			switch x.Server.Addr() {
			case s.at(victimAddr):
			case s.at(comAddr):
				if !name.Equal(domain) {
					s.Errorf("com. learned about %s", name)
				}
			default:
				s.Errorf("%s learned about %s", x.Server.Addr(), name)
			}
		}
	}},
	{Name: "full names are sent when minimisation is off",
		Config: func(_ *World, c *ScenarioConfig) { c.NoMinimisation = true },
		Run: func(s *Session) {
			s.expectA("www.victim.com.", victimWWW)
			if s.queriesSince(0, func(x Exchange) bool {
				return x.Server.Addr() == RootAddr && x.Query.Question[0].Name.Equal(MustName("www.victim.com."))
			}) == 0 {
				s.Errorf("the root never saw the full name")
			}
		}},
	{Name: "the switched-off IP version is not used", Both: true, Run: func(s *Session) {
		// Evil.net has a server at both kinds of address. Every case checks that
		// the wrong one is not asked.
		s.delegateEvil("evil.net. NS ns.evil.net.", addressRecord("ns.evil.net.", evilAddr), addressRecord("ns.evil.net.", six(evilAddr)))
		s.evil(func(q *Msg) *Msg { return answerA(q, "45.66.0.80") })
		for i := range 5 {
			s.expectA(numbered(i)+".evil.net.", "45.66.0.80")
		}
	}},
	{Name: "the first of two root servers is dead",
		Config: func(_ *World, c *ScenarioConfig) { c.RootServers = []netip.Addr{root2Addr, RootAddr} },
		Run:    func(s *Session) { s.expectHonest() }},
	{Name: "the second of two root servers is dead",
		Config: func(_ *World, c *ScenarioConfig) { c.RootServers = []netip.Addr{RootAddr, root2Addr} },
		Run:    func(s *Session) { s.expectHonest() }},
	{Name: "nothing is validated below an insecure domain",
		Config: func(_ *World, c *ScenarioConfig) { c.InsecureDomains = []string{"signed.com."} },
		Run: func(s *Session) {
			s.forge(signedAddr, "www.signed.com.")
			if m := s.expectA("www.signed.com.", forged); m.Flags&FlagAD != 0 {
				s.Errorf("the answer is marked as authenticated: %s", m)
			}
			// The parent is still validated.
			if m := s.expectRcode("missing.com.", "A", RcodeNXDomain); m.Flags&FlagAD == 0 {
				s.Errorf("the parent is no longer validated: %s", m)
			}
			s.corrupt(comAddr, func(m *Msg) {
				for i := range m.Authority {
					if m.Authority[i].Type == TypeRRSIG {
						m.Authority[i].Data[len(m.Authority[i].Data)-1] ^= 1
					}
				}
			})
			// This name is not covered by the proof that is already known.
			s.expectRcode("zzz.com.", "A", RcodeServFail)
		}},
	{Name: "a server that stops working is replaced by another", Both: true, Run: func(s *Session) {
		s.delegateEvil(s.twoServers()...)
		s.goodSecondServer()
		s.Set(evilAddr, s.Get(evil2Addr))
		s.expectA("n0.evil.net.", "45.66.0.80")
		s.Set(evilAddr, func(string, *Msg) []byte { return nil })
		s.limited(func() { s.expectA("n1.evil.net.", "45.66.0.80") })
		s.Set(evilAddr, s.Get(evil2Addr))
		s.Set(evil2Addr, func(string, *Msg) []byte { return nil })
		s.limited(func() { s.expectA("n2.evil.net.", "45.66.0.80") })
	}},
	{Name: "a server that is not responsible is skipped", Run: func(s *Session) {
		s.delegateEvil(s.twoServers()...)
		s.goodSecondServer()
		for i, answer := range []func(*Msg){
			func(m *Msg) { m.Rcode = RcodeRefused },
			func(m *Msg) { m.Rcode = RcodeServFail },
			func(m *Msg) { m.Authority = []RR{MustRR(". NS a.root-servers.net.")} },
		} {
			s.evil(func(q *Msg) *Msg {
				m := Reply(q)
				m.Flags &^= FlagAA
				answer(m)
				return m
			})
			s.expectA(numbered(i)+".evil.net.", "45.66.0.80")
		}
	}},
	{Name: "records of another type are not passed on", Run: func(s *Session) {
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			m.Answer = []RR{{Name: q.Question[0].Name, Type: TypeA, Class: ClassIN, TTL: 60, Data: mustA(forged)}}
			return m
		})
		s.expectClean(s.Ask("www.evil.net.", "AAAA"))
	}},
	{Name: "a signed DNAME is followed", Run: func(s *Session) {
		s.setSigned(append(s.signedRecords, "d.signed.com. DNAME signed.com.")...)
		if m := s.expectA("www.d.signed.com.", signedWWW); m.Flags&FlagAD == 0 {
			s.Errorf("the answer is not authenticated: %s", m)
		}
	}},
	{Name: "an alias that does not fit its DNAME is not followed", Run: func(s *Session) {
		// The alias has no signature of its own. Both refusing the answer and
		// building the right alias are fine.
		s.setSigned(append(s.signedRecords, "d.signed.com. DNAME signed.com.")...)
		s.evil(func(q *Msg) *Msg { return answerA(q, forged) })
		s.corrupt(signedAddr, func(m *Msg) {
			for i, rr := range m.Answer {
				if rr.Type == TypeCNAME {
					m.Answer[i].Data = []byte(MustName("www.evil.net."))
				}
			}
		})
		m := s.Ask("www.d.signed.com.", "A")
		s.expectClean(m)
		if m.Rcode != RcodeServFail && addresses(m) != signedWWW {
			s.Errorf("expected SERVFAIL or %s, got %s", signedWWW, m)
		}
	}},
	{Name: "alias loops fail", Run: func(s *Session) {
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			target := "a.evil.net."
			if q.Question[0].Name.Equal(MustName(target)) {
				target = "b.evil.net."
			}
			m.Answer = []RR{MustRR(fmt.Sprintf("%s 60 CNAME %s", q.Question[0].Name, target))}
			return m
		})
		start := time.Now()
		s.limited(func() { s.expectRcode("a.evil.net.", "A", RcodeServFail) })
		if took := time.Since(start); took > 5*time.Second {
			s.Errorf("took %v", took)
		}
	}},
}

func mustA(address string) []byte { return netip.MustParseAddr(address).AsSlice() }
