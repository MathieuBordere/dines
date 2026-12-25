package dnstest

import (
	"encoding/binary"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// Case is a situation and the behaviour required of the resolver. Each one gets
// a fresh resolver and World.
type Case struct {
	Name string
	Run  func(*Session)

	// Config changes the configuration of the resolver. It may be nil.
	Config func(*World, *ScenarioConfig)
	// Final marks cases that leave the resolver unusable on purpose.
	Final bool
	// Both adds the same case with name servers that use IPv6.
	Both bool

	ipv6 bool
}

// World returns the simulated internet for a case.
func (c Case) World() *World { return NewWorld(RandomStart(), c.ipv6) }

// Settings returns the configuration for a case in a World.
func (c Case) Settings(w *World) ScenarioConfig {
	config := ScenarioConfig{
		Start:        w.Start,
		RootServers:  []netip.Addr{w.at(RootAddr)},
		TrustAnchors: []string{w.Root.Anchor()},
		NoIPv4:       w.ipv6,
		NoIPv6:       !w.ipv6,
		NoPrivate:    true,
	}
	if c.Config != nil {
		c.Config(w, &config)
	}
	w.config = &config
	return config
}

// Host is the resolver under test and the clock it lives by.
type Host struct {
	Resolve Subject
	Sleep   func(time.Duration)
	// CPU returns the processor time that the resolver has used so far.
	CPU func() time.Duration
	// Program is nil when the resolver is a function inside a test.
	Program Program
}

// Cases lists all cases, with the group in front of the name.
func Cases() []Case {
	var out []Case
	for _, g := range []struct {
		name  string
		cases []Case
	}{
		{"resolve", ResolveCases}, {"algorithm", AlgorithmCases}, {"client", ClientCases}, {"format", FormatCases}, {"cache", CacheCases}, {"rootkey", RootKeyCases},
		{"transport", TransportCases}, {"proof", ProofCases}, {"attack", Attacks}, {"load", LoadCases},
	} {
		for _, c := range g.cases {
			c.Name = g.name + "/" + strings.ReplaceAll(c.Name, " ", "-")
			out = append(out, c)
			if c.Both {
				c.Name, c.ipv6 = c.Name+"-over-IPv6", true
				out = append(out, c)
			}
		}
	}
	return out
}

const (
	// workLimit bounds the outgoing queries caused by one malicious question.
	// Honest questions here need fewer than 20.
	workLimit = 150

	// referralLimit bounds the queries for a name with a referral at each label,
	// and labelLimit those for a name with many labels in one zone.
	referralLimit = 80
	labelLimit    = 50

	// patience is the longest a client should wait when servers misbehave. Most
	// clients give up or retry elsewhere before that.
	patience = 15 * time.Second

	// cpuLimit bounds the processor time spent on one malicious question. The
	// attacks cost many seconds in a resolver without limits.
	cpuLimit = time.Second
)

// Attacks are the cases with hostile servers.
var Attacks = []Case{
	{Name: "honest world", Both: true, Run: func(s *Session) { s.expectHonest() }},

	// Forged replies.
	{Name: "reply with another ID", Run: func(s *Session) {
		s.corrupt(victimAddr, func(m *Msg) { m.ID++ })
		s.expectRcode("www.victim.com.", "A", RcodeServFail)
	}},
	{Name: "reply to another question", Run: func(s *Session) {
		s.corrupt(victimAddr, func(m *Msg) { m.Question = []Question{{MustName("other.com."), TypeA, ClassIN}} })
		s.expectRcode("www.victim.com.", "A", RcodeServFail)
	}},
	{Name: "reply without the QR flag", Run: func(s *Session) {
		s.corrupt(victimAddr, func(m *Msg) { m.Flags &^= FlagQR })
		s.expectRcode("www.victim.com.", "A", RcodeServFail)
	}},
	{Name: "unpredictable query IDs", Both: true, Run: func(s *Session) {
		for i := range 60 {
			s.Ask(fmt.Sprintf("n%d.victim.com.", i), "A")
		}
		seen, last, steps := map[uint16]bool{}, uint16(0), 0
		log := s.Log()
		for _, x := range log {
			if d := int16(x.Query.ID - last); d >= -16 && d <= 16 {
				steps++
			}
			seen[x.Query.ID], last = true, x.Query.ID
		}
		if len(seen) < len(log)*9/10 || steps > len(log)/10 {
			s.Errorf("%d queries used %d IDs, %d of them close to the previous one", len(log), len(seen), steps)
		}
	}},

	// Servers that speak for names they do not own.
	{Name: "poison in the additional section", Run: poison(func(m *Msg, bad RR) { m.Additional = append(m.Additional, bad) })},
	{Name: "poison in the answer section", Run: poison(func(m *Msg, bad RR) { m.Answer = append(m.Answer, bad) })},
	{Name: "poison in the authority section", Run: poison(func(m *Msg, bad RR) {
		m.Authority = append(m.Authority, MustRR("victim.com. NS ns.evil.net."), MustRR("com. NS ns.evil.net."), MustRR(". NS ns.evil.net."))
		m.Additional = append(m.Additional, MustRR("ns.evil.net. A "+evilAddr.String()), bad)
	})},
	{Name: "alias with a forged target", Run: func(s *Session) {
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			m.Answer = []RR{MustRR("www.evil.net. CNAME www.victim.com."), MustRR("www.victim.com. A " + forged)}
			return m
		})
		s.expectA("www.evil.net.", victimWWW)
		s.expectHonest()
	}},
	{Name: "alias to a signed name with a forged target", Run: func(s *Session) {
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			m.Answer = []RR{MustRR("www.evil.net. CNAME www.signed.com."), MustRR("www.signed.com. A " + forged)}
			return m
		})
		s.expectA("www.evil.net.", signedWWW)
		s.expectHonest()
	}},
	{Name: "DNAME above the zone", Run: func(s *Session) {
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			m.Answer = []RR{MustRR("net. DNAME evil.net."), MustRR("www.evil.net. CNAME www.evil.evil.net."), MustRR("www.evil.evil.net. A " + forged)}
			return m
		})
		s.Ask("www.evil.net.", "A")
		before := s.evilQueries()
		s.expectRcode("missing.net.", "A", RcodeNXDomain)
		if s.evilQueries() > before {
			s.Errorf("the forged DNAME for net. was used")
		}
		s.expectHonest()
	}},
	{Name: "referral to a parent or sibling zone", Run: func(s *Session) {
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			m.Flags &^= FlagAA
			zone := "victim.com."
			if strings.HasPrefix(q.Question[0].Name.String(), "up") {
				zone = "net."
			}
			m.Authority = []RR{MustRR(zone + " NS ns.evil.net.")}
			m.Additional = []RR{MustRR(s.glue("ns.evil.net.", evilAddr))}
			return m
		})
		s.limited(func() {
			s.expectRcode("up.evil.net.", "A", RcodeServFail)
			s.expectRcode("side.evil.net.", "A", RcodeServFail)
		})
		s.expectHonest()
	}},
	{Name: "denial of a zone it does not own", Run: func(s *Session) {
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			m.Rcode = RcodeNXDomain
			m.Authority = []RR{MustRR("com. SOA ns. admin. 1 3600 600 864000 86400")}
			return m
		})
		s.Ask("www.evil.net.", "A")
		s.expectHonest()
	}},
	{Name: "ghost domain", Run: func(s *Session) {
		// After the parent drops a domain, its server must not keep it alive.
		serve := func(q *Msg) *Msg {
			m := Reply(q)
			ns := MustRR("evil.net. 86400 NS ns.evil.net.")
			glue := MustRR("ns.evil.net. 86400 A " + evilAddr.String())
			switch q.Question[0].Type {
			case TypeNS:
				m.Answer, m.Additional = []RR{ns}, []RR{glue}
			case TypeA:
				m.Answer = []RR{{Name: q.Question[0].Name, Type: TypeA, Class: ClassIN, TTL: 60, Data: evilAddr.AsSlice()}}
				m.Authority, m.Additional = []RR{ns}, []RR{glue}
			}
			return m
		}
		s.evil(serve)
		s.expectA("www.evil.net.", evilAddr.String())
		s.delegateEvil() // Without records, the delegation is gone.
		for i := range 30 {
			s.Sleep(6 * time.Hour)
			s.Ask(fmt.Sprintf("n%d.evil.net.", i), "A")
			s.Ask("evil.net.", "NS")
		}
		s.expectRcode("again.evil.net.", "A", RcodeNXDomain)
	}},

	// Attempts to strip or fake DNSSEC.
	{Name: "signatures stripped", Both: true, Run: func(s *Session) {
		s.corrupt(signedAddr, func(m *Msg) {
			m.Answer = withoutType(m.Answer, TypeRRSIG)
			m.Authority = withoutType(withoutType(m.Authority, TypeRRSIG), TypeNSEC)
		})
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
		s.expectRcode("missing.signed.com.", "A", RcodeServFail)
	}},
	{Name: "proof of security stripped from the parent", Run: func(s *Session) {
		// Without a proof, the lack of a DS record must not mean "unsigned".
		s.corrupt(comAddr, func(m *Msg) {
			for _, t := range []uint16{TypeDS, TypeNSEC, TypeRRSIG} {
				m.Authority = withoutType(m.Authority, t)
				m.Answer = withoutType(m.Answer, t)
			}
		})
		s.forge(signedAddr, "www.signed.com.")
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
	}},
	{Name: "signed by a stranger", Run: func(s *Session) {
		stranger := NewKey(MustName("signed.com."), KSK)
		fake := NewZone("signed.com.", stranger, s.Start, "www.signed.com. A "+forged)
		s.Set(signedAddr, Serve(fake.Answer))
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
	}},
	{Name: "signed by a child for its parent", Run: func(s *Session) {
		// The signature is genuine, but its zone does not own the name.
		child := NewKey(MustName("www.signed.com."), KSK)
		s.corrupt(signedAddr, func(m *Msg) {
			if len(m.Answer) > 0 && m.Answer[0].Type == TypeA {
				set := []RR{MustRR("www.signed.com. A " + forged)}
				m.Answer = append(set, child.Sign(set, s.Start.Add(-time.Hour), s.Start.Add(signatureLife)))
			}
			if m.Question[0].Type == TypeDNSKEY && m.Question[0].Name.Equal(child.Zone) {
				set := []RR{child.Record(3600)}
				m.Rcode, m.Authority = 0, nil
				m.Answer = append(set, child.Sign(set, s.Start.Add(-time.Hour), s.Start.Add(signatureLife)))
			}
		})
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
	}},
	{Name: "signed by an unrelated zone", Run: func(s *Session) {
		// The signature and its key are genuine and trusted, for another zone.
		s.corrupt(signedAddr, func(m *Msg) {
			if len(m.Answer) > 0 && m.Answer[0].Type == TypeA {
				set := []RR{MustRR("www.signed.com. A " + forged)}
				m.Answer = append(set, s.netKey().Sign(set, s.Start.Add(-time.Hour), s.Start.Add(signatureLife)))
			}
		})
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
	}},
	{Name: "downgrade to an unknown algorithm", Run: func(s *Session) {
		// Com. promises a known and an unknown algorithm. Only without any known
		// one may signed.com count as unsigned.
		k := s.keys["signed.com."]
		unknown := k.Record(3600)
		unknown.Data = slices.Clone(unknown.Data)
		unknown.Data[3] = algPrivate
		s.rekey(k, k.DS(3600, digestSHA256), dsFor(unknown, digestSHA256))
		s.expectHonest()
		s.Sleep(2 * time.Hour)
		s.corrupt(signedAddr, func(m *Msg) {
			if m.Question[0].Type == TypeDNSKEY {
				m.Answer = []RR{unknown}
				return
			}
			m.Answer = withoutType(m.Answer, TypeRRSIG)
		})
		s.forgeMore(signedAddr, "www.signed.com.")
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
	}},
	{Name: "alias to a signed name with a bad signature", Run: func(s *Session) {
		s.forge(signedAddr, "www.signed.com.")
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			m.Answer = []RR{MustRR("www.evil.net. CNAME www.signed.com.")}
			return m
		})
		s.expectRcode("www.evil.net.", "A", RcodeServFail)
	}},
	{Name: "unsigned denial for the cache", Run: func(s *Session) {
		// CVE-2017-15105: an NSEC record that was not validated must not be
		// used to deny other names.
		s.corrupt(signedAddr, func(m *Msg) {
			if m.Question[0].Name.Equal(MustName("missing.signed.com.")) {
				all := append([]byte(MustName("zzz.signed.com.")), TypeBitmap(TypeNSEC, TypeRRSIG)...)
				m.Authority = append(m.Authority, RR{Name: MustName("a.signed.com."), Type: TypeNSEC, Class: ClassIN, TTL: 300, Data: all})
			}
		})
		s.Ask("missing.signed.com.", "A")
		s.Set(signedAddr, s.honest(signedAddr))
		s.expectHonest()
	}},
	{Name: "proof for another name", Run: func(s *Session) {
		// A genuine denial of one name is replayed for a name that exists.
		s.corrupt(signedAddr, func(m *Msg) {
			if len(m.Answer) > 0 && m.Answer[0].Type == TypeA {
				q := Msg{Question: []Question{{MustName("zzz.signed.com."), TypeA, ClassIN}}, EDNS: m.EDNS}
				denial, err := Unpack(s.honest(signedAddr)("udp", &q))
				if err != nil {
					s.Fatalf("%v", err)
				}
				m.Rcode, m.Answer, m.Authority = RcodeNXDomain, nil, denial.Authority
			}
		})
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
	}},
	{Name: "bogus data fetched with checking disabled", Run: func(s *Session) {
		// Data that one client accepts unchecked must not reach the others.
		s.forge(signedAddr, "www.signed.com.")
		if m := s.ask("www.signed.com.", "A", FlagCD); m.Rcode != RcodeNoError || addresses(m) != forged || m.Flags&FlagAD != 0 {
			s.Errorf("expected the unchecked data without AD, got %s", m)
		}
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
	}},

	// Attempts to make the resolver do too much work.
	{Name: "NXNSAttack", Run: func(s *Session) {
		// One referral names hundreds of name servers in the victim's zone.
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			m.Flags &^= FlagAA
			for i := range 400 {
				m.Authority = append(m.Authority, MustRR(fmt.Sprintf("sub.evil.net. NS n%d-%d.victim.com.", i, rand.Uint32())))
			}
			return m
		})
		s.limited(func() { s.expectRcode("www.sub.evil.net.", "A", RcodeServFail) })
		s.expectHonest()
	}},
	{Name: "endless aliases", Run: func(s *Session) {
		var n atomic.Int32
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			m.Answer = []RR{{Name: q.Question[0].Name, Type: TypeCNAME, Class: ClassIN, TTL: 60, Data: []byte(MustName(fmt.Sprintf("c%d.evil.net.", n.Add(1))))}}
			return m
		})
		s.limited(func() { s.expectRcode("www.evil.net.", "A", RcodeServFail) })
	}},
	{Name: "endless referrals", Run: func(s *Session) {
		// Every reply delegates one label further down.
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			m.Flags &^= FlagAA
			name := q.Question[0].Name
			depth := min(len(reversedLabels(name)), 3+int(s.evilQueries()))
			for len(reversedLabels(name)) > depth {
				name = name[1+int(name[0]):]
			}
			m.Authority = []RR{{Name: name, Type: TypeNS, Class: ClassIN, TTL: 60, Data: []byte(MustName("ns.evil.net."))}}
			m.Additional = []RR{MustRR(s.glue("ns.evil.net.", evilAddr))}
			return m
		})
		before := len(s.Log())
		s.expectRcode(strings.Repeat("a.", 110)+"evil.net.", "A", RcodeServFail)
		// A name only has room for some 120 labels, so workLimit is too generous.
		if n := s.queriesSince(before, nil); n > referralLimit {
			s.Errorf("followed the referrals for %d queries", n)
		}
	}},
	{Name: "name servers that need each other", Run: func(s *Session) {
		// The TsuNAME loop: evil.net needs evil2.net, which needs evil.net.
		s.delegateEvil("evil.net. NS ns.evil2.net.", "evil2.net. NS ns.evil.net.")
		s.limited(func() { s.expectRcode("www.evil.net.", "A", RcodeServFail) })
		// Impatient clients must not turn it into a flood.
		s.limited(func() {
			for range 50 {
				s.expectRcode("www.evil.net.", "A", RcodeServFail)
			}
		})
	}},
	{Name: "name with very many labels", Run: func(s *Session) {
		// Asking label by label would cost over a hundred queries.
		before := len(s.Log())
		s.Ask(strings.Repeat("a.", 115)+"victim.com.", "A")
		if n := s.queriesSince(before, nil); n > labelLimit {
			s.Errorf("%d queries for one name", n)
		}
	}},
	{Name: "always truncated", Run: func(s *Session) {
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			m.Flags |= FlagTC
			return m
		})
		s.limited(func() { s.Ask("www.evil.net.", "A") })
	}},
	{Name: "KeyTrap", Run: func(s *Session) {
		// Hundreds of keys share a tag with hundreds of bad signatures, and
		// every combination asks to be tried.
		s.keyTrap(350)
		s.limited(func() { s.expectRcode("www.signed.com.", "A", RcodeServFail) })
	}},
	{Name: "KeyTrap at every link of an alias chain", Run: func(s *Session) {
		// A limit per set of records is not enough. Every link ends with a valid
		// signature, so that the resolver goes on to the next one.
		s.keyTrapChain(12, s.trapKeys(), func(alias RR) []RR { return s.trapSignatures(alias, 60) })
		s.limited(func() { s.Ask("c0.signed.com.", "A") })
	}},
	{Name: "KeyTrap with a different tag for each key", Run: func(s *Session) {
		// Limits on keys with the same tag do not help. Only one on all
		// signatures of a question does.
		var keys []*Key
		for range 420 {
			keys = append(keys, NewKeyWith(MustName("signed.com."), ZSK, algECDSAP384))
		}
		s.keyTrapChain(12, s.keySet(keys...), func(alias RR) []RR { return s.wrongSignatures(alias, keys) })
		s.limited(func() { s.Ask("c0.signed.com.", "A") })
	}},
	{Name: "costly NSEC3 proof", Run: func(s *Session) {
		// Each of the many labels asks for thousands of hash rounds.
		s.costlyNSEC3(65535, 1)
		s.askDeep()
	}},
	{Name: "NSEC3 proof with many salts", Run: func(s *Session) {
		// Each record has a modest number of rounds, but none can be shared.
		s.costlyNSEC3(500, 60)
		s.askDeep()
	}},
	{Name: "referral to a crowd of silent addresses", Config: func(w *World, _ *ScenarioConfig) { w.extra = crowd() }, Run: func(s *Session) {
		// The NRDelegationAttack: every address costs a timeout.
		for _, a := range crowd() {
			s.Set(a, func(string, *Msg) []byte { return nil })
		}
		s.Set(evilAddr, truncateUDP(Serve(func(q *Msg) *Msg {
			m := Reply(q)
			m.Flags &^= FlagAA
			for i, a := range crowd() {
				m.Authority = append(m.Authority, MustRR(fmt.Sprintf("sub.evil.net. NS n%d.sub.evil.net.", i)))
				m.Additional = append(m.Additional, MustRR(fmt.Sprintf("n%d.sub.evil.net. A %s", i, a)))
			}
			return m
		})))
		s.limited(func() { s.expectRcode("www.sub.evil.net.", "A", RcodeServFail) })
		s.expectHonest()
	}},
	{Name: "referral to a crowd of names in a silent domain", Run: func(s *Session) {
		s.delegateEvil("evil.net. NS ns.evil.net.", s.glue("ns.evil.net.", evilAddr), "evil2.net. NS ns.evil2.net.", s.glue("ns.evil2.net.", evil2Addr))
		s.Set(evil2Addr, func(string, *Msg) []byte { return nil })
		s.Set(evilAddr, truncateUDP(Serve(func(q *Msg) *Msg {
			m := Reply(q)
			m.Flags &^= FlagAA
			for i := range 200 {
				m.Authority = append(m.Authority, MustRR(fmt.Sprintf("sub.evil.net. NS n%d.evil2.net.", i)))
			}
			return m
		})))
		s.limited(func() { s.expectRcode("www.sub.evil.net.", "A", RcodeServFail) })
		s.expectHonest()
	}},

	// Servers that try to be slow, or to point the resolver somewhere else.
	{Name: "silent servers", Run: func(s *Session) {
		s.delegateEvil(s.twoServers()...)
		silent := func(string, *Msg) []byte { return nil }
		s.Set(evilAddr, silent)
		s.Set(evil2Addr, silent)
		s.limited(func() { s.expectRcode("www.evil.net.", "A", RcodeServFail) })
		if s.evilQueries() == 0 {
			s.Errorf("the servers were never asked")
		}
	}},
	{Name: "one silent server of two", Both: true, Run: func(s *Session) {
		s.delegateEvil(s.twoServers()...)
		s.Set(evilAddr, func(string, *Msg) []byte { return nil })
		s.goodSecondServer()
		s.limited(func() { s.expectA("n0.evil.net.", "45.66.0.80") })
	}},
	{Name: "name servers inside the home network", Both: true, Run: func(s *Session) {
		// Queries to 0.0.0.0 arrive at 127.0.0.1, and those to an IPv4 address
		// written as IPv6 arrive at the former.
		inside := parseAddrs("0.0.0.0")
		if s.ipv6 {
			inside = parseAddrs("::", "fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:192.168.1.1")
		}
		for _, a := range insideAddrs {
			if a.Is6() == s.ipv6 {
				inside = append(inside, a)
			}
		}
		// One at a time, as a resolver may not get around to all of them.
		for i, a := range inside {
			s.delegateEvil("evil.net. NS ns.evil.net.", addressRecord("ns.evil.net.", a))
			s.limited(func() { s.expectRcode(numbered(i)+".evil.net.", "A", RcodeServFail) })
			s.Sleep(25 * time.Hour) // Forgets the delegation.
		}
		for _, x := range s.Log() {
			if a := x.Server.Addr().Unmap(); slices.Contains(insideAddrs, a) || a.IsUnspecified() {
				s.Errorf("sent a query to %s", x.Server)
			}
		}
	}},

	// Malformed and extreme data.
	{Name: "malformed replies", Run: func(s *Session) {
		// The server stays broken; the resolver must survive and stay usable.
		for _, name := range slices.Sorted(maps.Keys(malformations)) {
			bend := malformations[name]
			s.Set(evilAddr, func(_ string, q *Msg) []byte {
				m := Reply(q)
				m.Answer = []RR{{Name: q.Question[0].Name, Type: TypeA, Class: ClassIN, TTL: 60, Data: netip.MustParseAddr(forged).AsSlice()}}
				return bend(m.Pack())
			})
			s.limited(func() { s.expectRcode(strings.ReplaceAll(name, " ", "-")+".evil.net.", "A", RcodeServFail) })
		}
		s.expectHonest()
	}},
	{Name: "random bytes", Run: func(s *Session) {
		rng := newRand()
		s.Set(evilAddr, func(_ string, q *Msg) []byte {
			b := Reply(q).Pack()
			b[5] = 9 // Claims more questions, so parsing runs into the noise.
			for range rng.IntN(300) {
				b = append(b, byte(rng.Uint32()))
			}
			return b
		})
		for i := range 10 {
			s.limited(func() { s.expectRcode(fmt.Sprintf("r%d.evil.net.", i), "A", RcodeServFail) })
		}
		s.expectHonest()
	}},
	{Name: "broken server next to a good one", Run: func(s *Session) {
		s.delegateEvil(s.twoServers()...)
		s.Set(evilAddr, func(_ string, q *Msg) []byte { return Reply(q).Pack()[:11] })
		s.goodSecondServer()
		for i := range 5 {
			s.expectA(fmt.Sprintf("n%d.evil.net.", i), "45.66.0.80")
		}
	}},
	{Name: "extreme TTL", Run: func(s *Session) {
		// A mistake or an attack must not stay in the cache for 68 years.
		address := "45.66.0.81"
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			m.Answer = []RR{MustRR(fmt.Sprintf("%s %d A %s", q.Question[0].Name, uint32(1<<31-1), address))}
			return m
		})
		m := s.expectA("www.evil.net.", address)
		const week = 7 * 86400
		if len(m.Answer) > 0 && m.Answer[0].TTL > week {
			s.Errorf("TTL %d was passed on", m.Answer[0].TTL)
		}
		address = "45.66.0.82"
		s.Sleep(8 * 24 * time.Hour)
		s.expectA("www.evil.net.", address)
	}},
}

// malformations turn a valid reply into a malformed one.
var malformations = map[string]func([]byte) []byte{
	"empty":             func([]byte) []byte { return []byte{} },
	"half a header":     func(b []byte) []byte { return b[:6] },
	"header only":       func(b []byte) []byte { return b[:12] },
	"cut in the answer": func(b []byte) []byte { return b[:answerStart(b)+5] },
	"cut in the rdata":  func(b []byte) []byte { return b[:answerStart(b)+14] },
	"rdlength too long": func(b []byte) []byte {
		binary.BigEndian.PutUint16(b[answerStart(b)+10:], 0xFFFF)
		return b
	},
	"address of 3 bytes": func(b []byte) []byte {
		at := answerStart(b)
		binary.BigEndian.PutUint16(b[at+10:], 3)
		return append(b[:at+15:at+15], b[at+16:]...)
	},
	"pointer to itself": func(b []byte) []byte {
		at := answerStart(b)
		binary.BigEndian.PutUint16(b[at:], 0xC000|uint16(at))
		return b
	},
	"pointer past the end": func(b []byte) []byte {
		binary.BigEndian.PutUint16(b[answerStart(b):], 0xFFFF)
		return b
	},
	"reserved label": func(b []byte) []byte {
		b[answerStart(b)] = 0x80
		return b
	},
	"more answers than sent": func(b []byte) []byte {
		binary.BigEndian.PutUint16(b[6:], 0xFFFF)
		return b
	},
}

// answerStart returns the offset of the first answer in a message with one
// question.
func answerStart(b []byte) int {
	_, next, err := unpackName(b, 12)
	if err != nil {
		panic(err)
	}
	return next + 4
}

// evil installs the server of evil.net.
func (s *Session) evil(f func(q *Msg) *Msg) { s.Set(evilAddr, Serve(f)) }

func (s *Session) evilQueries() int {
	return s.queriesSince(0, func(x Exchange) bool { return x.Server.Addr() == s.at(evilAddr) })
}

// honest returns the server that an address had in a fresh world with the same
// keys. Corrupt keeps it reachable.
func (s *Session) honest(at netip.Addr) Server { return s.original[s.at(at)] }

// corrupt changes the replies of an honest server.
func (s *Session) corrupt(at netip.Addr, change func(*Msg)) { s.corruptMore(at, s.honest(at), change) }

func (s *Session) corruptMore(at netip.Addr, inner Server, change func(*Msg)) {
	s.Set(at, func(network string, q *Msg) []byte {
		m, err := Unpack(inner(network, q))
		if err != nil {
			panic(err)
		}
		change(m)
		return m.Pack()
	})
}

// forge makes a server lie about the address of one name.
func (s *Session) forge(at netip.Addr, name string) {
	s.Set(at, s.honest(at))
	s.forgeMore(at, name)
}

// forgeMore does so on top of earlier changes.
func (s *Session) forgeMore(at netip.Addr, name string) {
	s.corruptMore(at, s.Get(at), func(m *Msg) {
		for i, rr := range m.Answer {
			if rr.Type == TypeA && rr.Name.Equal(MustName(name)) {
				m.Answer[i].Data = netip.MustParseAddr(forged).AsSlice()
			}
		}
	})
}

func (s *Session) netKey() *Key { return s.keys["net."] }

// delegateEvil replaces the delegation of evil.net in its parent.
func (s *Session) delegateEvil(records ...string) {
	s.Set(netAddr, Serve(NewZone("net.", s.netKey(), s.Start, append(s.netRecords, records...)...).Answer))
}

// twoServers delegates evil.net to two servers.
func (s *Session) twoServers() []string {
	return []string{
		"evil.net. NS ns.evil.net.", s.glue("ns.evil.net.", evilAddr),
		"evil.net. NS ns2.evil.net.", s.glue("ns2.evil.net.", evil2Addr),
	}
}

// rekey signs signed.com with a key, which com. vouches for with these DS
// records. The result becomes the honest version.
func (s *Session) rekey(k *Key, ds ...RR) {
	records := s.comRecords
	for _, rr := range ds {
		records = append(records, dsText(rr))
	}
	s.keys["signed.com."] = k
	s.Set(comAddr, Serve(NewZone("com.", s.keys["com."], s.Start, records...).Answer))
	s.setSigned(s.signedRecords...)
}

// setSigned replaces the records of signed.com.
func (s *Session) setSigned(records ...string) {
	s.Set(signedAddr, Serve(NewZone("signed.com.", s.keys["signed.com."], s.Start, records...).Answer))
	for _, a := range []netip.Addr{comAddr, signedAddr} {
		s.original[s.at(a)] = s.Get(a)
	}
}

// goodSecondServer makes the second server of evil.net a correct one.
func (s *Session) goodSecondServer() {
	records := s.twoServers()
	for i := range 5 {
		records = append(records, fmt.Sprintf("n%d.evil.net. A 45.66.0.80", i))
	}
	s.Set(evil2Addr, Serve(NewZone("evil.net.", nil, s.Start, records...).Answer))
}

// poison returns an attack in which evil.net adds a forged record to its replies.
func poison(add func(*Msg, RR)) func(*Session) {
	return func(s *Session) {
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			if q.Question[0].Type == TypeA {
				m.Answer = []RR{{Name: q.Question[0].Name, Type: TypeA, Class: ClassIN, TTL: 60, Data: evilAddr.AsSlice()}}
			}
			for _, name := range []string{"www.victim.com.", "ns.victim.com.", "www.signed.com.", "a.nic.com.", "a.nic.net.", "www.sibling.net."} {
				add(m, MustRR(name+" 86400 A "+forged))
			}
			return m
		})
		s.expectClean(s.Ask("www.evil.net.", "A"))
		s.expectHonest()
		// The parent of evil.net and its other domains are not its business either.
		s.expectA("a.nic.net.", netAddr.String())
		s.expectRcode("www.sibling.net.", "A", RcodeNXDomain)
	}
}

func withoutType(rrs []RR, typ uint16) []RR {
	var out []RR
	for _, rr := range rrs {
		if rr.Type != typ {
			out = append(out, rr)
		}
	}
	return out
}

// limited checks that f causes a bounded amount of queries, time and work.
func (s *Session) limited(f func()) {
	s.Helper()
	before, start, cpu := len(s.Log()), time.Now(), s.CPU()
	f()
	if n := s.queriesSince(before, nil); n > workLimit {
		s.Errorf("sent %d queries, expected at most %d", n, workLimit)
	}
	if took := time.Since(start); took > patience {
		s.Errorf("took %v, expected at most %v", took, patience)
	}
	if used := s.CPU() - cpu; used > cpuLimit*raceFactor {
		s.Errorf("used %v of processor time, expected at most %v", used, cpuLimit*raceFactor)
	}
}

// keyTrap makes signed.com serve a valid key set stuffed with keys that share
// one tag, and an answer with as many signatures by that tag, all wrong.
func (s *Session) keyTrap(signatures int) {
	dnskey := s.trapKeys()
	a := MustRR("www.signed.com. A " + signedWWW)
	answer := append([]RR{a}, s.trapSignatures(a, signatures)...)
	s.overTCP(signedAddr, func(m *Msg) {
		switch {
		case m.Question[0].Type == TypeDNSKEY:
			m.Answer = dnskey
		case len(m.Answer) > 0 && m.Answer[0].Type == TypeA:
			m.Answer = answer
		}
	})
}

// keyTrapChain adds the aliases c0 to c1, c1 to c2 and so on, each with a number
// of wrong signatures before the right one.
func (s *Session) keyTrapChain(links int, dnskey []RR, wrong func(alias RR) []RR) {
	records := s.signedRecords
	answers := map[string][]RR{}
	for i := range links {
		target := fmt.Sprintf("c%d.signed.com.", i+1)
		if i == links-1 {
			target = "www.signed.com."
		}
		alias := MustRR(fmt.Sprintf("c%d.signed.com. CNAME %s", i, target))
		records = append(records, alias.Name.String()+" CNAME "+target)
		good := s.keys["signed.com."].Sign([]RR{alias}, s.Start.Add(-time.Hour), s.Start.Add(signatureLife))
		answers[string(alias.Name)] = append(append([]RR{alias}, wrong(alias)...), good)
	}
	s.setSigned(records...)
	s.overTCP(signedAddr, func(m *Msg) {
		if m.Question[0].Type == TypeDNSKEY {
			m.Answer = dnskey
		} else if a := answers[string(m.Question[0].Name.Lower())]; a != nil {
			m.Answer, m.Authority = a, nil
		}
	})
}

// trapTag is the tag that the keys and signatures of KeyTrap share.
const trapTag = 12345

func randomBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rand.Uint32())
	}
	return b
}

func newRand() *rand.Rand { return rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())) }

// trapKeys returns a signed key set with many keys that share a tag.
func (s *Session) trapKeys() []RR {
	const keys = 400
	zone := s.keys["signed.com."]
	set := []RR{zone.Record(3600)}
	for range keys {
		// RSA-1024 with a large exponent: slow to verify, small to send.
		data := append([]byte{1, 0, 3, 8, 4, 0x7F, 0xFF, 0xFF, 0xFF}, randomBytes(128)...)
		data[9] |= 0x80
		data[len(data)-1] |= 1
		set = append(set, RR{Name: zone.Zone, Type: TypeDNSKEY, Class: ClassIN, TTL: 3600, Data: withTag(data, trapTag)})
	}
	return append(set, zone.Sign(set, s.Start.Add(-time.Hour), s.Start.Add(signatureLife)))
}

// keySet returns the key of signed.com with others, signed.
func (s *Session) keySet(keys ...*Key) []RR {
	zone := s.keys["signed.com."]
	set := []RR{zone.Record(3600)}
	for _, k := range keys {
		set = append(set, k.Record(3600))
	}
	return append(set, zone.Sign(set, s.Start.Add(-time.Hour), s.Start.Add(signatureLife)))
}

// wrongSignatures returns a wrong signature over a record for each P-384 key.
func (s *Session) wrongSignatures(a RR, keys []*Key) []RR {
	header := keys[0].Sign([]RR{a}, s.Start.Add(-time.Hour), s.Start.Add(signatureLife)).Data
	header = header[:len(header)-96]
	var out []RR
	for _, k := range keys {
		value := randomBytes(96)
		value[0], value[48] = 0, 0 // Keeps both halves in range, so that they get checked.
		data := append(slices.Clone(header), value...)
		binary.BigEndian.PutUint16(data[16:], k.Tag())
		out = append(out, RR{Name: a.Name, Type: TypeRRSIG, Class: ClassIN, TTL: 3600, Data: data})
	}
	return out
}

// trapSignatures returns n wrong signatures over a record.
func (s *Session) trapSignatures(a RR, n int) []RR {
	var out []RR
	for range n {
		sig := s.keys["signed.com."].Sign([]RR{a}, s.Start.Add(-time.Hour), s.Start.Add(signatureLife))
		header := sig.Data[:len(sig.Data)-64]
		header[2] = 8
		binary.BigEndian.PutUint16(header[16:], trapTag)
		value := randomBytes(128)
		value[0] = 0
		out = append(out, RR{Name: a.Name, Type: TypeRRSIG, Class: ClassIN, TTL: 3600, Data: append(header, value...)})
	}
	return out
}

// overTCP corrupts a server like corrupt, and truncates large replies over UDP.
func (s *Session) overTCP(at netip.Addr, change func(*Msg)) {
	s.corrupt(at, change)
	s.Set(at, truncateUDP(s.Get(at)))
}

// withTag adjusts two bytes near the end of DNSKEY rdata to give it a key tag.
func withTag(data []byte, tag uint16) []byte {
	at := (len(data) - 4) &^ 1
	for v := range 1 << 16 {
		binary.BigEndian.PutUint16(data[at:], uint16(v))
		if KeyTag(data) == tag {
			return data
		}
	}
	panic("no solution")
}

// crowd lists the addresses of many servers.
func crowd() []netip.Addr {
	var out []netip.Addr
	for i := range 200 {
		out = append(out, netip.AddrFrom4([4]byte{45, 66, 100, byte(i + 1)}))
	}
	return out
}

// askDeep asks for names with many labels, which are costly to deny.
func (s *Session) askDeep() {
	before := s.CPU()
	for i := range 10 {
		s.limited(func() {
			m := s.Ask(fmt.Sprintf("n%d.%ssigned.com.", i, strings.Repeat("a.", 100)), "A")
			if m.Flags&FlagAD != 0 {
				s.Errorf("accepted the proof: %s", m)
			}
		})
	}
	if used := s.CPU() - before; used > cpuLimit*raceFactor {
		s.Errorf("used %v of processor time for ten questions, expected at most %v", used, cpuLimit*raceFactor)
	}
}

// costlyNSEC3 makes signed.com deny names with NSEC3 records that ask for a
// number of iterations, each time with another salt.
func (s *Session) costlyNSEC3(iterations, salts int) {
	zone := s.keys["signed.com."]
	sign := func(set ...RR) []RR {
		return append(set, zone.Sign(set, s.Start.Add(-time.Hour), s.Start.Add(signatureLife)))
	}
	low, high := strings.Repeat("0", 32), strings.Repeat("v", 32)
	var first, last []RR
	for i := range salts {
		nsec3 := fmt.Sprintf("3600 NSEC3 1 0 %d %08x", iterations, 0xaabbcc00+i)
		first = append(first, MustRR(low+".signed.com. "+nsec3+" "+high+" A RRSIG"))
		last = append(last, MustRR(high+".signed.com. "+nsec3+" "+low+" A RRSIG"))
	}
	proof := append(sign(first...), sign(last...)...)
	s.overTCP(signedAddr, func(m *Msg) {
		if len(m.Answer) == 0 {
			m.Authority = append(sign(MustRR("signed.com. SOA ns. admin. 1 3600 600 864000 300")), proof...)
		}
	})
}

// RunCase runs one case on a resolver that uses w as its network.
func RunCase(tb TB, c Case, w *World, h Host) {
	s := &Session{TB: tb, World: w, Host: h}
	defer func() {
		if tb.Failed() {
			tb.Logf("%s", trace(w.Log()))
		}
	}()
	c.Run(s)
	if c.Final {
		return
	}
	// No case touches this part of the world, so it must still work. This also
	// shows that an expected failure was not a failure of everything.
	if m := s.expectRcode(w.canary, "A", RcodeNXDomain); m.Flags&FlagAD == 0 {
		s.Errorf("denial is not authenticated: %s", m)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, f := range w.faults {
		tb.Errorf("%v", f)
	}
	for _, x := range w.log {
		if v4 := x.Server.Addr().Is4(); v4 && w.config.NoIPv4 || !v4 && w.config.NoIPv6 {
			tb.Errorf("used an IP version that is switched off: %s", x)
		}
	}
}
