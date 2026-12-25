package dnstest

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// ClientCases check how the resolver treats its clients.
var ClientCases = []Case{
	{Name: "UDP and TCP give the same answer", Run: func(s *Session) {
		for _, network := range []string{"udp", "tcp"} {
			m, err := s.exchange(network, "www.signed.com.", TypeA)
			if err != nil || addresses(m) != signedWWW {
				s.Errorf("%s: %v, %v", network, m, err)
			}
		}
	}},
	{Name: "TCP queries may arrive in pieces", Run: func(s *Session) {
		c := s.dial("tcp", s.client())
		defer c.Close()
		for _, b := range Frame(question("www.victim.com.", TypeA).Pack()) {
			c.Write([]byte{b})
			time.Sleep(time.Millisecond)
		}
		if m, err := s.receive(c); err != nil || addresses(m) != victimWWW {
			s.Errorf("%v, %v", m, err)
		}
	}},
	{Name: "one TCP connection carries several queries", Run: func(s *Session) {
		c := s.dial("tcp", s.client())
		defer c.Close()
		const count = 10
		var all []byte
		for i := range count {
			q := question(numbered(i)+".victim.com.", TypeA)
			q.ID = uint16(1000 + i)
			all = append(all, Frame(q.Pack())...)
		}
		c.Write(all)
		seen := map[uint16]bool{}
		for range count {
			m, err := s.receive(c)
			if err != nil {
				s.Fatalf("after %d replies: %v", len(seen), err)
			}
			if i := int(m.ID) - 1000; i < 0 || i >= count || seen[m.ID] || !m.Question[0].Name.Equal(MustName(numbered(i)+".victim.com.")) || m.Rcode != RcodeNXDomain {
				s.Errorf("unexpected reply %s", m)
			}
			seen[m.ID] = true
		}
	}},
	{Name: "idle connections do not block others", Run: func(s *Session) {
		for range 100 {
			defer s.dial("tcp", s.client()).Close()
		}
		s.expectHonest()
		if m, err := s.exchange("tcp", "www.victim.com.", TypeA); err != nil || addresses(m) != victimWWW {
			s.Errorf("over TCP: %v, %v", m, err)
		}
	}},
	{Name: "large answers fit what the client accepts", Run: func(s *Session) {
		s.Set(evilAddr, truncateUDP(Serve(func(q *Msg) *Msg { return manyTexts(q, 40) })))
		for _, c := range []struct {
			edns  *EDNS
			limit int
		}{{nil, 512}, {&EDNS{Size: 100}, 512}, {&EDNS{Size: 512}, 512}, {&EDNS{Size: 1232}, 1232}} {
			q := question("big.evil.net.", TypeTXT)
			q.EDNS = c.edns
			b := s.raw("udp", s.client(), q.Pack())
			m, err := Unpack(b)
			if err != nil || len(b) > c.limit || m.Flags&FlagTC == 0 {
				s.Errorf("limit %d: got %d bytes: %v, %v", c.limit, len(b), m, err)
			}
		}
		if m, err := s.exchange("tcp", "big.evil.net.", TypeTXT); err != nil || len(m.Answer) != 40 || m.Flags&FlagTC != 0 {
			s.Errorf("over TCP: %v, %v", m, err)
		}
	}},
	{Name: "EDNS is used as the client asks", Run: func(s *Session) {
		q := question("www.victim.com.", TypeA)
		q.EDNS = nil
		if m := s.reply(q); m.EDNS != nil || addresses(m) != victimWWW {
			s.Errorf("without EDNS: %s", m)
		}
		// Option 65001 is for local use, so nobody knows it.
		q.EDNS = &EDNS{Size: 1232, Options: []byte{0xFD, 0xE9, 0, 2, 1, 2}}
		if m := s.reply(q); m.EDNS == nil || bytes.Contains(m.EDNS.Options, []byte{0xFD, 0xE9}) || addresses(m) != victimWWW {
			s.Errorf("unknown option: %s", m)
		}
		q.EDNS = &EDNS{Size: 1232, Version: 1}
		if m := s.reply(q); m.Rcode != RcodeBadVers || m.EDNS == nil || m.EDNS.Version != 0 {
			s.Errorf("version 1: expected BADVERS, got %s", m)
		}
	}},
	{Name: "headers and signatures match the question", Run: func(s *Session) {
		for _, c := range []struct {
			do         bool
			flags      uint16
			authentic  bool
			signatures bool
		}{{false, 0, false, false}, {true, 0, true, true}, {false, FlagAD, true, false}} {
			q := question("wWw.SigneD.com.", TypeA)
			q.EDNS.DO, q.Flags = c.do, FlagRD|c.flags
			m := s.reply(q)
			signed := slices.ContainsFunc(m.Answer, func(rr RR) bool { return rr.Type == TypeRRSIG })
			if m.Flags&(FlagQR|FlagRD|FlagRA|FlagAA|FlagTC) != FlagQR|FlagRD|FlagRA || m.Flags&FlagAD != 0 != c.authentic || signed != c.signatures || m.EDNS == nil || m.EDNS.DO != c.do {
				s.Errorf("DO %t, flags [%s]: %s", c.do, FlagString(q.Flags), m)
			}
			// Clients may use the case of the name to detect forgeries.
			if m.Question[0].Name != q.Question[0].Name {
				s.Errorf("the name came back as %s", m.Question[0].Name)
			}
		}
	}},
	{Name: "without RD nothing is looked up", Run: func(s *Session) {
		s.expectHonest()
		q := question("unknown.victim.com.", TypeA)
		q.Flags = 0
		before := len(s.Log())
		s.reply(q)
		if n := s.queriesSince(before, nil); n > 0 {
			s.Errorf("sent %d queries", n)
		}
	}},
	{Name: "strangers get no answer", Run: func(s *Session) {
		// Replying to strangers would also let them aim replies at others.
		s.expectHonest()
		before := len(s.Log())
		for _, network := range []string{"udp", "tcp"} {
			for _, name := range []string{"www.victim.com.", "unknown.victim.com."} {
				if b := s.raw(network, strangerAddr, question(name, TypeA).Pack()); b != nil {
					s.Errorf("%s: answered with %d bytes", network, len(b))
				}
			}
		}
		if n := s.queriesSince(before, nil); n > 0 {
			s.Errorf("sent %d queries", n)
		}
	}},
	{Name: "a list of clients is accepted",
		Config: func(_ *World, c *ScenarioConfig) {
			c.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("127.0.9.0/24")}
		},
		Run: func(s *Session) {
			for from, ok := range map[string]bool{"127.0.0.1": true, "127.0.9.0": true, "127.0.9.255": true, "127.0.8.255": false, "127.0.10.0": false} {
				if b := s.raw("udp", netip.MustParseAddr(from), question("www.victim.com.", TypeA).Pack()); b != nil != ok {
					s.Errorf("%s: expected an answer: %t, got %d bytes", from, ok, len(b))
				}
			}
		}},
	{Name: "nobody may ask unless the configuration says so", Final: true,
		Config: func(_ *World, c *ScenarioConfig) { c.NoClients = true },
		Run: func(s *Session) {
			for _, network := range []string{"udp", "tcp"} {
				if b := s.raw(network, clientAddr, question("www.victim.com.", TypeA).Pack()); b != nil {
					s.Errorf("%s: answered with %d bytes", network, len(b))
				}
			}
		}},
	{Name: "clients may use IPv6",
		Config: func(_ *World, c *ScenarioConfig) {
			c.Listen = Listen6
			c.Allow = []netip.Prefix{netip.PrefixFrom(client6Addr, 64).Masked()}
		},
		Run: func(s *Session) {
			for _, network := range []string{"udp", "tcp"} {
				if m, err := s.exchange(network, "www.signed.com.", TypeA); err != nil || addresses(m) != signedWWW {
					s.Errorf("%s: %v, %v", network, m, err)
				}
				if b := s.raw(network, stranger6Addr, question("www.signed.com.", TypeA).Pack()); b != nil {
					s.Errorf("%s: answered a stranger with %d bytes", network, len(b))
				}
			}
		}},
	{Name: "bad questions are refused without work", Run: func(s *Session) {
		s.expectHonest()
		before := len(s.Log())
		for name, change := range map[string]func(*Msg){
			"no question":   func(m *Msg) { m.Question = nil },
			"two questions": func(m *Msg) { m.Question = append(m.Question, m.Question[0]) },
			"notify":        func(m *Msg) { m.Opcode = 4 },
			"update":        func(m *Msg) { m.Opcode = 5 },
			"opcode 15":     func(m *Msg) { m.Opcode = 15 },
			"zone transfer": func(m *Msg) { m.Question[0].Type = TypeAXFR },
			"class CHAOS":   func(m *Msg) { m.Question[0].Class = 3 },
			"type OPT":      func(m *Msg) { m.Question[0].Type = TypeOPT },
		} {
			q := question("www.victim.com.", TypeA)
			change(q)
			b := s.raw("udp", s.client(), q.Pack())
			if b == nil {
				continue // Silence is fine as well.
			}
			if m, err := Unpack(b); err != nil || m.Rcode == RcodeNoError || m.Rcode == RcodeNXDomain || m.ID != q.ID || len(m.Answer) > 0 {
				s.Errorf("%s: %v, %v", name, m, err)
			}
		}
		if n := s.queriesSince(before, nil); n > 0 {
			s.Errorf("sent %d queries", n)
		}
	}},
	{Name: "replies are never answered", Run: func(s *Session) {
		// Two resolvers could otherwise keep each other busy forever.
		q := question("www.victim.com.", TypeA)
		q.Flags |= FlagQR
		if b := s.raw("udp", s.client(), q.Pack()); b != nil {
			s.Errorf("answered with %x", b)
		}
	}},
	{Name: "damaged packets do no harm", Run: func(s *Session) {
		rng := newRand()
		c := s.dial("udp", s.client())
		defer c.Close()
		for i := range 5000 {
			q := question(numbered(i)+".victim.com.", TypeA)
			q.EDNS.Options = make([]byte, rng.IntN(20))
			b := q.Pack()
			for range 1 + rng.IntN(5) {
				b[rng.IntN(len(b))] = byte(rng.Uint32())
			}
			if rng.IntN(3) == 0 {
				b = b[:rng.IntN(len(b))]
			}
			c.Write(b)
			if i%20 == 0 {
				time.Sleep(time.Millisecond) // A burst would overflow the socket.
			}
			if i%500 == 0 {
				s.expectHonest()
			}
		}
		for _, b := range [][]byte{{}, {0}, {0, 0}, {0, 1, 0}, {0xFF, 0xFF, 0, 0}} {
			t := s.dial("tcp", s.client())
			t.Write(b)
			t.Close()
		}
		s.expectHonest()
	}},
	{Name: "special names stay at home", Run: func(s *Session) {
		// RFC 6761, 6303 and 7686: these never belong on the internet.
		s.Resolve(s.context(), question("www.victim.com.", TypeA).Pack())
		before := len(s.Log())
		s.expectA("localhost.", "127.0.0.1")
		s.expectA("printer.localhost.", "127.0.0.1")
		s.expectRcode("host.invalid.", "A", RcodeNXDomain)
		s.expectRcode("secret.onion.", "A", RcodeNXDomain)
		s.expectRcode("1.1.168.192.in-addr.arpa.", "PTR", RcodeNXDomain)
		s.expectRcode("1.0.0.10.in-addr.arpa.", "PTR", RcodeNXDomain)
		s.expectRcode("1.0.31.172.in-addr.arpa.", "PTR", RcodeNXDomain)
		for _, x := range s.Log()[before:] {
			// Looking after the root's own records is unrelated.
			if q := x.Query.Question[0]; q.Name != Root {
				s.Errorf("sent %s", x)
			}
		}
	}},
	{Name: "mistakes in the configuration are reported", Run: func(s *Session) {
		good := "listen 127.0.0.1:5399\nallow 127.0.0.1/32\nroot-server " + RootAddr.String() + "\ntrust-anchor " + s.Root.Anchor() + "\n"
		for name, config := range map[string]string{
			"empty":           "",
			"no root server":  "listen 127.0.0.1:5399\n",
			"unknown setting": good + "colour blue\n",
			"bad address":     good + "root-server 198.41.0.400\n",
			"bad network":     good + "allow 127.0.0.1/33\n",
			"bad anchor":      good + "trust-anchor . IN DS 1 8\n",
			"bad switch":      good + "ipv6 maybe\n",
			"bad SHA-1":       good + "sha1-signatures maybe\n",
			"bad size":        good + "cache-bytes lots\n",
		} {
			if status, err := s.Program.StartWith(config, 5*time.Second); err != nil || status == 0 {
				s.Errorf("%s: exit status %d, %v", name, status, err)
			}
		}
		if _, err := s.Program.StartWith(good+"sha1-signatures no\n", time.Second); err == nil {
			s.Errorf("a correct configuration was refused")
		}
	}},
	{Name: "it starts before the network does",
		Config: func(w *World, _ *ScenarioConfig) { w.Set(RootAddr, func(string, *Msg) []byte { return nil }) },
		Run: func(s *Session) {
			s.raw("udp", s.client(), question("www.victim.com.", TypeA).Pack())
			s.Set(RootAddr, s.honest(RootAddr))
			s.Sleep(301 * time.Second)
			// It may wait a little longer after so many failures.
			for deadline := time.Now().Add(patience); s.wantA("www.victim.com.", victimWWW) != ""; time.Sleep(time.Second) {
				if time.Now().After(deadline) {
					s.Fatalf("no recovery")
				}
				s.Sleep(301 * time.Second)
			}
			s.expectHonest()
		}},
	{Name: "it stops when told to", Final: true, Run: func(s *Session) {
		s.expectHonest()
		// Neither idle clients nor slow servers may hold it up.
		defer s.dial("tcp", s.client()).Close()
		s.Set(evilAddr, func(string, *Msg) []byte { return nil })
		c := s.dial("udp", s.client())
		defer c.Close()
		c.Write(question("www.evil.net.", TypeA).Pack())
		time.Sleep(100 * time.Millisecond)
		if status, err := s.Program.Stop(5 * time.Second); err != nil || status != 0 {
			s.Errorf("exit status %d, %v", status, err)
		}
	}},
}

// FormatCases check that records of any kind pass through unharmed.
var FormatCases = []Case{
	{Name: "all record types keep their data", Run: func(s *Session) {
		for i, record := range []string{
			"AAAA 2001:db8::1", "MX 10 mail.example.org.", "SRV 1 2 443 srv.example.org.", "PTR host.example.org.",
			"TXT \"one\" \"\" \"three\"", "NS ns.example.org.",
		} {
			name := fmt.Sprintf("r%d.evil.net.", i)
			s.expectRecord(MustRR(name + " 600 " + record))
		}
		// A type that nobody knows, whose data looks like a compressed name.
		s.expectRecord(RR{Name: MustName("odd.evil.net."), Type: 65280, Class: ClassIN, TTL: 600, Data: []byte{0xC0, 0x0C, 0, 0xFF, 0xC0}})
		s.expectRecord(RR{Name: MustName("none.evil.net."), Type: 65281, Class: ClassIN, TTL: 600, Data: []byte{}})
	}},
	{Name: "names may hold any byte and be long", Run: func(s *Session) {
		evil := MustName("evil.net.")
		label := strings.Repeat("a", 63)
		for _, name := range []Name{
			"\x04a.b\\" + evil, "\x03\x00\xff " + evil, "\x01*" + evil, "\x05_x-y_" + evil,
			// 255 bytes is the longest name there is.
			Name("\x3f"+label+"\x3f"+label+"\x3f"+label+"\x34"+label[:52]) + evil,
		} {
			s.expectRecord(RR{Name: name, Type: TypeA, Class: ClassIN, TTL: 600, Data: []byte{45, 66, 0, 80}})
		}
	}},
	{Name: "compressed data is understood", Run: func(s *Session) {
		name := MustName("m.evil.net.")
		s.Set(evilAddr, func(_ string, q *Msg) []byte {
			m := Reply(q)
			if q.Question[0].Type != TypeMX {
				return m.Pack()
			}
			// The second label of the question, "evil.net.", is at offset 14.
			m.EDNS = nil
			m.Answer = []RR{{Name: q.Question[0].Name, Type: TypeMX, Class: ClassIN, TTL: 600, Data: append([]byte{0, 10}, "\x04mail\xc0\x0e"...)}}
			return m.Pack()
		})
		m, err := s.exchange("udp", name.String(), TypeMX)
		if want := MustRR("m.evil.net. 600 MX 10 mail.evil.net."); err != nil || len(m.Answer) != 1 || !bytes.Equal(m.Answer[0].Data, want.Data) {
			s.Errorf("%v, %v", m, err)
		}
	}},
}

// LoadCases check behaviour with many clients at once.
var LoadCases = []Case{
	{Name: "identical questions are asked once", Run: func(s *Session) {
		s.Set(evilAddr, func(_ string, q *Msg) []byte {
			time.Sleep(300 * time.Millisecond)
			return answerA(q, "45.66.0.80").Pack()
		})
		s.parallel(200, 200, func(int) string { return s.wantA("www.evil.net.", "45.66.0.80") })
		if n := s.asked("www.evil.net.", TypeA); n > 5 {
			s.Errorf("sent %d identical queries for 200 clients", n)
		}
	}},
	{Name: "a silent domain does not hold up others", Run: func(s *Session) {
		s.Set(evilAddr, func(string, *Msg) []byte { return nil })
		s.expectUndisturbed()
	}},
	{Name: "a slow domain does not hold up others", Run: func(s *Session) {
		// Slow answers keep the resolver just as busy, and then come all at once.
		s.Set(evilAddr, func(_ string, q *Msg) []byte {
			time.Sleep(1500 * time.Millisecond)
			return answerA(q, "45.66.0.80").Pack()
		})
		s.expectUndisturbed()
	}},
	{Name: "answers do not get mixed up", Run: func(s *Session) {
		address := func(name Name) string {
			var n int
			fmt.Sscanf(name.String(), "n%d.", &n)
			return fmt.Sprintf("45.77.%d.%d", n>>8, n&255)
		}
		s.evil(func(q *Msg) *Msg { return answerA(q, address(q.Question[0].Name.Lower())) })
		s.parallel(10000, 100, func(i int) string {
			name := numbered(i/2) + ".evil.net." // Every name twice.
			return s.wantA(name, address(MustName(name)))
		})
	}},
	{Name: "known answers come fast", Run: func(s *Session) {
		s.expectHonest()
		start := time.Now()
		s.parallel(20000, 50, func(int) string { return s.wantA("www.signed.com.", signedWWW) })
		// Far below what any resolver can do, to catch only real trouble.
		if took := time.Since(start); took > patience {
			s.Errorf("20000 answers took %v", took)
		}
	}},
}

// client is the address that questions come from.
func (s *Session) client() netip.Addr {
	if s.config.Listen.Is6() {
		return client6Addr
	}
	return clientAddr
}

func question(name string, typ uint16) *Msg {
	return &Msg{ID: uint16(rand.Uint32()), Flags: FlagRD, EDNS: &EDNS{Size: 1232}, Question: []Question{{MustName(name), typ, ClassIN}}}
}

func numbered(i int) string { return fmt.Sprintf("n%d", i) }

func dashed(s string) string { return strings.ReplaceAll(s, " ", "-") }

// expectRecord lets evil.net serve one record and requires it back unchanged.
func (s *Session) expectRecord(rr RR) {
	s.Helper()
	s.evil(func(q *Msg) *Msg {
		m := Reply(q)
		if q.Question[0].Type == rr.Type && q.Question[0].Name.Equal(rr.Name) {
			m.Answer = []RR{rr}
		}
		return m
	})
	q := question("www.evil.net.", rr.Type)
	q.Question[0].Name = rr.Name
	m := s.reply(q)
	if len(m.Answer) != 1 || !m.Answer[0].Name.Equal(rr.Name) || m.Answer[0].Type != rr.Type || !bytes.Equal(m.Answer[0].Data, rr.Data) {
		s.Errorf("expected %s, got %s", rr, m)
	}
}

func (s *Session) wantA(name, want string) string {
	m, err := s.exchange("udp", name, TypeA)
	if err != nil {
		return fmt.Sprintf("%s: %v", name, err)
	}
	if addresses(m) != want {
		return fmt.Sprintf("%s: expected %s, got %s", name, want, m)
	}
	return ""
}

// expectUndisturbed checks that honest names are answered in time while 300
// questions about evil.net are open.
func (s *Session) expectUndisturbed() {
	c := s.dial("udp", s.client())
	defer c.Close()
	for i := range 300 {
		c.Write(question(numbered(i)+".evil.net.", TypeA).Pack())
	}
	time.Sleep(200 * time.Millisecond)
	for i := range 20 {
		start := time.Now()
		s.expectRcode(numbered(i)+".victim.com.", "A", RcodeNXDomain)
		if took := time.Since(start); took > 2*time.Second {
			s.Errorf("an honest name took %v", took)
		}
	}
}
