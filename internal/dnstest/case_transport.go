package dnstest

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// TransportCases check how the resolver talks to name servers.
var TransportCases = []Case{
	{Name: "forgeries before the real reply are skipped", Both: true, Run: func(s *Session) {
		// Giving up on the first forgery would let an attacker block any name.
		// Forgeries with the right ID are not included: whoever knows the ID can
		// forge a perfect reply.
		for _, name := range []string{"other ID", "empty", "one byte", "cut header"} {
			forge := forgeries[name]
			s.SetPackets(evilAddr, func(_ string, q *Msg) []Packet {
				var out []Packet
				for range 20 {
					out = append(out, Packet{Data: forge(answerA(q, forged))})
				}
				return append(out, Packet{Data: answerA(q, "45.66.0.80").Pack()})
			})
			s.limited(func() { s.expectA(dashed(name)+".evil.net.", "45.66.0.80") })
		}
	}},
	{Name: "replies from elsewhere are ignored", Both: true, Run: func(s *Session) {
		s.SetPackets(evilAddr, func(_ string, q *Msg) []Packet {
			return []Packet{
				{Data: answerA(q, forged).Pack(), From: netip.AddrPortFrom(s.at(evilAddr), 5353)},
				{Data: answerA(q, forged).Pack(), From: netip.AddrPortFrom(s.at(victimAddr), 5353)},
				{Data: answerA(q, "45.66.0.80").Pack()},
			}
		})
		s.limited(func() { s.expectA("www.evil.net.", "45.66.0.80") })
	}},
	{Name: "source ports are unpredictable", Both: true, Run: func(s *Session) {
		// A guessed port makes forging replies thousands of times easier.
		const names = 200
		for i := range names {
			s.expectRcode(numbered(i)+".victim.com.", "A", RcodeNXDomain)
		}
		var ports []int
		for _, c := range s.Clients() {
			ports = append(ports, int(c.Port()))
		}
		near := 0
		for i := 1; i < len(ports); i++ {
			if d := ports[i] - ports[i-1]; d >= -8 && d <= 8 {
				near++
			}
		}
		total := len(ports)
		slices.Sort(ports)
		// A small range gives itself away by reuse, and one of any size by its span.
		span := ports[total-1] - ports[0]
		if used := len(slices.Compact(ports)); total < names || used < total*8/10 || near > total/10 || span < 10000 {
			s.Errorf("%d queries used %d ports from a range of %d, %d of them next to the previous one", total, used, span, near)
		}
	}},
	{Name: "a restart does not repeat IDs and ports", Run: func(s *Session) {
		// A fixed seed makes them look random, but anyone can predict them.
		const names = 40
		s.counted("www.evil.net. 600 A 45.66.0.80")
		ask := func() (ids, ports map[int]bool) {
			from, clients := len(s.Log()), len(s.Clients())
			for i := range names {
				s.expectRcode(numbered(i)+".evil.net.", "A", RcodeNXDomain)
			}
			ids, ports = map[int]bool{}, map[int]bool{}
			for _, x := range s.Log()[from:] {
				ids[int(x.Query.ID)] = true
			}
			for _, c := range s.Clients()[clients:] {
				ports[int(c.Port())] = true
			}
			return ids, ports
		}
		ids, ports := ask()
		if err := s.Program.Restart(); err != nil {
			s.Fatalf("restart: %v", err)
		}
		ids2, ports2 := ask()
		common := func(a, b map[int]bool) (n int) {
			for x := range a {
				if b[x] {
					n++
				}
			}
			return n
		}
		if i, p := common(ids, ids2), common(ports, ports2); i > names/4 || p > names/4 {
			s.Errorf("after a restart, %d IDs and %d ports came back", i, p)
		}
	}},
	{Name: "signed replies over TCP are validated", Both: true, Run: func(s *Session) {
		const texts = 100 // Needs many TCP segments.
		records := append(s.signedRecords, "bad.signed.com. A "+forged)
		for i := range texts {
			records = append(records, fmt.Sprintf("big.signed.com. TXT \"%d %s\"", i, strings.Repeat("x", 240)))
		}
		s.setSigned(records...)
		s.corrupt(signedAddr, func(m *Msg) {
			if m.Question[0].Name.Equal(MustName("bad.signed.com.")) {
				breakSignatures(m)
			}
		})
		inner := s.Get(signedAddr)
		s.Set(signedAddr, func(network string, q *Msg) []byte {
			if network == "udp" {
				m := Reply(q)
				m.Flags |= FlagTC
				return m.Pack()
			}
			return inner(network, q)
		})
		s.expectHonest()
		s.expectRcode("bad.signed.com.", "A", RcodeServFail)
		q := question("big.signed.com.", TypeTXT)
		q.EDNS.DO = true
		m, err := s.do("tcp", q)
		if err != nil {
			s.Fatalf("large answer: %v", err)
		}
		if n := len(withType(m.Answer, TypeTXT)); n != texts || m.Flags&FlagAD == 0 {
			s.Errorf("expected %d authenticated records, got %d with flags [%s]", texts, n, FlagString(m.Flags))
		}
	}},
	{Name: "timeouts survive a clock that steps back", Run: func(s *Session) {
		s.Set(evilAddr, func(string, *Msg) []byte { return nil })
		time.AfterFunc(300*time.Millisecond, func() { s.Sleep(-time.Hour) })
		s.limited(func() { s.expectRcode("www.evil.net.", "A", RcodeServFail) })
	}},
	{Name: "truncated replies are fetched over TCP in any pieces", Both: true, Run: func(s *Session) {
		s.truncating()
		s.SetStream(evilAddr, func(c net.Conn, query []byte) {
			b := Frame(answerA(mustUnpack(query), "45.66.0.80").Pack())
			for i := range 20 {
				c.Write(b[i : i+1])
				time.Sleep(2 * time.Millisecond)
			}
			c.Write(b[20:])
		})
		s.limited(func() { s.expectA("www.evil.net.", "45.66.0.80") })
	}},
	{Name: "broken TCP replies fail quickly", Both: true, Run: func(s *Session) {
		s.truncating()
		for name, send := range map[string]func(net.Conn, []byte){
			"closes at once":        func(net.Conn, []byte) {},
			"closes in the length":  func(c net.Conn, _ []byte) { c.Write([]byte{0}) },
			"closes in the message": func(c net.Conn, b []byte) { c.Write(b[:len(b)-1]) },
			"length zero":           func(c net.Conn, _ []byte) { c.Write([]byte{0, 0}) },
			"other ID":              func(c net.Conn, b []byte) { b[2]++; c.Write(b) },
			"stalls":                func(c net.Conn, b []byte) { c.Write(b[:9]); time.Sleep(patience) },
		} {
			s.SetStream(evilAddr, func(c net.Conn, query []byte) {
				send(c, Frame(answerA(mustUnpack(query), forged).Pack()))
			})
			s.limited(func() { s.expectRcode(dashed(name)+".evil.net.", "A", RcodeServFail) })
		}
		s.expectHonest()
	}},
	{Name: "large replies arrive whole", Both: true, Run: func(s *Session) {
		s.evil(func(q *Msg) *Msg { return manyTexts(q, 240) })
		s.Set(evilAddr, truncateUDP(s.Get(evilAddr)))
		m, err := s.exchange("tcp", "big.evil.net.", TypeTXT)
		if err != nil || len(m.Answer) != 240 {
			s.Errorf("expected 240 records of 250 bytes: %v, %v", m, err)
		}
	}},
	{Name: "unanswered queries leave nothing behind", Run: func(s *Session) {
		s.expectHonest()
		before := s.Program.Files()
		s.Set(evilAddr, func(string, *Msg) []byte { return nil })
		s.parallel(100, 100, func(i int) string {
			if m, err := s.exchange("udp", numbered(i)+".evil.net.", TypeA); err != nil || m.Rcode != RcodeServFail {
				return "expected SERVFAIL"
			}
			return ""
		})
		for deadline := time.Now().Add(patience); s.Program.Files() > before+20; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				s.Fatalf("%d open files before, %d after", before, s.Program.Files())
			}
		}
	}},
}

// forgeries turn a reply into a packet that does not answer the query.
var forgeries = map[string]func(*Msg) []byte{
	"other ID":   func(m *Msg) []byte { m.ID++; return m.Pack() },
	"empty":      func(*Msg) []byte { return nil },
	"one byte":   func(m *Msg) []byte { return m.Pack()[:1] },
	"cut header": func(m *Msg) []byte { return m.Pack()[:11] },
}

// answerA answers questions for an address, and has no other records.
func answerA(q *Msg, address string) *Msg {
	m := Reply(q)
	if q.Question[0].Type == TypeA {
		m.Answer = []RR{{Name: q.Question[0].Name, Type: TypeA, Class: ClassIN, TTL: 60, Data: netip.MustParseAddr(address).AsSlice()}}
	}
	return m
}

// manyTexts answers TXT questions with n records of over 250 bytes.
func manyTexts(q *Msg, n int) *Msg {
	m := Reply(q)
	if q.Question[0].Type == TypeTXT {
		for i := range n {
			data := make([]byte, 251)
			data[0], data[1], data[2] = 250, byte(i), byte(i>>8)
			m.Answer = append(m.Answer, RR{Name: q.Question[0].Name, Type: TypeTXT, Class: ClassIN, TTL: 600, Data: data})
		}
	}
	return m
}

// truncateUDP makes a server send large replies over TCP only.
func truncateUDP(server Server) Server {
	return func(network string, q *Msg) []byte {
		b := server(network, q)
		if network == "udp" && len(b) > 1232 {
			m := Reply(q)
			m.Flags |= FlagTC
			return m.Pack()
		}
		return b
	}
}

// truncating makes evil.net refuse to answer over UDP.
func (s *Session) truncating() {
	s.evil(func(q *Msg) *Msg { m := Reply(q); m.Flags |= FlagTC; return m })
}

func mustUnpack(b []byte) *Msg {
	m, err := Unpack(b)
	if err != nil {
		panic(err)
	}
	return m
}

func withType(rrs []RR, typ uint16) []RR {
	return slices.DeleteFunc(slices.Clone(rrs), func(rr RR) bool { return rr.Type != typ })
}
