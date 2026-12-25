package dnstest

import (
	"fmt"
	"strings"
	"time"
)

// CacheCases check what is remembered, and for how long.
var CacheCases = []Case{
	{Name: "answers are reused until they expire", Run: func(s *Session) {
		s.counted("www.evil.net. 600 A 45.66.0.80")
		first := s.expectA("www.evil.net.", "45.66.0.80")
		s.expectTTL(first, 590, 600)
		s.Sleep(300 * time.Second)
		s.expectQuiet(func() { s.expectTTL(s.expectA("www.evil.net.", "45.66.0.80"), 280, 300) })
		s.Sleep(310 * time.Second)
		s.counted("www.evil.net. 600 A 45.66.0.81")
		s.expectTTL(s.expectA("www.evil.net.", "45.66.0.81"), 590, 600)
	}},
	{Name: "names match in any case", Run: func(s *Session) {
		s.counted("www.evil.net. 600 A 45.66.0.80")
		s.expectA("www.evil.net.", "45.66.0.80")
		s.expectQuiet(func() { s.expectA("WWW.eViL.net.", "45.66.0.80") })
	}},
	{Name: "TTL 0 is not reused", Run: func(s *Session) {
		s.counted("www.evil.net. 0 A 45.66.0.80")
		s.expectA("www.evil.net.", "45.66.0.80")
		s.counted("www.evil.net. 0 A 45.66.0.81")
		s.expectA("www.evil.net.", "45.66.0.81")
	}},
	{Name: "missing names are remembered for the SOA minimum", Run: func(s *Session) {
		// The zone's SOA record has TTL 3600 and minimum 300.
		s.counted("www.evil.net. 600 A 45.66.0.80")
		s.expectRcode("new.evil.net.", "A", RcodeNXDomain)
		s.expectQuiet(func() { s.expectRcode("new.evil.net.", "A", RcodeNXDomain) })
		s.counted("new.evil.net. 600 A 45.66.0.82")
		s.Sleep(310 * time.Second)
		s.expectA("new.evil.net.", "45.66.0.82")
	}},
	{Name: "missing types are remembered per type", Run: func(s *Session) {
		s.counted("www.evil.net. 600 A 45.66.0.80")
		for range 2 {
			if m := s.expectRcode("www.evil.net.", "TXT", RcodeNoError); len(m.Answer) > 0 {
				s.Errorf("expected no records, got %s", m)
			}
		}
		if n := s.asked("www.evil.net.", TypeTXT); n != 1 {
			s.Errorf("asked %d times for the missing type, expected once", n)
		}
		s.expectA("www.evil.net.", "45.66.0.80")
	}},
	{Name: "missing names are forgotten within three hours", Run: func(s *Session) {
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			m.Rcode = RcodeNXDomain
			m.Authority = []RR{MustRR("evil.net. 2000000 SOA ns. admin. 1 3600 600 864000 2000000")}
			return m
		})
		s.expectRcode("www.evil.net.", "A", RcodeNXDomain)
		s.counted("www.evil.net. 600 A 45.66.0.80")
		s.Sleep(3*time.Hour + time.Minute)
		s.expectA("www.evil.net.", "45.66.0.80")
	}},
	{Name: "a dead zone is not asked for every question", Run: func(s *Session) {
		// RFC 9520 requires failures to be remembered, for at most five minutes.
		s.evil(func(q *Msg) *Msg { m := Reply(q); m.Rcode = RcodeServFail; return m })
		s.expectRcode("www.evil.net.", "A", RcodeServFail)
		before := len(s.Log())
		for range 20 {
			s.expectRcode("www.evil.net.", "A", RcodeServFail)
		}
		// The questions follow within moments, so nearly all must cost nothing.
		if n := s.queriesSince(before, nil); n > 4 {
			s.Errorf("sent %d queries for 20 repeated questions", n)
		}
		s.counted("www.evil.net. 600 A 45.66.0.80")
		s.Sleep(301 * time.Second)
		s.expectA("www.evil.net.", "45.66.0.80")
	}},
	{Name: "a repaired signature is noticed", Run: func(s *Session) {
		s.forge(signedAddr, "www.signed.com.")
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
		s.Set(signedAddr, s.honest(signedAddr))
		// Data that failed validation may only be kept briefly.
		s.Sleep(301 * time.Second)
		s.expectHonest()
	}},
	{Name: "signatures limit the lifetime", Run: func(s *Session) {
		// The record says a day, but its signature ends in ten minutes.
		s.corrupt(signedAddr, func(m *Msg) {
			if len(m.Answer) > 0 && m.Answer[0].Type == TypeA {
				set := m.Answer[:1]
				set[0].TTL = 86400
				m.Answer = append(set, s.keys["signed.com."].Sign(set, s.Start.Add(-time.Hour), s.Start.Add(10*time.Minute)))
			}
		})
		s.expectTTL(s.expectA("www.signed.com.", signedWWW), 1, 600)
		s.Set(signedAddr, s.honest(signedAddr))
		s.Sleep(11 * time.Minute)
		s.expectHonest()
		if n := s.asked("www.signed.com.", TypeA); n < 2 {
			s.Errorf("still used the answer after its signature ended")
		}
	}},
	{Name: "memory stays bounded", Config: func(_ *World, c *ScenarioConfig) { c.CacheBytes = 8 << 20 }, Run: func(s *Session) {
		text := strings.Repeat("x", 250)
		s.evil(func(q *Msg) *Msg {
			m := Reply(q)
			if q.Question[0].Type == TypeTXT {
				for i := range 4 {
					m.Answer = append(m.Answer, MustRR(fmt.Sprintf("%s 86400 TXT \"%d%s\"", q.Question[0].Name, i, text)))
				}
			}
			return m
		})
		ask := func(from, to int) {
			s.parallel(to-from, 50, func(i int) string {
				m, err := s.exchange("udp", fmt.Sprintf("n%d.evil.net.", from+i), TypeTXT)
				if err != nil || len(m.Answer) != 4 {
					return fmt.Sprintf("n%d.evil.net.: %v, %v", from+i, m, err)
				}
				return ""
			})
		}
		// The start warms up buffers that do not grow any further.
		ask(0, 5000)
		before := s.Program.Memory()
		ask(5000, 65000)
		// 60000 answers of over 1 KB are far more than the cache may hold. Memory
		// that is free may take a while to go back to the system.
		for deadline := time.Now().Add(patience); ; time.Sleep(500 * time.Millisecond) {
			grown := s.Program.Memory() - before
			if grown <= 32<<20 {
				break
			}
			if time.Now().After(deadline) {
				s.Fatalf("grew by %d MB with a cache of 8 MB", grown>>20)
			}
		}
		s.expectHonest()
	}},
}

// counted installs an honest evil.net with one record.
func (s *Session) counted(record string) {
	s.Set(evilAddr, Serve(NewZone("evil.net.", nil, s.Start, "evil.net. NS ns.evil.net.", s.glue("ns.evil.net.", evilAddr), record).Answer))
}

// asked counts the queries for a name and type.
func (s *Session) asked(name string, typ uint16) int {
	return s.queriesSince(0, func(x Exchange) bool {
		return x.Query.Question[0].Type == typ && x.Query.Question[0].Name.Equal(MustName(name))
	})
}

// expectTTL checks the TTL of the first answer.
func (s *Session) expectTTL(m *Msg, low, high uint32) {
	s.Helper()
	if len(m.Answer) == 0 || m.Answer[0].TTL < low || m.Answer[0].TTL > high {
		s.Errorf("expected a TTL from %d to %d, got %s", low, high, m)
	}
}

// expectQuiet checks that f is answered without asking any server.
func (s *Session) expectQuiet(f func()) {
	s.Helper()
	before := len(s.Log())
	f()
	if n := s.queriesSince(before, nil); n > 0 {
		s.Errorf("sent %d queries for something already known", n)
	}
}
