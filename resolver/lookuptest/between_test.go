package lookuptest

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// hides makes a server deny these names, although names below them exist. Some large providers do this.
func hides(honest server, names ...string) server {
	return func(network string, q *dnstest.Msg) (time.Duration, []byte) {
		if !slices.Contains(names, q.Question[0].Name.Lower().String()) {
			return honest(network, q)
		}
		m := dnstest.Reply(q)
		m.Flags |= dnstest.FlagAA
		m.Rcode = dnstest.RcodeNXDomain
		m.Authority = []dnstest.RR{dnstest.MustRR("test. 300 SOA ns. admin. 1 3600 600 864000 300")}
		return quick, m.Pack()
	}
}

// Without a proof, a missing name in between doesn't end the lookup (choice G). The servers still see one label more
// at a time (R7), and what they said is remembered for that name only.
func TestWronglyMissingBetween(t *testing.T) {
	for _, anchors := range [][]string{nil, {}} {
		t.Run(fmt.Sprint("validating ", anchors == nil), func(t *testing.T) {
			one := newZone("test.", false, "www.a.b.test. 60 A 192.0.2.80", "mail.a.b.test. 60 A 192.0.2.81")
			signedLab(t, dnstest.ScenarioConfig{TrustAnchors: anchors}, []*zone{one}, func(l *lab) {
				const server = "192.0.2.1"
				l.servers[server] = hides(l.servers[server], "a.b.test.", "b.test.")
				l.want("www.a.b.test.", dnstest.TypeA, 0, false, "192.0.2.80")
				if got, want := l.names(server), []string{"b.test.", "a.b.test.", "www.a.b.test."}; !slices.Equal(got, want) {
					l.Errorf("asked for %v, not %v", got, want)
				}
				if got := l.asked(func() { l.want("mail.a.b.test.", dnstest.TypeA, 0, false, "192.0.2.81") }); len(got) != 1 {
					l.Errorf("the names in between were asked again: %v", got)
				}
				l.quietly(func() {
					l.want("www.a.b.test.", dnstest.TypeA, 0, false, "192.0.2.80")
					l.want("b.test.", dnstest.TypeA, dnstest.RcodeNXDomain, false, "")
				})
				l.want("nope.a.b.test.", dnstest.TypeA, dnstest.RcodeNXDomain, false, "")
			})
		})
	}
}

// What was said about the name in between isn't an answer for the full name, not even if nobody answers for that.
func TestMissingBetweenIsNoAnswer(t *testing.T) {
	one := newZone("test.", false)
	signedLab(t, dnstest.ScenarioConfig{}, []*zone{one}, func(l *lab) {
		const server = "192.0.2.1"
		honest := l.servers[server]
		l.servers[server] = func(network string, q *dnstest.Msg) (time.Duration, []byte) {
			if q.Question[0].Name.String() == "www.b.test." {
				return quick, rcode(dnstest.RcodeServFail)(q).Pack()
			}
			return honest(network, q)
		}
		for range 2 {
			l.want("www.b.test.", dnstest.TypeA, dnstest.RcodeServFail, false, "")
			time.Sleep(20 * time.Second)
		}
	})
}

// Clients that don't want validation, and the addresses of servers, need no proof either.
func TestWronglyMissingBetweenWithoutChecks(t *testing.T) {
	one := newZone("test.", false, "www.b.test. 60 A 192.0.2.80", "sub.test. 60 NS ns.b.test.", "ns.b.test. 60 A 192.0.2.2")
	below := newZone("sub.test.", false, "www.sub.test. 60 A 192.0.2.82")
	signedLab(t, dnstest.ScenarioConfig{}, []*zone{one}, func(l *lab) {
		const server = "192.0.2.1"
		honest := hides(l.servers[server], "b.test.")
		l.servers[server] = func(network string, q *dnstest.Msg) (time.Duration, []byte) {
			wait, reply := honest(network, q)
			if m, err := dnstest.Unpack(reply); err == nil && len(m.Additional) > 0 && q.Question[0].Name.String() != "test." {
				m.Additional = nil // So the address has to be looked up.
				reply = m.Pack()
			}
			return wait, reply
		}
		l.servers["192.0.2.2"] = serve(below)
		if m, _ := l.askFor("www.b.test.", dnstest.TypeA, false, true); m.Rcode != 0 || len(m.Answer) != 1 {
			l.Errorf("without validation: %s", m)
		}
		l.want("www.sub.test.", dnstest.TypeA, 0, false, "192.0.2.82")
	})
}

// A proof ends the lookup, so nobody sees the rest of the name. Without one, a signed zone can't deny anything.
func TestMissingBetweenInSignedZone(t *testing.T) {
	for _, nsec3 := range []bool{false, true} {
		t.Run(fmt.Sprint("NSEC3 ", nsec3), func(t *testing.T) {
			one := newZone("test.", true, "www.b.test. 60 A 192.0.2.80")
			one.nsec3 = nsec3
			const server = "192.0.2.1"
			signedLab(t, dnstest.ScenarioConfig{}, []*zone{one}, func(l *lab) {
				l.want("secret.deep.nope.test.", dnstest.TypeA, dnstest.RcodeNXDomain, true, "")
				if names := l.names(server); slices.Contains(names, "deep.nope.test.") || slices.Contains(names, "secret.deep.nope.test.") {
					l.Errorf("the server saw %v", names)
				}
			})
			signedLab(t, dnstest.ScenarioConfig{}, []*zone{one}, func(l *lab) {
				l.servers[server] = hides(l.servers[server], "b.test.")
				l.want("www.b.test.", dnstest.TypeA, dnstest.RcodeServFail, false, "")
			})
		})
	}
}

// The same if it can't be judged: neither a bogus denial nor one without evidence counts for the full name.
func TestMissingBetweenWithoutVerdict(t *testing.T) {
	const server = "192.0.2.1"
	one := newZone("test.", true, "www.b.test. 60 A 192.0.2.80")
	for _, isBogus := range []bool{true, false} {
		t.Run(fmt.Sprint("bogus ", isBogus), func(t *testing.T) {
			signedLab(t, dnstest.ScenarioConfig{}, []*zone{one}, func(l *lab) {
				denies := hides(l.servers[server], "b.test.")
				l.servers[server] = func(network string, q *dnstest.Msg) (time.Duration, []byte) {
					if q.Question[0].Type == dnstest.TypeDS && !isBogus {
						return quick, rcode(dnstest.RcodeRefused)(q).Pack()
					}
					return denies(network, q)
				}
				l.want("www.b.test.", dnstest.TypeA, dnstest.RcodeServFail, false, "")
				l.quietly(func() { l.want("www.b.test.", dnstest.TypeA, dnstest.RcodeServFail, false, "") })
				time.Sleep(11 * time.Second)
				if m, _ := l.askFor("www.b.test.", dnstest.TypeA, false, true); m.Rcode != 0 || len(m.Answer) != 1 {
					l.Errorf("without validation: %s", m)
				}
			})
		})
	}
}

// Names far below a missing one take at most one query for each of the 10 steps, and one for the full name.
func TestDeepMissingName(t *testing.T) {
	one := newZone("test.", false)
	signedLab(t, dnstest.ScenarioConfig{}, []*zone{one}, func(l *lab) {
		name := "nope.test."
		for i := range 30 {
			name = fmt.Sprintf("l%d.%s", i, name)
		}
		l.want(name, dnstest.TypeA, dnstest.RcodeNXDomain, false, "")
		if n := len(l.names("192.0.2.1")); n > 11 {
			l.Errorf("%d queries", n)
		}
	})
}
