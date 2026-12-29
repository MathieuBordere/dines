package lookuptest

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// signedLab has a signed root, and these zones below it, each with a server of
// its own. A zone without a key is delegated as unsigned. Of the zones elsewhere,
// the root only has the DS records. The trust anchor "." is the root's key.
func signedLab(t *testing.T, config dnstest.ScenarioConfig, zones []*zone, f func(l *lab), elsewhere ...*zone) {
	servers := map[string]server{}
	top := newZone(".", true, ". 3600 NS a.root.", "a.root. 3600 A "+root)
	for i, z := range zones {
		address := fmt.Sprintf("192.0.2.%d", i+1)
		z.records = append(z.records, dnstest.MustRR(z.name+" 3600 NS ns."+z.name), dnstest.MustRR("ns."+z.name+" 3600 A "+address))
		for _, ns := range z.find(z.name, dnstest.TypeNS) {
			top.records = append(append(top.records, ns), z.find(dnstest.Name(ns.Data).String(), dnstest.TypeA)...)
		}
		if z.key != nil {
			top.delegate(z)
		}
		servers[address] = serve(z)
	}
	for _, z := range elsewhere {
		top.records = append(top.records, dnstest.MustRR(z.name+" 3600 NS ns1.one."))
		top.delegate(z)
	}
	servers[root] = serve(top)
	if config.TrustAnchors == nil {
		config.TrustAnchors = []string{"."}
	}
	if i := slices.Index(config.TrustAnchors, "."); i >= 0 {
		config.TrustAnchors[i] = top.key.Anchor()
	}
	inLab(t, config, servers, f)
}

// want asks, and checks the code, the AD flag and the address or name.
func (l *lab) want(name string, kind, code uint16, secure bool, data string) *dnstest.Msg {
	l.Helper()
	m, _ := l.askFor(name, kind, true, false)
	if m.Rcode != code || (m.Flags&dnstest.FlagAD != 0) != secure {
		l.Errorf("%s %s: %s", name, dnstest.TypeString(kind), m)
	}
	if data != "" && (len(m.Answer) == 0 || !strings.HasSuffix(m.Answer[0].String(), data)) {
		l.Errorf("%s %s has no %s: %s", name, dnstest.TypeString(kind), data, m)
	}
	return m
}

func (l *lab) askFor(name string, kind uint16, proofs, checkingDisabled bool) (*dnstest.Msg, time.Duration) {
	q := dnstest.Msg{ID: 1, Flags: dnstest.FlagRD, Question: []dnstest.Question{{Name: dnstest.MustName(name), Type: kind, Class: 1}}}
	q.EDNS = &dnstest.EDNS{Size: 1232, DO: proofs}
	if checkingDisabled {
		q.Flags |= dnstest.FlagCD
	}
	began := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m, err := dnstest.Unpack(l.resolve(ctx, q.Pack()))
	if err != nil {
		l.Errorf("%s: no answer: %v", name, err)
		return &dnstest.Msg{Rcode: 99}, time.Since(began)
	}
	return m, time.Since(began)
}

// asked counts the queries since a moment.
func (l *lab) asked(f func()) []sent {
	before := len(l.queries())
	f()
	return l.queries()[before:]
}

func (l *lab) quietly(f func()) {
	l.Helper()
	if asked := l.asked(f); len(asked) != 0 {
		l.Errorf("servers were asked: %v", asked)
	}
}

// Referrals and replies bring the DS records and proofs along, so only keys
// need queries of their own, and only once.
func TestKeysAreFetchedOnce(t *testing.T) {
	one := newZone("one.", true, "www.one. 60 A 192.0.2.80", "mail.one. 60 A 192.0.2.81")
	signedLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, []*zone{one}, func(l *lab) {
		kinds := map[uint16]int{}
		for _, q := range l.asked(func() { l.want("www.one.", dnstest.TypeA, 0, true, "192.0.2.80") }) {
			kinds[q.kind]++
		}
		if len(kinds) != 2 || kinds[dnstest.TypeA] != 2 || kinds[dnstest.TypeDNSKEY] != 2 {
			l.Errorf("the first name took %v", kinds)
		}
		if n := len(l.asked(func() { l.want("mail.one.", dnstest.TypeA, 0, true, "192.0.2.81") })); n != 1 {
			l.Errorf("the second name took %d queries", n)
		}
	})
}

// Signatures count wherever they are in a reply.
func TestLargeSignedSet(t *testing.T) {
	one := newZone("one.", true)
	for i := range 2000 {
		one.records = append(one.records, dnstest.MustRR(fmt.Sprintf("www.one. 60 A 192.0.%d.%d", i/256, i%256)))
	}
	signedLab(t, dnstest.ScenarioConfig{}, []*zone{one}, func(l *lab) {
		if m := l.want("www.one.", dnstest.TypeA, 0, true, ""); len(m.Answer) != 2001 {
			l.Errorf("%d records arrived", len(m.Answer))
		}
	})
}

// D15: proofs in the cache answer other questions too.
func TestProofsAreReused(t *testing.T) {
	for _, nsec3 := range []bool{false, true} {
		t.Run(fmt.Sprint("NSEC3 ", nsec3), func(t *testing.T) {
			one := newZone("one.", true, "*.wild.one. 3600 A 192.0.2.80", "*.alias.one. 3600 CNAME a.wild.one.", "www.one. 3600 A 192.0.2.81")
			one.nsec3 = nsec3
			signedLab(t, dnstest.ScenarioConfig{}, []*zone{one}, func(l *lab) {
				// With hashes, it takes more names to see all spans.
				for i := range 40 {
					l.want(fmt.Sprintf("n%d.one.", i), dnstest.TypeA, dnstest.RcodeNXDomain, true, "")
					l.want(fmt.Sprintf("n%d.wild.one.", i), dnstest.TypeA, 0, true, "192.0.2.80")
				}
				l.want("a.alias.one.", dnstest.TypeA, 0, true, "a.wild.one.")
				l.want("www.one.", dnstest.TypeMX, 0, true, "")
				l.quietly(func() {
					l.want("nope.one.", dnstest.TypeA, dnstest.RcodeNXDomain, true, "")
					l.want("nope.one.", dnstest.TypeMX, dnstest.RcodeNXDomain, true, "")
					l.want("much.lower.nope.one.", dnstest.TypeA, dnstest.RcodeNXDomain, true, "")
					l.want("www.one.", dnstest.TypeAAAA, 0, true, "")
					l.want("other.wild.one.", dnstest.TypeA, 0, true, "192.0.2.80")
					l.want("lower.other.wild.one.", dnstest.TypeA, 0, true, "192.0.2.80")
					l.want("other.alias.one.", dnstest.TypeA, 0, true, "a.wild.one.")
				})
				// The proofs of what is missing live for 3 hours at most, and those here for one.
				time.Sleep(3601 * time.Second)
				if n := len(l.asked(func() { l.want("late.one.", dnstest.TypeA, dnstest.RcodeNXDomain, true, "") })); n == 0 {
					l.Error("old proofs were used")
				}
			})
		})
	}
}

// D15: an opt-out span says nothing about names in it, so their servers are
// asked. Such answers aren't secure (D11).
func TestOptOutIsNotReused(t *testing.T) {
	opt := newZone("opt.", true, "signed.opt. 3600 A 192.0.2.80", "plain.opt. 3600 NS ns.plain.opt.", "ns.plain.opt. 3600 A 192.0.2.2", "*.wild.opt. 3600 A 192.0.2.82")
	opt.nsec3, opt.optOut = true, true
	plain := newZone("plain.opt.", false, "www.plain.opt. 60 A 192.0.2.81")
	signedLab(t, dnstest.ScenarioConfig{}, []*zone{opt}, func(l *lab) {
		l.servers["192.0.2.2"] = serve(plain)
		l.want("signed.opt.", dnstest.TypeA, 0, true, "192.0.2.80")
		for i := range 20 {
			name := fmt.Sprintf("n%d.opt.", i)
			if n := len(l.asked(func() { l.want(name, dnstest.TypeA, dnstest.RcodeNXDomain, false, "") })); n == 0 {
				l.Errorf("nobody was asked for %s", name)
			}
		}
		for i := range 5 {
			name := fmt.Sprintf("n%d.wild.opt.", i)
			if n := len(l.asked(func() { l.want(name, dnstest.TypeA, 0, false, "192.0.2.82") })); n == 0 {
				l.Errorf("nobody was asked for %s", name)
			}
		}
		l.want("www.plain.opt.", dnstest.TypeA, 0, false, "192.0.2.81")
		l.want("no.plain.opt.", dnstest.TypeA, dnstest.RcodeNXDomain, false, "")
	})
}

// The same if only one record has the flag, and came with a secure answer.
func TestOptOutInOneGap(t *testing.T) {
	mix := newZone("mix.", true, "www.mix. 3600 A 192.0.2.80", "*.wild.mix. 3600 A 192.0.2.81")
	mix.nsec3, mix.flagged = true, "www.mix."
	signedLab(t, dnstest.ScenarioConfig{}, []*zone{mix}, func(l *lab) {
		l.want("www.mix.", dnstest.TypeMX, 0, true, "")
		inside, reused := 0, 0
		for i := range 60 {
			name := fmt.Sprintf("n%d.wild.mix.", i)
			open := mix.spans(name)[0].Data[1] == 1
			n := len(l.asked(func() { l.want(name, dnstest.TypeA, 0, !open, "192.0.2.81") }))
			switch {
			case open && n == 0:
				l.Errorf("nobody was asked for %s", name)
			case open:
				inside++
			case n == 0:
				reused++
			}
		}
		if inside == 0 || reused == 0 {
			l.Errorf("%d names in the gap and %d reused answers test too little", inside, reused)
		}
	})
}

// The same for the gap with the wildcard. A server's reply counts as secure,
// since that only depends on the next closer name (RFC 5155, section 9.2).
func TestOptOutOverWildcard(t *testing.T) {
	for _, open := range []bool{false, true} {
		t.Run(fmt.Sprint("opt-out ", open), func(t *testing.T) {
			mix := newZone("mix.", true, "a.mix. 3600 A 192.0.2.80", "b.mix. 3600 A 192.0.2.80", "c.mix. 3600 A 192.0.2.80")
			mix.nsec3 = true
			signedLab(t, dnstest.ScenarioConfig{}, []*zone{mix}, func(l *lab) {
				flag := func(name string) bool { return mix.spans(name)[0].Data[1] == 1 }
				if open {
					owners := mix.owners()
					for i := 0; !flag("*.mix."); i++ {
						mix.flagged = owners[i]
					}
				}
				secure, reused := 0, 0
				for i := range 60 {
					name := fmt.Sprintf("n%d.mix.", i)
					n := len(l.asked(func() { l.want(name, dnstest.TypeA, dnstest.RcodeNXDomain, !flag(name), "") }))
					if !flag(name) {
						secure++
					}
					if n == 0 {
						reused++
					}
				}
				if secure < 10 || open != (reused == 0) {
					l.Errorf("%d of %d secure answers came from the cache", reused, secure)
				}
			})
		})
	}
}

// The same if the cache still has a wildcard that is gone, below a name that is
// gone too. Then the closest name that exists is above both.
func TestOptOutOverWildcardAndOldOne(t *testing.T) {
	mix := newZone("mix.", true, "*.b.mix. 3600 A 192.0.2.80", "a83.mix. 3600 A 192.0.2.81")
	mix.nsec3 = true
	signedLab(t, dnstest.ScenarioConfig{}, []*zone{mix}, func(l *lab) {
		l.want("x.b.mix.", dnstest.TypeA, 0, true, "192.0.2.80")
		mix.records = slices.DeleteFunc(mix.records, func(rr dnstest.RR) bool { return rr.Name.String() == "*.b.mix." })
		mix.flagged = "a83.mix."
		for i := range 30 {
			l.askFor(fmt.Sprintf("n%d.mix.", i), dnstest.TypeA, true, false)
		}
		gap := func(name string) string { return mix.spans(name)[0].Name.String() }
		star, below := gap("a83.mix."), gap("mix.")
		if gap("*.mix.") != star || gap("b.mix.") != below || gap("*.b.mix.") == star {
			l.Fatal("the names lie in other gaps")
		}
		// The cache looks up the gaps with the name and the one above it, and then finds the old wildcard. For these
		// names it has both gaps by then, so it can also deny the name.
		for _, name := range []string{"c.d57.b.mix.", "c.d77.b.mix.", "c.d120.b.mix.", "c.d139.b.mix.", "c.d150.b.mix."} {
			if one, other := gap(name), gap(name[2:]); (one != star || other != below) && (one != below || other != star) {
				l.Fatalf("%s lies in other gaps", name)
			}
			if asked := l.asked(func() { l.want(name, dnstest.TypeA, dnstest.RcodeNXDomain, true, "") }); len(asked) == 0 {
				l.Errorf("nobody was asked for %s", name)
			}
		}
	})
}

// Choice O: a server that has a zone and one below it gives no referral, so
// the resolver looks for the unsigned delegation itself.
func TestZonesOnOneServer(t *testing.T) {
	one := newZone("one.", true, "deep.sub.one. 3600 NS ns.one.", "www.one. 60 A 192.0.2.80")
	sub := newZone("deep.sub.one.", false, "a.b.deep.sub.one. 60 A 192.0.2.81")
	signedLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, []*zone{one}, func(l *lab) {
		l.servers["192.0.2.1"] = serve(one, sub)
		l.want("a.b.deep.sub.one.", dnstest.TypeA, 0, false, "192.0.2.81")
		l.want("no.deep.sub.one.", dnstest.TypeA, dnstest.RcodeNXDomain, false, "")
		l.want("www.one.", dnstest.TypeA, 0, true, "192.0.2.80")
	})
	// Without such a delegation the data is bogus.
	one = newZone("one.", true, "deep.sub.one. 60 A 192.0.2.80")
	signedLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, []*zone{one}, func(l *lab) {
		l.servers["192.0.2.1"] = serve(one, sub)
		l.want("a.b.deep.sub.one.", dnstest.TypeA, dnstest.RcodeServFail, false, "")
	})
}

// A trust anchor counts below an unsigned zone too, and only there.
func TestAnchorBelowUnsignedZone(t *testing.T) {
	two := newZone("two.", false, "island.two. 3600 NS ns.two.", "www.two. 60 A 192.0.2.80")
	island := newZone("island.two.", true, "www.island.two. 60 A 192.0.2.81")
	for _, forged := range []bool{false, true} {
		config := dnstest.ScenarioConfig{TrustAnchors: []string{island.key.Anchor()}}
		signedLab(t, config, []*zone{two}, func(l *lab) {
			island := island
			if forged {
				island = newZone("island.two.", false, "www.island.two. 60 A 192.0.2.66")
			}
			l.servers["192.0.2.1"] = serve(two, island)
			l.want("www.two.", dnstest.TypeA, 0, false, "192.0.2.80")
			if forged {
				l.want("www.island.two.", dnstest.TypeA, dnstest.RcodeServFail, false, "")
			} else {
				l.want("www.island.two.", dnstest.TypeA, 0, true, "192.0.2.81")
			}
		})
	}
}

// The addresses of servers need no validation, because the data that comes from
// there is validated itself. Clients that ask for the address get a failure.
func TestBadlySignedServerAddress(t *testing.T) {
	one := newZone("one.", true, "ns1.one. 3600 A 192.0.2.2")
	two := newZone("two.", true, "www.two. 60 A 192.0.2.80")
	signedLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, []*zone{one}, func(l *lab) {
		l.servers["192.0.2.1"] = after(quick, func(q *dnstest.Msg) *dnstest.Msg {
			m := one.reply(q)
			for i := range m.Answer {
				if q.Question[0].Type == dnstest.TypeA && m.Answer[i].Type == dnstest.TypeRRSIG {
					m.Answer[i].Data = slices.Clone(m.Answer[i].Data)
					m.Answer[i].Data[len(m.Answer[i].Data)-1] ^= 1
				}
			}
			return m
		})
		l.servers["192.0.2.2"] = serve(two)
		l.want("www.two.", dnstest.TypeA, 0, true, "192.0.2.80")
		l.want("ns1.one.", dnstest.TypeA, dnstest.RcodeServFail, false, "")
	}, two)
}

// Choice P: after three bogus replies nobody else is asked, and only the
// clients that don't want validation get what arrived.
func TestThreeBogusRepliesAreEnough(t *testing.T) {
	one := newZone("one.", true, "www.one. 60 A 192.0.2.80")
	for i := 11; i < 16; i++ {
		one.records = append(one.records, dnstest.MustRR(fmt.Sprintf("one. 3600 NS s%d.one.", i)), dnstest.MustRR(fmt.Sprintf("s%d.one. 3600 A 192.0.2.%d", i, i)))
	}
	signedLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, []*zone{one}, func(l *lab) {
		bad := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
			if q.Question[0].Type == dnstest.TypeA {
				return answers("www.one. 60 A 192.0.2.66")(q)
			}
			return one.reply(q)
		})
		l.servers["192.0.2.1"] = bad
		for i := 11; i < 16; i++ {
			l.servers[fmt.Sprintf("192.0.2.%d", i)] = bad
		}
		l.want("one.", dnstest.TypeNS, 0, true, "")
		count := 0
		for _, q := range l.asked(func() { l.want("www.one.", dnstest.TypeA, dnstest.RcodeServFail, false, "") }) {
			if q.name == "www.one." && q.kind == dnstest.TypeA {
				count++
			}
		}
		if count != 3 {
			l.Errorf("%d servers were asked", count)
		}
		if m, _ := l.askFor("www.one.", dnstest.TypeA, false, true); m.Rcode != 0 || len(m.Answer) != 1 || m.Flags&dnstest.FlagAD != 0 {
			l.Errorf("without validation: %s", m)
		}
		l.quietly(func() { l.want("www.one.", dnstest.TypeA, dnstest.RcodeServFail, false, "") })
	})
}

// data is what a reply says, without signatures and TTLs. Signatures don't
// cover the case of names.
func data(m *dnstest.Msg) []string {
	out := []string{fmt.Sprint(m.Rcode)}
	for _, rr := range m.Answer {
		if rr.Type != dnstest.TypeRRSIG {
			out = append(out, fmt.Sprintf("%s %d %x", rr.Name.Lower(), rr.Type, bytes.ToLower(rr.Data)))
		}
	}
	slices.Sort(out)
	return out
}

// lies is a server that damages or forges some replies. It knows all that the
// honest ones ever sign, and may send it at the wrong time.
func lies(honest server, pool []dnstest.Question) server {
	return func(network string, q *dnstest.Msg) (time.Duration, []byte) {
		wait, packet := honest(network, q)
		// Without its keys, nothing in a zone gets an answer for minutes.
		if rand.IntN(3) != 0 || q.Question[0].Type == dnstest.TypeDNSKEY && rand.IntN(4) != 0 {
			return wait, packet
		}
		m, err := dnstest.Unpack(packet)
		if err != nil {
			panic(err)
		}
		_, packet = honest(network, &dnstest.Msg{ID: q.ID, Question: []dnstest.Question{pool[rand.IntN(len(pool))]}})
		other, err := dnstest.Unpack(packet)
		if err != nil {
			panic(err)
		}
		name := q.Question[0].Name
		forged := dnstest.MustRR("x. 60 A 192.0.2.66")
		forged.Name = name
		part := &m.Answer
		if len(m.Answer) == 0 || rand.IntN(3) == 0 {
			part = &m.Authority
		}
		switch rand.IntN(10) {
		case 0:
			unsigned := func(rr dnstest.RR) bool { return rr.Type == dnstest.TypeRRSIG }
			m.Answer, m.Authority = slices.DeleteFunc(m.Answer, unsigned), slices.DeleteFunc(m.Authority, unsigned)
		case 1:
			if len(*part) > 0 {
				rr := &(*part)[rand.IntN(len(*part))]
				rr.Data = slices.Clone(rr.Data)
				rr.Data[len(rr.Data)-1-rand.IntN(min(4, len(rr.Data)))] ^= 1 << rand.IntN(8)
			}
		case 2:
			m.Answer, m.Authority, m.Rcode = other.Answer, other.Authority, other.Rcode
		case 3:
			if len(*part) > 0 {
				i := rand.IntN(len(*part))
				*part = slices.Delete(*part, i, i+1)
			}
		case 4:
			m.Rcode ^= dnstest.RcodeNXDomain
		case 5:
			m.Answer = append(m.Answer, forged)
		case 6:
			m.Answer, m.Authority, m.Rcode = []dnstest.RR{forged}, nil, 0
		case 7:
			m.Answer, m.Rcode, m.Authority = nil, dnstest.RcodeNXDomain, append(m.Authority, other.Authority...)
		case 8:
			for i := range other.Answer {
				other.Answer[i].Name = name
			}
			m.Answer, m.Authority, m.Rcode = other.Answer, other.Authority, 0
		case 9:
			m.Flags &^= dnstest.FlagAA
			ns := dnstest.MustRR("x. 60 NS ns.evil.")
			ns.Name = name
			address := dnstest.MustRR("ns.evil. 60 A 192.0.2.99")
			m.Answer, m.Authority, m.Additional = nil, []dnstest.RR{ns}, []dnstest.RR{address}
		}
		return wait, m.Pack()
	}
}

// Whatever servers do to signed data, clients get the truth or a failure.
func TestLiesAboutSignedZones(t *testing.T) {
	zones := func() []*zone {
		one := newZone("one.", true, "www.one. 60 A 192.0.2.80", "*.wild.one. 60 A 192.0.2.81", "real.wild.one. 60 TXT here",
			"alias.one. 60 CNAME www.two.", "a.b.c.one. 60 A 192.0.2.82")
		two := newZone("two.", true, "www.two. 60 A 192.0.2.83", "*.two. 60 TXT star", "alias.two. 60 CNAME x.wild.one.", "low.www.two. 60 A 192.0.2.84")
		two.nsec3 = true
		return []*zone{one, two}
	}
	names := []string{"www.one.", "x.wild.one.", "real.wild.one.", "wild.one.", "alias.one.", "b.c.one.", "a.b.c.one.", "none.one.", "x.none.one.",
		"www.two.", "alias.two.", "x.two.", "x.y.two.", "low.www.two.", "x.www.two.", "one.", "two."}
	kinds := []uint16{dnstest.TypeA, dnstest.TypeTXT, dnstest.TypeDS, dnstest.TypeCNAME, dnstest.TypeDNSKEY}
	var pool []dnstest.Question
	for _, name := range names {
		for _, kind := range append(kinds, dnstest.TypeNS) {
			pool = append(pool, dnstest.Question{Name: dnstest.MustName(name), Type: kind, Class: 1})
		}
	}
	var good, failed atomic.Int32
	t.Cleanup(func() {
		if good.Load() < 2000 || failed.Load() < 500 {
			t.Errorf("%d answers and %d failures test too little", good.Load(), failed.Load())
		}
	})
	for range 60 {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			all := zones()
			truth := map[dnstest.Question][]string{}
			signedLab(t, dnstest.ScenarioConfig{NoMinimisation: rand.IntN(2) == 0}, all, func(l *lab) {
				for _, q := range pool {
					truth[q] = data(l.ends(q))
				}
				for at, honest := range l.servers {
					l.servers[at] = lies(honest, pool)
				}
				l.servers["192.0.2.99"] = after(quick, func(q *dnstest.Msg) *dnstest.Msg {
					return answers(q.Question[0].Name.String() + " 60 A 192.0.2.66")(q)
				})
				for range 150 {
					q := pool[rand.IntN(len(pool))]
					m, took := l.askFor(q.Name.String(), q.Type, true, false)
					switch {
					case took > 13*time.Second:
						l.Errorf("%s: took %v", q.Name, took)
					case m.Rcode == dnstest.RcodeServFail:
						failed.Add(1)
					case m.Flags&dnstest.FlagAD == 0 || !slices.Equal(data(m), truth[q]):
						l.Errorf("%s %s has %v: %s", q.Name, dnstest.TypeString(q.Type), truth[q], m)
					default:
						good.Add(1)
					}
					if rand.IntN(4) == 0 {
						time.Sleep(time.Duration(rand.IntN(60)) * time.Second)
					}
				}
			})
		})
	}
}

// ends is the answer of the honest servers, over aliases.
func (l *lab) ends(q dnstest.Question) *dnstest.Msg {
	out := &dnstest.Msg{}
	for {
		at := root
		for a, zone := range map[string]string{"192.0.2.1": "one.", "192.0.2.2": "two."} {
			if name := q.Name.String(); within(name, zone) && !(name == zone && q.Type == dnstest.TypeDS) {
				at = a
			}
		}
		_, packet := l.servers[at]("udp", &dnstest.Msg{Question: []dnstest.Question{q}})
		m, err := dnstest.Unpack(packet)
		if err != nil {
			panic(err)
		}
		out.Answer, out.Rcode = append(out.Answer, m.Answer...), m.Rcode
		if len(m.Answer) == 0 || m.Answer[0].Type != dnstest.TypeCNAME || q.Type == dnstest.TypeCNAME {
			return out
		}
		q.Name = dnstest.Name(m.Answer[0].Data)
	}
}

// However large a reply is, a question takes less than the second that the
// contract allows.
func TestCostOfLargeReplies(t *testing.T) {
	one := newZone("one.", true, "www.one. 60 A 192.0.2.80")
	set := one.find("www.one.", dnstest.TypeA)
	start, end := began.Add(-24*time.Hour), began.Add(30*24*time.Hour)
	wrong := func(rr dnstest.RR, n int) dnstest.RR {
		sig := one.key.Sign([]dnstest.RR{rr}, start, end)
		sig.Data = binary.BigEndian.AppendUint32(slices.Clone(sig.Data[:len(sig.Data)-4]), uint32(n))
		return sig
	}
	short := func(rr dnstest.RR, n int) dnstest.RR {
		sig := one.key.Sign([]dnstest.RR{rr}, start, end)
		sig.Data = append(slices.Clone(sig.Data[:18+len("\x03one\x00")]), byte(n>>8), byte(n))
		return sig
	}
	address := func(n int) dnstest.RR {
		rr := set[0]
		rr.Data = binary.BigEndian.AppendUint32(nil, uint32(n))
		return rr
	}
	span := func(n int) dnstest.RR {
		owner := fmt.Sprintf("a%d.one.", n)
		return dnstest.RR{Name: dnstest.MustName(owner), Type: dnstest.TypeNSEC, Class: 1, TTL: 60, Data: append([]byte(dnstest.MustName("b."+owner)), 0, 1, 64)}
	}
	fill := func(records []dnstest.RR, room int, next func(n int) []dnstest.RR) []dnstest.RR {
		for n := 0; ; n++ {
			for _, rr := range next(n) {
				if room -= len(rr.Name) + 10 + len(rr.Data); room < 0 {
					return records
				}
				records = append(records, rr)
			}
		}
	}
	proof := func(kind int) func(n int) []dnstest.RR {
		return func(n int) []dnstest.RR {
			switch rr := span(n); kind {
			case 0:
				return []dnstest.RR{rr}
			case 1:
				return []dnstest.RR{rr, short(rr, n)}
			case 2:
				return []dnstest.RR{rr, one.key.Sign([]dnstest.RR{rr}, start, end)}
			default:
				return []dnstest.RR{short(span(0), n)}
			}
		}
	}
	const room = 65000
	replies := map[string]func(m *dnstest.Msg){
		"signatures": func(m *dnstest.Msg) {
			m.Answer = fill(m.Answer[:1], room, func(n int) []dnstest.RR { return []dnstest.RR{wrong(set[0], n)} })
		},
		"signatures and a large set": func(m *dnstest.Msg) {
			m.Answer = fill(nil, room-10000, func(n int) []dnstest.RR { return []dnstest.RR{address(n)} })
			m.Answer = fill(m.Answer, 10000, func(n int) []dnstest.RR { return []dnstest.RR{wrong(set[0], n)} })
		},
		"short signatures after a good one": func(m *dnstest.Msg) {
			m.Answer = fill(m.Answer, room, func(n int) []dnstest.RR { return []dnstest.RR{short(set[0], n)} })
		},
		"a large set that is signed": func(m *dnstest.Msg) {
			m.Answer = fill(nil, room/2, func(n int) []dnstest.RR { return []dnstest.RR{address(n)} })
			m.Answer = append(m.Answer, one.key.Sign(m.Answer, start, end))
			m.Answer = fill(m.Answer, room/2-1000, func(n int) []dnstest.RR { return []dnstest.RR{short(set[0], n)} })
		},
	}
	for kind, name := range []string{"proofs", "proofs with short signatures", "proofs with good signatures", "signatures of one proof"} {
		replies[name] = func(m *dnstest.Msg) { m.Authority = fill(nil, room, proof(kind)) }
		replies[name+" and nothing else"] = func(m *dnstest.Msg) { m.Answer, m.Authority = nil, fill(nil, room, proof(kind)) }
	}
	for name, change := range replies {
		t.Run(name, func(t *testing.T) {
			m := dnstest.Msg{Answer: one.sign(set...)}
			change(&m)
			signedLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, []*zone{one}, func(l *lab) {
				l.servers["192.0.2.1"] = after(quick, func(q *dnstest.Msg) *dnstest.Msg {
					if q.Question[0].Type != dnstest.TypeA {
						return one.reply(q)
					}
					large := dnstest.Reply(q)
					large.Answer, large.Authority = m.Answer, m.Authority
					return large
				})
				l.askFor("www.one.", dnstest.TypeA, true, false)
				t.Logf("%d records took %v, and the costliest event %v", len(m.Answer)+len(m.Authority), l.busy, l.worst)
				if l.busy > time.Second {
					t.Error("this takes too long")
				}
			})
		})
	}
}

// The same for a chain of aliases over many zones, of which all replies are
// large, and full of records that have to be compared. More zones would need more
// checks than a question has.
func TestCostOfManyLargeReplies(t *testing.T) {
	var zones []*zone
	for i := range 13 {
		name := fmt.Sprintf("z%d.", i)
		zones = append(zones, newZone(name, true, fmt.Sprintf("www.%s 60 CNAME www.z%d.", name, i+1)))
	}
	zones = append(zones, newZone("z13.", true, "www.z13. 60 A 192.0.2.80"))
	signedLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, zones, func(l *lab) {
		for i, z := range zones {
			large := map[dnstest.Question]*dnstest.Msg{}
			l.servers[fmt.Sprintf("192.0.2.%d", i+1)] = after(quick, func(q *dnstest.Msg) *dnstest.Msg {
				m := large[q.Question[0]]
				if m == nil {
					m = z.reply(q)
					room := 64000
					for n := 0; room > 200; n++ {
						owner := dnstest.MustName(fmt.Sprintf("a%d.%s", n, z.name))
						span := dnstest.RR{Name: owner, Type: dnstest.TypeNSEC, Class: 1, TTL: 60, Data: append([]byte("\x01b"+string(owner)), 0, 1, 64)}
						sig := z.key.Sign([]dnstest.RR{span}, began.Add(-24*time.Hour), began.Add(24*time.Hour))
						sig.Data = append(slices.Clone(sig.Data[:18+len(z.name)+1]), byte(n>>8), byte(n))
						sig.Data[16] ^= 1 // Another key tag, so this doesn't use up the checks.
						m.Authority = append(m.Authority, span, sig)
						room -= 2*len(owner) + 20 + len(span.Data) + len(sig.Data)
					}
					large[q.Question[0]] = m
				}
				m.ID = q.ID
				return m
			})
		}
		m := l.want("www.z0.", dnstest.TypeA, 0, true, "")
		t.Logf("rcode %d after %d queries and %v, and the costliest event took %v", m.Rcode, len(l.queries()), l.busy, l.worst)
		if l.busy > time.Second {
			t.Error("this takes too long")
		}
	})
}

// Data that comes from a DNAME record doesn't get in the way of proofs for the
// name of that record.
func TestProofsBelowDNAME(t *testing.T) {
	for _, nsec3 := range []bool{false, true} {
		t.Run(fmt.Sprint("NSEC3 ", nsec3), func(t *testing.T) {
			one := newZone("one.", true, "sub.one. 3600 DNAME two.", "www.one. 3600 A 192.0.2.80")
			one.nsec3 = nsec3
			two := newZone("two.", true, "b.two. 3600 A 192.0.2.81", "a.b.two. 3600 A 192.0.2.81")
			signedLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, []*zone{one, two}, func(l *lab) {
				honest := l.servers["192.0.2.1"]
				l.servers["192.0.2.1"] = func(network string, q *dnstest.Msg) (time.Duration, []byte) {
					if name := q.Question[0].Name.Lower().String(); strings.HasSuffix(name, ".sub.one.") {
						return after(quick, func(q *dnstest.Msg) *dnstest.Msg {
							m := dnstest.Reply(q)
							m.Answer = one.sign(one.find("sub.one.", 39)...)
							return m
						})(network, q)
					}
					return honest(network, q)
				}
				l.want("a.b.sub.one.", dnstest.TypeA, 0, true, "")
				l.want("sub.one.", dnstest.TypeMX, 0, true, "")
				l.quietly(func() { l.want("sub.one.", dnstest.TypeAAAA, 0, true, "") })
				if n := len(l.asked(func() { l.want("b.sub.one.", dnstest.TypeA, 0, true, "") })); n > 2 {
					l.Errorf("another name took %d queries", n)
				}
			})
		})
	}
}

// D11.3: a zone whose algorithm isn't supported is insecure, even if its keys
// can't be had.
func TestUnknownAlgorithmWithoutKeys(t *testing.T) {
	one := newZone("one.", true, "www.one. 60 A 192.0.2.80")
	one.key = dnstest.NewKeyWith(dnstest.MustName("one."), dnstest.KSK, 5)
	one.records = slices.DeleteFunc(one.records, func(rr dnstest.RR) bool { return rr.Type == dnstest.TypeDNSKEY })
	signedLab(t, dnstest.ScenarioConfig{}, []*zone{one}, func(l *lab) {
		honest := l.servers["192.0.2.1"]
		l.servers["192.0.2.1"] = func(network string, q *dnstest.Msg) (time.Duration, []byte) {
			if q.Question[0].Type == dnstest.TypeDNSKEY {
				return after(quick, rcode(dnstest.RcodeRefused))(network, q)
			}
			return honest(network, q)
		}
		l.want("www.one.", dnstest.TypeA, 0, false, "192.0.2.80")
	})
}

// D11.2: a zone without DS records is insecure, even if it signs its data and has no keys for that. With DS records, it
// needs its keys.
func TestSignaturesWithoutKeys(t *testing.T) {
	one := newZone("one.", true, "www.one. 60 A 192.0.2.80")
	one.records = slices.DeleteFunc(one.records, func(rr dnstest.RR) bool { return rr.Type == dnstest.TypeDNSKEY })
	signedLab(t, dnstest.ScenarioConfig{}, []*zone{one}, func(l *lab) {
		l.want("www.one.", dnstest.TypeA, dnstest.RcodeServFail, false, "")
		l.want("one.", dnstest.TypeDNSKEY, dnstest.RcodeServFail, false, "")
	})
	whole := newZone("whole.", true, "www.whole. 60 A 192.0.2.80")
	signedLab(t, dnstest.ScenarioConfig{}, []*zone{whole}, func(l *lab) {
		l.want("www.whole.", dnstest.TypeDNSKEY, 0, true, "")
		l.want("nope.whole.", dnstest.TypeDNSKEY, dnstest.RcodeNXDomain, true, "")
	})
	two := newZone("two.", false, "www.two. 60 A 192.0.2.80")
	signedLab(t, dnstest.ScenarioConfig{}, []*zone{two}, func(l *lab) {
		two.key = dnstest.NewKey(dnstest.MustName("two."), dnstest.KSK)
		l.want("www.two.", dnstest.TypeA, 0, false, "192.0.2.80")
		l.want("www.two.", dnstest.TypeMX, 0, false, "")
		l.want("two.", dnstest.TypeDNSKEY, 0, false, "")
	})
}

// A DNAME record is judged under its own name, whatever is configured for names
// below it.
func TestDNAMEAboveOtherSettings(t *testing.T) {
	for _, test := range []struct{ name, insecure, anchor string }{
		{"insecure domain", "www.sub.one.", ""},
		{"trust anchor", "", "www.sub.one."},
	} {
		for _, signed := range []bool{true, false} {
			t.Run(fmt.Sprint(test.name, " signed ", signed), func(t *testing.T) {
				one := newZone("one.", signed, "sub.one. 3600 DNAME two.")
				two := newZone("two.", true, "www.two. 3600 A 192.0.2.81")
				config := dnstest.ScenarioConfig{NoMinimisation: true}
				if test.insecure != "" {
					config.InsecureDomains = []string{test.insecure}
				} else {
					key := dnstest.NewKey(dnstest.MustName(test.anchor), dnstest.KSK)
					config.TrustAnchors = []string{".", key.Anchor()}
				}
				signedLab(t, config, []*zone{one, two}, func(l *lab) {
					honest := l.servers["192.0.2.1"]
					l.servers["192.0.2.1"] = func(network string, q *dnstest.Msg) (time.Duration, []byte) {
						if !strings.HasSuffix(q.Question[0].Name.Lower().String(), ".sub.one.") {
							return honest(network, q)
						}
						return after(quick, func(q *dnstest.Msg) *dnstest.Msg {
							m := dnstest.Reply(q)
							m.Answer = one.sign(one.find("sub.one.", 39)...)
							return m
						})(network, q)
					}
					l.want("www.sub.one.", dnstest.TypeA, 0, signed, "")
				})
			})
		}
	}
}

// A proof counts for names beside a delegation that has its own trust anchor or
// is configured as insecure. Clients then get all of it, and it is reused.
func TestProofBesideAnotherAnchor(t *testing.T) {
	for _, nsec3 := range []bool{false, true} {
		t.Run(fmt.Sprint("NSEC3 ", nsec3), func(t *testing.T) {
			one := newZone("one.", true, "b.one. 3600 NS ns.b.one.", "ns.b.one. 3600 A 192.0.2.9", "z.one. 3600 A 192.0.2.80")
			one.nsec3 = nsec3
			signedLab(t, dnstest.ScenarioConfig{InsecureDomains: []string{"b.one."}}, []*zone{one}, func(l *lab) {
				for i := range 20 {
					name := fmt.Sprintf("m%d.one.", i)
					m := l.want(name, dnstest.TypeA, dnstest.RcodeNXDomain, true, "")
					if len(m.Authority) != len(one.proof(name, false))+2 {
						l.Errorf("the proof isn't whole: %s", m)
					}
				}
				l.quietly(func() { l.want("nope.one.", dnstest.TypeA, dnstest.RcodeNXDomain, true, "") })
			})
		})
	}
}
