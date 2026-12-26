package lookuptest

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// server answers a query after some time. Without bytes it breaks the
// connection. A negative time means never.
type server func(network string, q *dnstest.Msg) (time.Duration, []byte)

// sent is a query that arrived at a server.
type sent struct {
	at      time.Duration
	network string
	server  string
	name    string
	kind    uint16
	plain   bool
}

// lab is an internet with servers that these tests make up.
type lab struct {
	*testing.T
	*shell
	servers map[string]server
	began   time.Time
	mu      sync.Mutex
	log     []sent
}

func inLab(t *testing.T, config dnstest.ScenarioConfig, servers map[string]server, f func(l *lab)) {
	show := path(t)
	synctest.Test(t, func(t *testing.T) {
		l := &lab{T: t, servers: servers, began: time.Now()}
		if config.RootServers == nil {
			config.RootServers = []netip.Addr{netip.MustParseAddr("198.41.0.4")}
		}
		s, err := start(show, config, network{exchange: l.exchange})
		if err != nil {
			t.Fatal(err)
		}
		l.shell = s
		f(l)
		s.mu.Lock()
		if len(s.waiting) == 0 && len(s.sockets) != 0 {
			t.Errorf("%d sockets remain open", len(s.sockets))
		}
		s.mu.Unlock()
		if err := s.stop(); err != nil {
			t.Error(err)
		}
	})
}

func (l *lab) exchange(ctx context.Context, network string, at netip.AddrPort, query []byte) ([]byte, error) {
	q, err := dnstest.Unpack(query)
	if err != nil || len(q.Question) != 1 || q.Flags != 0 || at.Port() != 53 {
		l.Errorf("bad query to %s: %v %v", at, q, err)
		return nil, errors.New("bad query")
	}
	if q.EDNS != nil && (q.EDNS.Size != 1232 || !q.EDNS.DO) {
		l.Errorf("query with EDNS %+v", q.EDNS)
	}
	l.mu.Lock()
	l.log = append(l.log, sent{time.Since(l.began), network, at.Addr().String(), q.Question[0].Name.String(), q.Question[0].Type, q.EDNS == nil})
	l.mu.Unlock()
	s := l.servers[at.Addr().String()]
	if s == nil {
		return nil, errors.New("unreachable")
	}
	wait, reply := s(network, q)
	if wait < 0 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	select {
	case <-time.After(wait):
		return reply, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (l *lab) queries() []sent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.log)
}

// ask gives the answer and how long it took.
func (l *lab) ask(name string, kind uint16) (*dnstest.Msg, time.Duration) {
	q := dnstest.Msg{ID: 1, Flags: dnstest.FlagRD, Question: []dnstest.Question{{Name: dnstest.MustName(name), Type: kind, Class: dnstest.ClassIN}}}
	began := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b := l.resolve(ctx, q.Pack())
	m, err := dnstest.Unpack(b)
	if err != nil {
		l.Errorf("%s: no answer: %v", name, err)
		return &dnstest.Msg{Rcode: 99}, time.Since(began)
	}
	return m, time.Since(began)
}

func silent(string, *dnstest.Msg) (time.Duration, []byte) { return -1, nil }

const quick = 10 * time.Millisecond

func after(wait time.Duration, f func(q *dnstest.Msg) *dnstest.Msg) server {
	return func(_ string, q *dnstest.Msg) (time.Duration, []byte) { return wait, f(q).Pack() }
}

func answers(records ...string) func(q *dnstest.Msg) *dnstest.Msg {
	return func(q *dnstest.Msg) *dnstest.Msg {
		m := dnstest.Reply(q)
		m.Flags |= dnstest.FlagAA
		for _, r := range records {
			m.Answer = append(m.Answer, dnstest.MustRR(r))
		}
		return m
	}
}

// refers answers with NS records and then with addresses.
func refers(servers []string, addresses ...string) func(q *dnstest.Msg) *dnstest.Msg {
	return func(q *dnstest.Msg) *dnstest.Msg {
		m := dnstest.Reply(q)
		for _, r := range servers {
			m.Authority = append(m.Authority, dnstest.MustRR(r))
		}
		for _, r := range addresses {
			m.Additional = append(m.Additional, dnstest.MustRR(r))
		}
		return m
	}
}

func rcode(code uint16) func(q *dnstest.Msg) *dnstest.Msg {
	return func(q *dnstest.Msg) *dnstest.Msg {
		m := dnstest.Reply(q)
		m.Rcode = code
		return m
	}
}

const root = "198.41.0.4"

func TestSilenceEndsInTime(t *testing.T) {
	roots := []netip.Addr{netip.MustParseAddr(root), netip.MustParseAddr("198.41.0.5")}
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true, RootServers: roots}, map[string]server{root: silent, "198.41.0.5": silent}, func(l *lab) {
		m, took := l.ask("a.test.", dnstest.TypeA)
		if m.Rcode != dnstest.RcodeServFail || took > 13*time.Second {
			l.Errorf("%v after %v", m, took)
		}
		var at []time.Duration
		for _, q := range l.queries() {
			at = append(at, q.at.Round(quick))
		}
		ms := time.Millisecond
		if want := []time.Duration{0, 500 * ms, 1000 * ms, 2000 * ms, 3000 * ms, 5500 * ms}; !slices.Equal(at, want) {
			l.Errorf("asked at %v, not at %v", at, want)
		}
		// The failure is remembered for 10 seconds.
		if _, took := l.ask("a.test.", dnstest.TypeA); took > quick || len(l.queries()) != 6 {
			l.Errorf("asked again: %d queries", len(l.queries()))
		}
		time.Sleep(11 * time.Second)
		if l.ask("a.test.", dnstest.TypeA); len(l.queries()) != 12 {
			l.Errorf("%d queries instead of 12", len(l.queries()))
		}
	})
}

func TestLateReplyCounts(t *testing.T) {
	roots := []netip.Addr{netip.MustParseAddr(root), netip.MustParseAddr("198.41.0.5")}
	late := after(900*time.Millisecond, answers("a.test. 60 A 192.0.2.7"))
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true, RootServers: roots}, map[string]server{root: late, "198.41.0.5": silent}, func(l *lab) {
		m, took := l.ask("a.test.", dnstest.TypeA)
		if len(m.Answer) != 1 || took > 2*time.Second {
			l.Errorf("%v after %v", m, took)
		}
	})
}

func TestServerWithoutEDNS(t *testing.T) {
	old := func(_ string, q *dnstest.Msg) (time.Duration, []byte) {
		if q.EDNS != nil {
			return quick, rcode(1)(&dnstest.Msg{ID: q.ID, Question: q.Question}).Pack()
		}
		return quick, answers("a.test. 60 A 192.0.2.7")(q).Pack()
	}
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, map[string]server{root: old}, func(l *lab) {
		m, _ := l.ask("a.test.", dnstest.TypeA)
		if q := l.queries(); len(m.Answer) != 1 || len(q) != 2 || q[0].plain || !q[1].plain {
			l.Errorf("%v after %v", m, q)
		}
	})
	broken := after(quick, rcode(1))
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, map[string]server{root: broken}, func(l *lab) {
		if m, _ := l.ask("a.test.", dnstest.TypeA); m.Rcode != dnstest.RcodeServFail || len(l.queries()) != 2 {
			l.Errorf("%v after %v", m, l.queries())
		}
	})
}

// A zone gets a new server while the cache still has the old one.
func TestZoneMoves(t *testing.T) {
	moved := false
	parent := func(_ string, q *dnstest.Msg) (time.Duration, []byte) {
		address := "192.0.2.1"
		if moved {
			address = "192.0.2.2"
		}
		return quick, refers([]string{"test. 86400 NS ns.test."}, "ns.test. 86400 A "+address)(q).Pack()
	}
	works := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
		return answers(q.Question[0].Name.String() + " 60 A 192.0.2.7")(q)
	})
	old := func(network string, q *dnstest.Msg) (time.Duration, []byte) {
		if moved {
			return quick, rcode(dnstest.RcodeRefused)(q).Pack()
		}
		return works(network, q)
	}
	config := dnstest.ScenarioConfig{NoMinimisation: true}
	inLab(t, config, map[string]server{root: parent, "192.0.2.1": old, "192.0.2.2": works}, func(l *lab) {
		l.ask("a.test.", dnstest.TypeA)
		moved = true
		if m, _ := l.ask("b.test.", dnstest.TypeA); len(m.Answer) != 1 || len(l.queries()) != 5 {
			l.Errorf("%v after %v", m, l.queries())
		}
	})
	moved = false
	inLab(t, config, map[string]server{root: parent, "192.0.2.1": old}, func(l *lab) {
		l.ask("a.test.", dnstest.TypeA)
		moved = true
		count := func() (n int) {
			for _, q := range l.queries() {
				if q.server == root {
					n++
				}
			}
			return n
		}
		for i := range 20 {
			l.ask(fmt.Sprintf("b%d.test.", i), dnstest.TypeA)
		}
		if n := count(); n != 2 {
			l.Errorf("asked the parent %d times instead of 2", n)
		}
	})
}

// Servers without an address are only looked up after the others had a turn.
func TestLookupsWait(t *testing.T) {
	servers := []string{"test. 60 NS ns.test.", "test. 60 NS ns.other."}
	parent := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
		if q.Question[0].Name.String() == "ns.other." {
			return answers("ns.other. 60 A 192.0.2.2")(q)
		}
		return refers(servers, "ns.test. 60 A 192.0.2.1")(q)
	})
	works := after(quick, answers("a.test. 60 A 192.0.2.7"))
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, map[string]server{root: parent, "192.0.2.1": works}, func(l *lab) {
		if m, _ := l.ask("a.test.", dnstest.TypeA); len(m.Answer) != 1 || len(l.queries()) != 2 {
			l.Errorf("%v after %v", m, l.queries())
		}
	})
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, map[string]server{root: parent, "192.0.2.1": silent, "192.0.2.2": works}, func(l *lab) {
		if m, took := l.ask("a.test.", dnstest.TypeA); len(m.Answer) != 1 || took > 600*time.Millisecond {
			l.Errorf("%v after %v, %v", m, took, l.queries())
		}
	})
}

// The first server has nothing to say. As soon as the other one replies, nobody
// waits for the first one anymore.
func TestReplyClosesOthers(t *testing.T) {
	roots := []netip.Addr{netip.MustParseAddr(root), netip.MustParseAddr("198.41.0.5")}
	for range 8 { // The order of the servers is random.
		servers := map[string]server{root: silent}
		inLab(t, dnstest.ScenarioConfig{RootServers: roots}, servers, func(l *lab) {
			seen := map[string]bool{}
			look := func(q *dnstest.Msg) {
				l.shell.mu.Lock()
				defer l.shell.mu.Unlock()
				if name := q.Question[0].Name.String(); !seen[name] {
					seen[name] = true
					if n := len(l.sockets); n != 1 {
						l.Errorf("%d sockets are open at the first query for %s", n, name)
					}
				}
			}
			servers[root] = func(_ string, q *dnstest.Msg) (time.Duration, []byte) {
				look(q)
				return -1, nil
			}
			servers["198.41.0.5"] = func(_ string, q *dnstest.Msg) (time.Duration, []byte) {
				look(q)
				if name := q.Question[0].Name.String(); name != "a.b.c.test." {
					return quick, answers()(q).Pack()
				}
				return quick, answers("a.b.c.test. 60 A 192.0.2.7")(q).Pack()
			}
			if m, _ := l.ask("a.b.c.test.", dnstest.TypeA); len(m.Answer) != 1 {
				l.Errorf("%v", m)
			}
		})
	}
}

// Clients that don't know DNAME records get a CNAME record too (RFC 6672, section 3.1).
func TestDNAMEComesWithAlias(t *testing.T) {
	zone := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
		if q.Question[0].Name.String() == "a.old." {
			return answers("old. 60 DNAME new.")(q)
		}
		return answers("a.new. 60 A 192.0.2.7")(q)
	})
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, map[string]server{root: zone}, func(l *lab) {
		for _, from := range []string{"a server", "the cache"} {
			m, _ := l.ask("a.old.", dnstest.TypeA)
			var got []string
			for _, rr := range m.Answer {
				got = append(got, rr.Name.String()+" "+fmt.Sprint(rr.Type))
			}
			if want := []string{"old. 39", "a.old. 5", "a.new. 1"}; !slices.Equal(got, want) {
				l.Errorf("from %s: %v, not %v", from, got, want)
			}
		}
	})
}

// Each alias comes with signatures of 30 KB. Three of them don't fit in one message.
func TestAliasesWithMuchData(t *testing.T) {
	zone := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
		name := q.Question[0].Name.String()
		m := answers(name + " 60 CNAME a" + name)(q)
		if name == "aaaaa.test." {
			return answers(name + " 60 A 192.0.2.7")(q)
		}
		for i := range 30 {
			signature := bytes.Repeat([]byte{byte(i)}, 1000)
			data := append([]byte{0, 5, 13, 2, 0, 0, 0, 60, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, signature...)
			m.Answer = append(m.Answer, dnstest.RR{Name: q.Question[0].Name, Type: dnstest.TypeRRSIG, Class: dnstest.ClassIN, TTL: 60, Data: data})
		}
		return m
	})
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, map[string]server{root: zone}, func(l *lab) {
		if m, _ := l.ask("aaa.test.", dnstest.TypeA); len(m.Answer) != 3 {
			l.Errorf("two aliases: %d records with code %d", len(m.Answer), m.Rcode)
		}
	})
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, map[string]server{root: zone}, func(l *lab) {
		if m, _ := l.ask("aa.test.", dnstest.TypeA); m.Rcode != dnstest.RcodeServFail || len(l.queries()) != 3 {
			l.Errorf("three aliases: %d records with code %d after %d queries", len(m.Answer), m.Rcode, len(l.queries()))
		}
	})
}

// Two questions need the same first step. The second one waits for the first, and goes on as soon as that is done.
func TestSharedStep(t *testing.T) {
	zone := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
		if name := q.Question[0].Name.String(); name != "test." {
			return answers(name + " 60 A 192.0.2.7")(q)
		}
		m := answers()(q)
		m.Authority = append(m.Authority, dnstest.MustRR("test. 60 SOA . . 1 2 3 4 60"))
		return m
	})
	inLab(t, dnstest.ScenarioConfig{}, map[string]server{root: zone}, func(l *lab) {
		var wg sync.WaitGroup
		for _, name := range []string{"a.test.", "b.test."} {
			wg.Go(func() {
				if m, took := l.ask(name, dnstest.TypeA); len(m.Answer) != 1 || took > 10*quick {
					l.Errorf("%s: %v after %v", name, m, took)
				}
			})
		}
		wg.Wait()
		if q := l.queries(); len(q) != 3 {
			l.Errorf("%d queries instead of 3: %v", len(q), q)
		}
	})
}

func TestTableIsBounded(t *testing.T) {
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, map[string]server{root: silent}, func(l *lab) {
		var wg sync.WaitGroup
		ask := func(name string) { wg.Go(func() { l.ask(name, dnstest.TypeA) }) }
		for i := range 500 {
			ask(fmt.Sprintf("n%d.", i))
		}
		synctest.Wait()
		if m, took := l.ask("new.", dnstest.TypeA); m.Rcode != dnstest.RcodeServFail || took > quick {
			l.Errorf("%v after %v", m, took)
		}
		time.Sleep(2100 * time.Millisecond)
		// Now one of the old questions gives way.
		if _, took := l.ask("new.", dnstest.TypeA); took < time.Second {
			l.Errorf("refused after %v", took)
		}
		wg.Wait()
	})
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, map[string]server{root: silent}, func(l *lab) {
		var wg sync.WaitGroup
		for range 4000 {
			wg.Go(func() { l.ask("same.", dnstest.TypeA) })
		}
		synctest.Wait()
		if m, took := l.ask("same.", dnstest.TypeA); m.Rcode != dnstest.RcodeServFail || took > quick {
			l.Errorf("%v after %v", m, took)
		}
		wg.Wait()
	})
}

// chaos is a server that does something else for each name, but always the same.
func chaos(seed maphash.Seed, address string) server {
	return func(network string, q *dnstest.Msg) (time.Duration, []byte) {
		name := q.Question[0].Name.String()
		r := rand.New(rand.NewPCG(maphash.String(seed, address+name), uint64(q.Question[0].Type)))
		some := func() string { return fmt.Sprintf("n%d.z%d.t%d.", r.IntN(8), r.IntN(6), r.IntN(3)) }
		place := func() string { return fmt.Sprintf("192.0.2.%d", r.IntN(30)) }
		m := dnstest.Reply(q)
		wait := time.Duration(r.IntN(400)) * time.Millisecond
		if r.IntN(8) == 0 {
			wait *= 10
		}
		switch r.IntN(14) {
		case 0:
			return -1, nil
		case 1:
			return wait, nil
		case 2:
			b := make([]byte, 12+r.IntN(40))
			for i := range b {
				b[i] = byte(r.IntN(256))
			}
			binary.BigEndian.PutUint16(b, q.ID)
			return wait, b
		case 3:
			m.Rcode = uint16(r.IntN(12))
		case 4:
			if network == "udp" {
				m.Flags |= dnstest.FlagTC
			}
		case 5, 6:
			m = answers(name + " 60 CNAME " + some())(q)
		case 7:
			_, above, _ := strings.Cut(name, ".")
			if above == "" {
				above = "."
			}
			m = answers(above+" 60 DNAME "+some()[3:], name+" 60 A 192.0.2.9")(q)
		case 8, 9:
			m = answers(name + " 60 A " + place())(q)
		default:
			labels := strings.SplitAfter(name, ".")
			below := strings.Join(labels[r.IntN(len(labels)-1):], "")
			for range 1 + r.IntN(5) {
				ns := some()
				m.Authority = append(m.Authority, dnstest.MustRR(below+" 60 NS "+ns))
				if r.IntN(2) == 0 {
					m.Additional = append(m.Additional, dnstest.MustRR(ns+" 60 A "+place()))
				}
			}
		}
		return wait, m.Pack()
	}
}

// Whatever servers do, each client gets one answer in time, and no question
// causes too many queries.
func TestChaos(t *testing.T) {
	for range 300 {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			seed := maphash.MakeSeed()
			servers := map[string]server{root: chaos(seed, root)}
			for i := range 30 {
				a := fmt.Sprintf("192.0.2.%d", i)
				servers[a] = chaos(seed, a)
			}
			inLab(t, dnstest.ScenarioConfig{NoMinimisation: rand.IntN(2) == 0}, servers, func(l *lab) {
				for i := range 20 {
					before := len(l.queries())
					name := fmt.Sprintf("n%d.z%d.t%d.", rand.IntN(8), rand.IntN(6), rand.IntN(3))
					if _, took := l.ask(name, dnstest.TypeA); took > 13*time.Second {
						l.Errorf("%s: took %v", name, took)
					}
					queries := l.queries()[before:]
					if len(queries) > 150 {
						l.Errorf("%s: %d queries", name, len(queries))
					}
					same := map[sent]int{}
					for _, q := range queries {
						q.at, q.plain = 0, false
						if same[q]++; same[q] > 3 {
							l.Errorf("%s: asked %v too often", name, q)
						}
					}
					if i%5 == 0 {
						time.Sleep(time.Duration(rand.IntN(100)) * time.Second)
					}
				}
				var wg sync.WaitGroup
				for range 100 {
					wg.Go(func() {
						time.Sleep(time.Duration(rand.IntN(5000)) * time.Millisecond)
						name := fmt.Sprintf("n%d.z%d.t%d.", rand.IntN(8), rand.IntN(6), rand.IntN(3))
						if _, took := l.ask(name, dnstest.TypeA); took > 13*time.Second {
							l.Errorf("%s: took %v", name, took)
						}
					})
				}
				wg.Wait()
			})
		})
	}
}
