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

// Choice B: a truncated reply may come while another server has its turn. Then
// TCP runs beside that turn, and only servers that weren't asked yet go in
// between. The servers have numbers in the order in which they are asked.
func TestTruncatedReplyBesideAnotherServer(t *testing.T) {
	ms := time.Millisecond
	type part struct {
		wait time.Duration
		does string
	}
	never := part{-1, ""}
	late := part{600 * ms, "truncate"}
	for _, x := range []struct {
		name    string
		servers int
		parts   map[string]part // Others answer.
		sent    string
		took    time.Duration // 0 if it doesn't matter, nor what is sent later.
	}{
		{"a third server", 3, map[string]part{"udp 0": late, "tcp 0": never, "udp 1": never},
			"0s udp 0, 500ms udp 1, 600ms tcp 0, 1s udp 2", 1010 * ms},
		{"slow TCP", 2, map[string]part{"udp 0": late, "tcp 0": {2900 * ms, ""}, "udp 1": never},
			"0s udp 0, 500ms udp 1, 600ms tcp 0", 3500 * ms},
		{"silent TCP", 2, map[string]part{"udp 0": late, "tcp 0": never, "udp 1": never},
			"0s udp 0, 500ms udp 1, 600ms tcp 0, 3.6s ", 0},
		{"broken TCP during the turn", 3, map[string]part{"udp 0": late, "tcp 0": {200 * ms, "break"}, "udp 1": never},
			"0s udp 0, 500ms udp 1, 600ms tcp 0, 1s udp 2", 1010 * ms},
		{"broken TCP after the turn", 2, map[string]part{"udp 0": late, "tcp 0": {450 * ms, "break"}, "udp 1": never},
			"0s udp 0, 500ms udp 1, 600ms tcp 0, 1.05s ", 0},
		{"useless TCP after the turn", 2, map[string]part{"udp 0": late, "tcp 0": {450 * ms, "truncate"}, "udp 1": never},
			"0s udp 0, 500ms udp 1, 600ms tcp 0, 1.05s udp 1", 0},
		{"more servers than may be open", 6, map[string]part{"udp 0": late, "tcp 0": {2900 * ms, ""}, "udp 1": never, "udp 2": never, "udp 3": never, "udp 4": never, "udp 5": never},
			"0s udp 0, 500ms udp 1, 600ms tcp 0, 1s udp 2, 1.5s udp 3, 2s udp 4, 2.5s udp 5", 3500 * ms},
		{"another TCP that breaks", 2, map[string]part{"udp 0": late, "tcp 0": never, "udp 1": {3000 * ms, "truncate"}, "tcp 1": {quick, "break"}},
			"0s udp 0, 500ms udp 1, 600ms tcp 0, 3.5s tcp 1, 3.6s ", 0},
	} {
		t.Run(x.name, func(t *testing.T) {
			var roots []netip.Addr
			servers, order := map[string]server{}, map[string]int{}
			for i := range x.servers {
				at := netip.AddrFrom4([4]byte{198, 41, 0, byte(4 + i)})
				roots = append(roots, at)
				servers[at.String()] = func(network string, q *dnstest.Msg) (time.Duration, []byte) {
					if _, ok := order[at.String()]; !ok {
						order[at.String()] = len(order)
					}
					m := answers("a.test. 60 A 192.0.2.7")(q)
					does, ok := x.parts[fmt.Sprint(network, " ", order[at.String()])]
					switch {
					case !ok:
						return quick, m.Pack()
					case does.does == "break":
						return does.wait, nil
					case does.does == "truncate":
						m.Answer, m.Flags = nil, m.Flags|dnstest.FlagTC
					}
					return does.wait, m.Pack()
				}
			}
			inLab(t, dnstest.ScenarioConfig{NoMinimisation: true, RootServers: roots}, servers, func(l *lab) {
				m, took := l.ask("a.test.", dnstest.TypeA)
				var all []string
				for _, q := range l.queries() {
					all = append(all, fmt.Sprintf("%v %s %d", q.at.Round(quick), q.network, order[q.server]))
				}
				sent := strings.Join(all, ", ")
				if !strings.HasPrefix(sent, x.sent) {
					l.Errorf("sent %s", sent)
				}
				if x.took != 0 && (len(m.Answer) != 1 || took.Round(quick) != x.took || sent != x.sent) {
					l.Errorf("%v after %v, sent %s", m, took, sent)
				}
			})
		})
	}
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

// names gives what a server was asked.
func (l *lab) names(server string) (out []string) {
	for _, q := range l.queries() {
		if q.server == server {
			out = append(out, q.name)
		}
	}
	return out
}

// The zone below told that sub.test. exists. That doesn't tell the servers of
// test. more, so they get no longer name (R7).
func TestCacheDoesNotShowMore(t *testing.T) {
	top := after(quick, refers([]string{"test. 3600 NS ns.test."}, "ns.test. 3600 A 192.0.2.1"))
	middle := after(quick, refers([]string{"sub.test. 60 NS ns.sub.test."}, "ns.sub.test. 60 A 192.0.2.2"))
	for _, records := range [][]string{{"sub.test. 3600 A 192.0.2.9"}, nil} {
		below := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
			if q.Question[0].Name.String() != "sub.test." {
				return answers("secret.sub.test. 60 A 192.0.2.7")(q)
			}
			m := answers(records...)(q)
			if records == nil {
				m.Authority = append(m.Authority, dnstest.MustRR("sub.test. 3600 SOA . . 1 2 3 4 3600"))
			}
			return m
		})
		inLab(t, dnstest.ScenarioConfig{}, map[string]server{root: top, "192.0.2.1": middle, "192.0.2.2": below}, func(l *lab) {
			l.ask("sub.test.", dnstest.TypeA)
			time.Sleep(65 * time.Second)
			if m, _ := l.ask("secret.sub.test.", dnstest.TypeA); len(m.Answer) != 1 {
				l.Errorf("%v", m)
			}
			for _, name := range l.names("192.0.2.1") {
				if name != "sub.test." {
					l.Errorf("test. was asked for %s", name)
				}
			}
		})
	}
}

// Long names grow by several labels at a time, so the servers of test. can miss
// the start of a zone. What that zone noted about a longer name isn't for them.
func TestNoteOfAnotherZone(t *testing.T) {
	const below = "z6.l5.l4.l3.l2.test."
	middle := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
		if name := q.Question[0].Name.String(); !strings.HasSuffix(name, below) {
			return answers(name + " 60 A 192.0.2.8")(q)
		}
		return refers([]string{below + " 3500 NS ns." + below}, "ns."+below+" 3500 A 192.0.2.2")(q)
	})
	top := after(quick, refers([]string{"test. 86400 NS ns.test."}, "ns.test. 86400 A 192.0.2.1"))
	zone := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
		return answers(q.Question[0].Name.String() + " 60 A 192.0.2.7")(q)
	})
	inLab(t, dnstest.ScenarioConfig{}, map[string]server{root: top, "192.0.2.1": middle, "192.0.2.2": zone}, func(l *lab) {
		// The notes of test. are over at the third question, but not the one that z6 made at the second.
		for i, name := range []string{"n12.n11.n10.n9.n8.k7.", "n12.n11.n10.n9.n8.m7.", "n12.n11.n10.n9.x8.m7."} {
			time.Sleep([]time.Duration{0, 3400, 300}[i] * time.Second)
			if m, _ := l.ask(name+below, dnstest.TypeA); len(m.Answer) != 1 {
				l.Errorf("%v", m)
			}
		}
		names := l.names("192.0.2.1")
		if !slices.Contains(names, "m7."+below) {
			l.Errorf("the case didn't occur: %v", names)
		}
		for _, name := range names {
			if strings.Count(name, ".") > 7 {
				l.Errorf("test. was asked for %s", name)
			}
		}
	})
}

// Servers that answered for a name in between aren't asked for it again.
func TestCacheSavesSteps(t *testing.T) {
	zone := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
		if name := q.Question[0].Name.String(); name != "test." {
			return answers(name + " 60 A 192.0.2.7")(q)
		}
		return answers("test. 60 A 192.0.2.8")(q)
	})
	inLab(t, dnstest.ScenarioConfig{}, map[string]server{root: zone}, func(l *lab) {
		l.ask("a.test.", dnstest.TypeA)
		l.ask("b.test.", dnstest.TypeA)
		if got, want := l.names(root), []string{"test.", "a.test.", "b.test."}; !slices.Equal(got, want) {
			l.Errorf("asked for %v, not %v", got, want)
		}
	})
}

// The CNAME record that comes from a DNAME record is an answer itself (RFC 6672, section 3.1).
func TestQuestionForMadeAlias(t *testing.T) {
	zone := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
		if q.Question[0].Name.String() == "a.old." {
			return answers("old. 60 DNAME new.")(q)
		}
		return rcode(dnstest.RcodeNXDomain)(q)
	})
	for _, first := range []uint16{dnstest.TypeCNAME, dnstest.TypeA} {
		inLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, map[string]server{root: zone}, func(l *lab) {
			l.ask("a.old.", first)
			before := len(l.queries())
			m, _ := l.ask("a.old.", dnstest.TypeCNAME)
			if m.Rcode != 0 || len(m.Answer) != 2 || m.Answer[0].Type != dnstest.TypeDNAME || m.Answer[1].Type != dnstest.TypeCNAME {
				l.Errorf("after type %d: %v", first, m)
			}
			if first == dnstest.TypeCNAME && before != 1 || len(l.queries()) != before {
				l.Errorf("after type %d: %v", first, l.queries())
			}
		})
	}
}

// A server that answered isn't waited for, also if it may not be asked again.
func TestAnsweredSocketCloses(t *testing.T) {
	roots := []netip.Addr{netip.MustParseAddr(root), netip.MustParseAddr("198.41.0.5")}
	// Both don't give an answer, and use up what may be asked over UDP or TCP.
	noEDNS := func(count int, network string, q *dnstest.Msg) (time.Duration, []byte) {
		if count < 3 {
			return -1, nil
		}
		return quick, rcode(1)(q).Pack()
	}
	truncates := func(count int, network string, q *dnstest.Msg) (time.Duration, []byte) {
		m := dnstest.Reply(q)
		switch {
		case network == "udp":
			m.Flags |= dnstest.FlagTC
		case q.EDNS != nil:
			m.Rcode = 1
		default:
			return quick, nil
		}
		return quick, m.Pack()
	}
	for name, reply := range map[string]func(int, string, *dnstest.Msg) (time.Duration, []byte){"no EDNS": noEDNS, "truncates": truncates} {
		t.Run(name, func(t *testing.T) { answeredSocketCloses(t, roots, reply) })
	}
}

func answeredSocketCloses(t *testing.T, roots []netip.Addr, reply func(count int, network string, q *dnstest.Msg) (time.Duration, []byte)) {
	seen := 0
	for range 12 { // The order of the servers is random.
		servers := map[string]server{}
		inLab(t, dnstest.ScenarioConfig{NoMinimisation: true, RootServers: roots}, servers, func(l *lab) {
			count := 0
			servers[root] = func(network string, q *dnstest.Msg) (time.Duration, []byte) {
				if network == "udp" {
					count++
				}
				return reply(count, network, q)
			}
			servers[roots[1].String()] = func(string, *dnstest.Msg) (time.Duration, []byte) {
				l.shell.mu.Lock()
				defer l.shell.mu.Unlock()
				if count == 3 {
					seen++
					if n := len(l.sockets); n != 1 {
						l.Errorf("%d sockets are open", n)
					}
				}
				return -1, nil
			}
			l.ask("a.test.", dnstest.TypeA)
		})
	}
	if seen == 0 {
		t.Error("the case didn't occur")
	}
}

// The IPv4 address of the server is useless, but it has an IPv6 address.
func TestServerWithForbiddenAddress(t *testing.T) {
	zone := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
		switch {
		case q.Question[0].Name.String() != "ns.other.":
			return refers([]string{"test. 60 NS ns.other."})(q)
		case q.Question[0].Type == dnstest.TypeA:
			return answers("ns.other. 60 A 127.0.0.1")(q)
		}
		return answers("ns.other. 60 AAAA 2001:500::1")(q)
	})
	works := after(quick, answers("a.test. 60 A 192.0.2.7"))
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, map[string]server{root: zone, "2001:500::1": works}, func(l *lab) {
		if m, _ := l.ask("a.test.", dnstest.TypeA); len(m.Answer) != 1 {
			l.Errorf("%v after %v", m, l.queries())
		}
	})
}

// A server that didn't respond goes last for a minute, however often others fail.
func TestSilentServerGoesLast(t *testing.T) {
	other := "198.41.0.5"
	roots := []netip.Addr{netip.MustParseAddr(root), netip.MustParseAddr(other)}
	works := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
		if name := q.Question[0].Name.String(); !strings.HasSuffix(name, "bad.") {
			return answers(name + " 60 A 192.0.2.7")(q)
		}
		return refers([]string{"bad. 3600 NS ns.bad."}, "ns.bad. 3600 A 192.0.2.1")(q)
	})
	servers := map[string]server{root: silent, other: works, "192.0.2.1": silent}
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true, RootServers: roots}, servers, func(l *lab) {
		for i := 0; len(l.names(root)) == 0; i++ {
			l.ask(fmt.Sprintf("a%d.", i), dnstest.TypeA)
		}
		began := time.Now()
		for i := range 20 {
			l.ask(fmt.Sprintf("b%d.", i), dnstest.TypeA)
		}
		if n := len(l.names(root)); n != 1 {
			l.Errorf("asked the silent server %d times", n)
		}
		l.ask("x.bad.", dnstest.TypeA)
		var wg sync.WaitGroup
		for i := range 200 {
			wg.Go(func() { l.ask(fmt.Sprintf("y%d.bad.", i), dnstest.TypeA) })
		}
		wg.Wait()
		if n := len(l.names("192.0.2.1")); n < 300 || time.Since(began) > 50*time.Second {
			l.Errorf("%d failures in %v", n, time.Since(began))
		}
		for i := range 20 {
			l.ask(fmt.Sprintf("c%d.", i), dnstest.TypeA)
		}
		if n := len(l.names(root)); n != 1 {
			l.Errorf("asked the silent server %d times after many failures", n)
		}
		time.Sleep(time.Minute)
		for i := range 20 {
			l.ask(fmt.Sprintf("d%d.", i), dnstest.TypeA)
		}
		if n := len(l.names(root)); n != 2 {
			l.Errorf("asked the silent server %d times instead of once more after a minute", n)
		}
	})
}

// Reserved types are asked like any other, before and after the cache made its
// own notes about the same name.
func TestReservedTypes(t *testing.T) {
	works := after(quick, func(q *dnstest.Msg) *dnstest.Msg {
		if q.Question[0].Type != dnstest.TypeA {
			return answers()(q)
		}
		return answers(q.Question[0].Name.String() + " 60 A 192.0.2.7")(q)
	})
	inLab(t, dnstest.ScenarioConfig{}, map[string]server{root: works}, func(l *lab) {
		for range 2 {
			for _, kind := range []uint16{0, 1, 65535} {
				m, _ := l.ask("test.", kind)
				if want := kind == dnstest.TypeA; m.Rcode != 0 || (len(m.Answer) == 1) != want {
					l.Errorf("type %d: %v", kind, m)
				}
			}
			l.ask("a.test.", dnstest.TypeA)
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

// slowNames never replies about names that start with n, except the third time
// about n0.
func slowNames() server {
	count := 0
	return func(_ string, q *dnstest.Msg) (time.Duration, []byte) {
		name := q.Question[0].Name.String()
		switch {
		case name == "alias.":
			return quick, answers("alias. 600 CNAME known.")(q).Pack()
		case name == "a.old.":
			return quick, answers("old. 600 DNAME .")(q).Pack()
		case name == "missing.":
			m := rcode(dnstest.RcodeNXDomain)(q)
			m.Flags |= dnstest.FlagAA
			m.Authority = append(m.Authority, dnstest.MustRR(". 600 SOA . . 1 2 3 4 600"))
			return quick, m.Pack()
		case name == "n0.":
			if count++; count == 3 {
				return time.Second, answers("n0. 600 A 192.0.2.8")(q).Pack()
			}
			return -1, nil
		case name[0] == 'n':
			return -1, nil
		}
		return quick, answers(name + " 600 A 192.0.2.7")(q).Pack()
	}
}

// What needs no server is answered at once in a full table, and nobody gives way for it.
func TestFullTableStillAnswers(t *testing.T) {
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, map[string]server{root: slowNames()}, func(l *lab) {
		known := map[string]int{"known.": 1, "alias.": 2, "a.old.": 3, "missing.": 0, "localhost.": 1, "x.invalid.": 0}
		check := func() {
			before := len(l.queries())
			for name, count := range known {
				m, took := l.ask(name, dnstest.TypeA)
				if m.Rcode == dnstest.RcodeServFail || len(m.Answer) != count || took != 0 {
					l.Errorf("%s: %v after %v", name, m, took)
				}
			}
			if n := len(l.queries()); n != before {
				l.Errorf("%d more queries", n-before)
			}
		}
		l.ask("a.", dnstest.TypeA)
		for name := range known {
			l.ask(name, dnstest.TypeA)
		}
		began := time.Now()
		var wg sync.WaitGroup
		wg.Go(func() {
			if m, _ := l.ask("n0.", dnstest.TypeA); len(m.Answer) != 1 {
				l.Errorf("the oldest question gave way: %v", m)
			}
		})
		time.Sleep(time.Millisecond)
		for i := range 499 {
			wg.Go(func() { l.ask(fmt.Sprintf("n%d.", i+1), dnstest.TypeA) })
		}
		time.Sleep(100 * time.Millisecond)
		check()
		if m, took := l.ask("other.", dnstest.TypeA); m.Rcode != dnstest.RcodeServFail || took != 0 {
			l.Errorf("not full: %v after %v", m, took)
		}
		time.Sleep(2100*time.Millisecond - time.Since(began))
		check()
		wg.Wait()
		// That it was refused isn't remembered.
		if m, _ := l.ask("other.", dnstest.TypeA); len(m.Answer) != 1 {
			l.Errorf("%v", m)
		}
	})
}

// If the oldest question gives way, a client can join another one that is open.
func TestFullOfClients(t *testing.T) {
	inLab(t, dnstest.ScenarioConfig{NoMinimisation: true}, map[string]server{root: slowNames()}, func(l *lab) {
		l.ask("known.", dnstest.TypeA)
		var wg sync.WaitGroup
		var gone time.Duration
		wg.Go(func() { _, gone = l.ask("n1.", dnstest.TypeA) })
		time.Sleep(time.Second)
		for range 3999 {
			wg.Go(func() { l.ask("n2.", dnstest.TypeA) })
		}
		time.Sleep(1100 * time.Millisecond)
		if m, _ := l.ask("known.", dnstest.TypeA); len(m.Answer) != 1 || gone != 0 {
			l.Errorf("%v; the oldest one ended after %v", m, gone)
		}
		before := len(l.queries())
		wg.Go(func() {
			if _, took := l.ask("n2.", dnstest.TypeA); took < time.Second {
				l.Errorf("refused after %v", took)
			}
		})
		synctest.Wait()
		if gone != 2100*time.Millisecond || len(l.queries()) != before {
			l.Errorf("the oldest one ended after %v, and %d queries went out", gone, len(l.queries())-before)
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
