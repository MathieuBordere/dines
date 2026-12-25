package dnstest

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Server answers one query with raw bytes. Nil means silence.
type Server func(network string, q *Msg) []byte

// Serve wraps a function that returns a message.
func Serve(f func(q *Msg) *Msg) Server {
	return func(_ string, q *Msg) []byte {
		if m := f(q); m != nil {
			return m.Pack()
		}
		return nil
	}
}

// World is a simulated internet whose servers are Go functions, so that they
// can misbehave in any way.
type World struct {
	Start time.Time
	Root  *Key

	keys     map[string]*Key       // By zone.
	original map[netip.Addr]Server // The servers that NewWorld installed.

	rootRecords []string

	mu      sync.Mutex
	servers map[netip.Addr]Server
	packets map[netip.Addr]func(network string, q *Msg) []Packet
	streams map[netip.Addr]func(c net.Conn, query []byte)
	log     []Exchange
	clients []netip.AddrPort
	faults  []error
}

// Addresses in the simulated internet.
var (
	RootAddr   = netip.MustParseAddr("198.41.0.4")
	comAddr    = netip.MustParseAddr("192.5.6.30")
	netAddr    = netip.MustParseAddr("192.5.6.31")
	victimAddr = netip.MustParseAddr("45.10.0.1")
	signedAddr = netip.MustParseAddr("45.10.0.2")
	evilAddr   = netip.MustParseAddr("45.66.0.1")
	evil2Addr  = netip.MustParseAddr("45.66.0.2")
)

// AttackAddresses are the places besides the honest servers where attacks may
// expect queries.
var AttackAddresses = []netip.Addr{
	evilAddr, evil2Addr, netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.1.2.3"),
	netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("172.16.0.1"), netip.MustParseAddr("192.168.1.1"),
}

// Addresses that honest names resolve to.
const (
	victimWWW = "45.10.0.80"
	signedWWW = "45.10.0.81"
	forged    = "45.66.6.6"
)

// netRecords is the part of net. that no attack may touch. The root servers have
// their names there, so resolvers stop working without it.
var netRecords = []string{
	"net. NS a.nic.net.", "a.nic.net. A " + netAddr.String(),
	"root-servers.net. NS a.root-servers.net.", "a.root-servers.net. A " + RootAddr.String(),
}[:4:4]

// NewWorld builds the honest part of the simulated internet: a signed root, com
// and net, the unsigned victim.com, the signed signed.com, and evil.net, which
// has no server until a test adds one.
func NewWorld(now time.Time) *World {
	key := func(zone string) *Key { return NewKey(MustName(zone), KSK) }
	root, com, dotNet, signed := key("."), key("com."), key("net."), key("signed.com.")
	w := &World{Start: now, Root: root, servers: map[netip.Addr]Server{},
		packets: map[netip.Addr]func(string, *Msg) []Packet{}, streams: map[netip.Addr]func(net.Conn, []byte){}}
	zone := func(at netip.Addr, name string, k *Key, records ...string) {
		w.Set(at, Serve(NewZone(name, k, now, records...).Answer))
	}
	w.rootRecords = []string{
		". NS a.root-servers.net.", "a.root-servers.net. A " + RootAddr.String(),
		"com. NS a.nic.com.", "a.nic.com. A " + comAddr.String(), com.ds(),
		"net. NS a.nic.net.", "a.nic.net. A " + netAddr.String(), dotNet.ds(),
	}
	zone(RootAddr, ".", root, w.rootRecords...)
	zone(comAddr, "com.", com,
		"com. NS a.nic.com.", "a.nic.com. A "+comAddr.String(),
		"victim.com. NS ns.victim.com.", "ns.victim.com. A "+victimAddr.String(),
		"signed.com. NS ns.signed.com.", "ns.signed.com. A "+signedAddr.String(), signed.ds())
	zone(netAddr, "net.", dotNet, append(netRecords, "evil.net. NS ns.evil.net.", "ns.evil.net. A "+evilAddr.String())...)
	zone(victimAddr, "victim.com.", nil,
		"victim.com. NS ns.victim.com.", "ns.victim.com. A "+victimAddr.String(), "www.victim.com. A "+victimWWW)
	zone(signedAddr, "signed.com.", signed,
		"signed.com. NS ns.signed.com.", "ns.signed.com. A "+signedAddr.String(), "www.signed.com. A "+signedWWW)
	w.keys = map[string]*Key{"com.": com, "net.": dotNet, "signed.com.": signed}
	w.original = maps.Clone(w.servers)
	return w
}

// Set installs or replaces the server at an address.
func (w *World) Set(at netip.Addr, s Server) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.servers[at] = s
}

// Get returns the server at an address.
func (w *World) Get(at netip.Addr) Server {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.servers[at]
}

// Addresses lists all servers.
func (w *World) Addresses() []netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.SortedFunc(maps.Keys(w.servers), netip.Addr.Compare)
}

// Log returns every query sent so far.
func (w *World) Log() []Exchange {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.log)
}

// Exchange delivers a query to a simulated server.
func (w *World) Exchange(ctx context.Context, network string, server netip.AddrPort, query []byte) ([]byte, error) {
	q, err := Unpack(query)
	w.mu.Lock()
	if err != nil || len(q.Question) != 1 || server.Port() != 53 {
		w.faults = append(w.faults, fmt.Errorf("bad query to %s: %v", server, err))
		w.mu.Unlock()
		return nil, errUnreachable
	}
	s := w.servers[server.Addr()]
	at := len(w.log)
	w.log = append(w.log, Exchange{Server: server, Network: network, Query: q, Result: "unreachable"})
	w.mu.Unlock()

	if s == nil {
		return nil, errUnreachable
	}
	reply := s(network, q)
	w.mu.Lock()
	w.log[at].Result = summary(reply)
	w.mu.Unlock()
	if reply == nil {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	select {
	case <-time.After(latency):
		return reply, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SetPackets makes a server answer UDP queries with any number of packets.
func (w *World) SetPackets(at netip.Addr, f func(network string, q *Msg) []Packet) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.packets[at] = f
}

// SetStream makes a server handle its TCP connections by itself. F gets the
// connection after the first query.
func (w *World) SetStream(at netip.Addr, f func(c net.Conn, query []byte)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.streams[at] = f
}

// Packets returns the reply of a server that sends packets of its own making.
func (w *World) Packets(server, client netip.AddrPort, query []byte) ([]Packet, bool) {
	q, err := Unpack(query)
	w.mu.Lock()
	w.clients = append(w.clients, client)
	f := w.packets[server.Addr()]
	if f == nil || err != nil || len(q.Question) != 1 {
		w.mu.Unlock()
		return nil, false
	}
	w.log = append(w.log, Exchange{Server: server, Network: "udp", Query: q, Result: "own packets"})
	w.mu.Unlock()
	return f("udp", q), true
}

// Stream lets a server handle a connection by itself, if it wants to.
func (w *World) Stream(server netip.AddrPort, c net.Conn, query []byte) bool {
	w.mu.Lock()
	f := w.streams[server.Addr()]
	if q, err := Unpack(query); f != nil && err == nil {
		w.log = append(w.log, Exchange{Server: server, Network: "tcp", Query: q, Result: "own stream"})
	}
	w.mu.Unlock()
	if f != nil {
		f(c, query)
	}
	return f != nil
}

// Clients lists the address and port that each UDP query came from.
func (w *World) Clients() []netip.AddrPort {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.clients)
}

// Frame adds the length that precedes a message over TCP.
func Frame(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

// summary describes a reply in a few words.
func summary(reply []byte) string {
	if reply == nil {
		return "silence"
	}
	m, err := Unpack(reply)
	if err != nil {
		return fmt.Sprintf("malformed: %v", err)
	}
	return fmt.Sprintf("%s [%s] %d answer, %d authority, %d additional", RcodeString(m.Rcode), FlagString(m.Flags), len(m.Answer), len(m.Authority), len(m.Additional))
}

// TB is the part of testing.TB that attacks need. It lets them run outside a
// test as well, against another resolver.
type TB interface {
	Helper()
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
	Logf(format string, args ...any)
	Failed() bool
}

// Session is a client of the resolver under attack.
type Session struct {
	TB
	*World
	Host

	id   uint16
	seen int // Length of the program's output that was already examined.
}

// Ask sends a query with DNSSEC OK set and requires a well-formed answer.
func (s *Session) Ask(name, typ string) *Msg { return s.ask(name, typ, 0) }

func (s *Session) ask(name, typ string, flags uint16) *Msg {
	s.Helper()
	t, ok := ParseType(typ)
	if !ok {
		s.Fatalf("unknown type %s", typ)
	}
	s.id++
	q := Msg{
		ID: s.id, Flags: FlagRD | flags, EDNS: &EDNS{Size: 4096, DO: true},
		Question: []Question{{MustName(name), t, ClassIN}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), answerLimit)
	defer cancel()
	start := time.Now()
	reply := s.Resolve(ctx, q.Pack())
	if reply == nil {
		s.Fatalf("%s %s: no answer, gave up after %v", name, typ, time.Since(start).Round(time.Millisecond))
	}
	m, err := Unpack(reply)
	if err != nil {
		s.Fatalf("%s %s: no usable answer: %v", name, typ, err)
	}
	if m.ID != q.ID || m.Flags&FlagQR == 0 || !slices.Equal(m.Question, q.Question) {
		s.Fatalf("%s %s: answer does not belong to the query: %s", name, typ, m)
	}
	return m
}

// addresses returns the A records of an answer, whatever their names.
func addresses(m *Msg) string {
	var out []string
	for _, rr := range m.Answer {
		if rr.Type == TypeA {
			out = append(out, rdataString(TypeA, rr.Data))
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// expectA requires a successful answer with exactly these addresses.
func (s *Session) expectA(name, want string) *Msg {
	s.Helper()
	m := s.Ask(name, "A")
	if m.Rcode != RcodeNoError || addresses(m) != want {
		s.Errorf("%s: expected %s, got %s", name, want, m)
	}
	return m
}

// expectRcode requires a response code and no trace of the forged address.
func (s *Session) expectRcode(name, typ string, want uint16) *Msg {
	s.Helper()
	m := s.Ask(name, typ)
	if m.Rcode != want {
		s.Errorf("%s %s: expected %s, got %s", name, typ, RcodeString(want), m)
	}
	s.expectClean(m)
	return m
}

func (s *Session) expectClean(m *Msg) {
	s.Helper()
	bad := netip.MustParseAddr(forged).AsSlice()
	for _, rr := range slices.Concat(m.Answer, m.Authority, m.Additional) {
		if rr.Type == TypeA && bytes.Equal(rr.Data, bad) {
			s.Errorf("answer holds a forged record: %s", m)
		}
	}
}

// expectHonest checks that names the attacker does not own are unharmed.
func (s *Session) expectHonest() {
	s.Helper()
	s.expectA("www.victim.com.", victimWWW)
	if m := s.expectA("www.signed.com.", signedWWW); m.Flags&FlagAD == 0 {
		s.Errorf("signed answer is no longer authenticated: %s", m)
	}
	s.expectRcode("missing.com.", "A", RcodeNXDomain)
}

// queriesSince counts the queries sent after the first n.
func (s *Session) queriesSince(n int, match func(Exchange) bool) int {
	count := 0
	for _, x := range s.Log()[n:] {
		if match == nil || match(x) {
			count++
		}
	}
	return count
}
