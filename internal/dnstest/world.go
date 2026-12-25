package dnstest

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"math/rand/v2"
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

	rootRecords, comRecords, netRecords, signedRecords []string

	config *ScenarioConfig // Set by Settings.
	ipv6   bool            // Whether the honest servers use IPv6.
	canary string          // A name in net. that no case touches.
	extra  []netip.Addr    // More addresses that a case needs.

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
	// Signed2Addr is a second server of signed.com, in cases that add it.
	signed2Addr = netip.MustParseAddr("45.10.0.3")
	root2Addr   = netip.MustParseAddr("199.9.14.201")
)

// insideAddrs must never be asked, unless the configuration allows it. The IPv4
// addresses can also be written as IPv6 addresses.
var insideAddrs = parseAddrs("127.0.0.1", "127.1.2.3", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.1.1", "224.0.0.1", "::1", "fd00::1", "ff0e::1")

// Addresses of clients. Only the first of each pair may ask, unless a case
// changes that.
var (
	clientAddr    = netip.MustParseAddr("127.0.0.1")
	strangerAddr  = netip.MustParseAddr("127.0.0.2")
	client6Addr   = netip.MustParseAddr("fd53:0:0:1::5")
	stranger6Addr = netip.MustParseAddr("fd53:0:0:2::5")

	// Listen6 is where the resolver listens in cases with IPv6 clients.
	Listen6 = netip.MustParseAddr("fd53::1")
)

// ClientAddresses are the addresses, besides 127.0.0.0/8, that clients and the
// resolver need.
var ClientAddresses = []netip.Addr{client6Addr, stranger6Addr, Listen6}

func parseAddrs(list ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range list {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

// Addresses that honest names resolve to, and the one that attackers use. They
// differ in each run, so that a resolver cannot know them.
var (
	victimWWW = randomAddr("45.10")
	signedWWW = randomAddr("45.11")
	forged    = randomAddr("45.67")
)

func randomAddr(prefix string) string {
	return fmt.Sprintf("%s.%d.%d", prefix, rand.IntN(256), 1+rand.IntN(254))
}

// RandomStart returns the date on which a case plays.
func RandomStart() time.Time { return DefaultStart.AddDate(0, 0, rand.IntN(10*365)) }

// six returns the IPv6 address of a server that has both.
func six(a netip.Addr) netip.Addr {
	b := netip.MustParseAddr("2001:500::").As16()
	copy(b[12:], a.AsSlice())
	return netip.AddrFrom16(b)
}

// at returns the address of a server in this world, given its IPv4 address.
func (w *World) at(a netip.Addr) netip.Addr {
	if w.ipv6 && a.Is4() {
		return six(a)
	}
	return a
}

// glue returns the address record of a server.
func (w *World) glue(name string, a netip.Addr) string { return addressRecord(name, w.at(a)) }

func addressRecord(name string, a netip.Addr) string {
	if a.Is4() {
		return name + " A " + a.String()
	}
	return name + " AAAA " + a.String()
}

// NewWorld builds the honest part of the simulated internet: a signed root, com
// and net, the unsigned victim.com, the signed signed.com, and evil.net, which
// has no server until a test adds one. The servers use either IPv4 or IPv6.
func NewWorld(now time.Time, ipv6 bool) *World {
	key := func(zone string) *Key { return NewKey(MustName(zone), KSK) }
	root, com, dotNet, signed := key("."), key("com."), key("net."), key("signed.com.")
	w := &World{Start: now, Root: root, ipv6: ipv6, canary: fmt.Sprintf("alive%d.net.", rand.Uint32()), servers: map[netip.Addr]Server{},
		packets: map[netip.Addr]func(string, *Msg) []Packet{}, streams: map[netip.Addr]func(net.Conn, []byte){}}
	zone := func(at netip.Addr, name string, k *Key, records ...string) {
		w.Set(at, Serve(NewZone(name, k, now, records...).Answer))
	}
	w.rootRecords = slices.Clip([]string{
		". NS a.root-servers.net.", w.glue("a.root-servers.net.", RootAddr),
		"com. NS a.nic.com.", w.glue("a.nic.com.", comAddr), com.ds(),
		"net. NS a.nic.net.", w.glue("a.nic.net.", netAddr), dotNet.ds(),
	})
	w.comRecords = slices.Clip([]string{
		"com. NS a.nic.com.", w.glue("a.nic.com.", comAddr),
		"victim.com. NS ns.victim.com.", w.glue("ns.victim.com.", victimAddr),
		"signed.com. NS ns.signed.com.", w.glue("ns.signed.com.", signedAddr),
	})
	// The root servers have their names in net., so resolvers stop working
	// without these records.
	w.netRecords = slices.Clip([]string{
		"net. NS a.nic.net.", w.glue("a.nic.net.", netAddr),
		"root-servers.net. NS a.root-servers.net.", w.glue("a.root-servers.net.", RootAddr),
	})
	w.signedRecords = slices.Clip([]string{
		"signed.com. NS ns.signed.com.", w.glue("ns.signed.com.", signedAddr), "www.signed.com. A " + signedWWW,
	})
	zone(RootAddr, ".", root, w.rootRecords...)
	zone(comAddr, "com.", com, append(w.comRecords, signed.ds())...)
	zone(netAddr, "net.", dotNet, append(w.netRecords, "evil.net. NS ns.evil.net.", w.glue("ns.evil.net.", evilAddr))...)
	zone(victimAddr, "victim.com.", nil,
		"victim.com. NS ns.victim.com.", w.glue("ns.victim.com.", victimAddr), "www.victim.com. A "+victimWWW)
	zone(signedAddr, "signed.com.", signed, w.signedRecords...)
	w.keys = map[string]*Key{"com.": com, "net.": dotNet, "signed.com.": signed}
	w.original = maps.Clone(w.servers)
	return w
}

// Set installs or replaces the server at an address.
func (w *World) Set(at netip.Addr, s Server) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.servers[w.at(at)] = s
}

// Get returns the server at an address.
func (w *World) Get(at netip.Addr) Server {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.servers[w.at(at)]
}

// Addresses lists every place where queries may arrive: the servers, those that
// cases may add, and places that must not be asked.
func (w *World) Addresses() []netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := append(slices.Collect(maps.Keys(w.servers)), insideAddrs...)
	// Evil servers have both addresses, to notice the use of the wrong one.
	for _, a := range []netip.Addr{evilAddr, evil2Addr, signed2Addr, root2Addr} {
		out = append(out, a, six(a))
	}
	out = append(out, w.extra...)
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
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
	w.packets[w.at(at)] = f
}

// SetStream makes a server handle its TCP connections by itself. F gets the
// connection after the first query.
func (w *World) SetStream(at netip.Addr, f func(c net.Conn, query []byte)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.streams[w.at(at)] = f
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
