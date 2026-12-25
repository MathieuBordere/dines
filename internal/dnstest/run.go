package dnstest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// answerLimit is how long a client waits. The servers in scenarios answer
	// at once or never, so anything slower is a stuck resolver.
	answerLimit = 30 * time.Second

	// queryLimit bounds the outgoing queries of one step, to stop loops.
	queryLimit = 1000

	latency = 10 * time.Millisecond
)

// DefaultStart is the clock for scenarios that do not set a date.
var DefaultStart = time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)

// Subject is the resolver under test: it answers one client query.
type Subject func(ctx context.Context, query []byte) []byte

// Exchange is one query that the resolver sent to a simulated server.
type Exchange struct {
	Step    int
	Server  netip.AddrPort
	Network string
	Query   *Msg
	Result  string
}

func (x Exchange) String() string {
	q := "no question"
	if len(x.Query.Question) > 0 {
		q = x.Query.Question[0].Name.String() + " " + TypeString(x.Query.Question[0].Type)
	}
	step := ""
	if x.Step > 0 {
		step = fmt.Sprintf("step %d ", x.Step)
	}
	return fmt.Sprintf("%s%s %s %s -> %s", step, x.Network, x.Server, q, x.Result)
}

// Internet simulates the name servers of a scenario. It has the method set of
// the resolver's Transport.
type Internet struct {
	// Sleep lets time pass. The default is time.Sleep, which suits tests that
	// run inside a synctest bubble.
	Sleep func(time.Duration)

	scenario  *Scenario
	addresses []netip.Addr

	mu     sync.Mutex
	step   int
	sent   int // Queries in the current step.
	fired  map[*Entry]bool
	log    []Exchange
	faults []error
}

// NewInternet returns the simulated servers of s.
func (s *Scenario) NewInternet() *Internet {
	n := &Internet{Sleep: time.Sleep, scenario: s, addresses: s.Addresses(), fired: map[*Entry]bool{}}
	if len(s.Steps) > 0 {
		// Resolvers may fetch the keys and servers of the root when they start.
		n.step = s.Steps[0].ID
	}
	return n
}

// Log returns every query received so far.
func (n *Internet) Log() []Exchange {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.log)
}

func (n *Internet) begin(step int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.step, n.sent = step, 0
}

// fault reports misbehaviour of the resolver, such as malformed queries.
func (n *Internet) fault() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return errors.Join(n.faults...)
}

var errUnreachable = errors.New("network is unreachable")

// Exchange answers a query from the script. A server that stays silent makes it
// wait until ctx ends, as on a real network.
func (n *Internet) Exchange(ctx context.Context, network string, server netip.AddrPort, query []byte) ([]byte, error) {
	reply, err := n.respond(network, server, query)
	if err != nil {
		return nil, err
	}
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

func (n *Internet) respond(network string, server netip.AddrPort, query []byte) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if network != "udp" && network != "tcp" {
		n.faults = append(n.faults, fmt.Errorf("query sent over unknown network %q", network))
		return nil, errUnreachable
	}
	if server.Port() != 53 {
		n.faults = append(n.faults, fmt.Errorf("query sent to port %d of %s", server.Port(), server.Addr()))
		return nil, errUnreachable
	}
	q, err := Unpack(query)
	if err == nil && (q.Flags&FlagQR != 0 || len(q.Question) != 1 || q.Opcode != 0) {
		err = errors.New("not a plain query")
	}
	if err != nil {
		n.faults = append(n.faults, fmt.Errorf("malformed query sent to %s: %w", server, err))
		return nil, errUnreachable
	}
	if n.sent++; n.sent > queryLimit {
		if n.sent == queryLimit+1 {
			n.faults = append(n.faults, fmt.Errorf("step %d sent more than %d queries", n.step, queryLimit))
		}
		return nil, errUnreachable
	}

	reply, result := n.lookup(server.Addr(), q)
	n.log = append(n.log, Exchange{Step: n.step, Server: server, Network: network, Query: q, Result: result})
	if result == "unreachable" {
		return nil, errUnreachable
	}
	return reply, nil
}

// lookup follows Deckard: the first range for this step and address answers,
// then one-shot REPLY steps, and SERVFAIL if nothing matches.
func (n *Internet) lookup(server netip.Addr, q *Msg) ([]byte, string) {
	c := &n.scenario.Config
	if server.Is4() && c.NoIPv4 || server.Is6() && c.NoIPv6 {
		n.faults = append(n.faults, fmt.Errorf("query sent to %s, although that IP version is switched off", server))
		return nil, "unreachable"
	}
	if !slices.Contains(n.addresses, server) {
		return nil, "unreachable"
	}
	inRange := slices.ContainsFunc(n.scenario.Ranges, func(r *Range) bool {
		return slices.Contains(r.Addresses, server)
	})
	for _, r := range n.scenario.Ranges {
		// A server known only from REPLY steps may use any range.
		if n.step < r.From || n.step > r.To || inRange && len(r.Addresses) > 0 && !slices.Contains(r.Addresses, server) {
			continue
		}
		if len(r.Entries) == 0 {
			n.faults = append(n.faults, fmt.Errorf("query sent to %s, which must not be asked", server))
			return nil, "trap"
		}
		for _, e := range r.Entries {
			if e.Check(q) == nil {
				n.fired[e] = true
				return e.reply(q)
			}
		}
		return n.unscripted(server, q)
	}
	for _, st := range n.scenario.Steps {
		if st.Kind == StepReply && st.ID >= n.step && !n.fired[st.Entry] && st.Entry.Check(q) == nil {
			n.fired[st.Entry] = true
			return st.Entry.reply(q)
		}
	}
	return n.unscripted(server, q)
}

// unscripted answers SERVFAIL. Only root servers always know the servers of the
// root, because resolvers may ask for them before anything else (RFC 8109).
func (n *Internet) unscripted(server netip.Addr, q *Msg) ([]byte, string) {
	roots := n.scenario.Config.RootServers
	if q.Question[0].Name != Root || q.Question[0].Type != TypeNS || !slices.Contains(roots, server) {
		return servfail(q), "SERVFAIL, nothing scripted"
	}
	m := Reply(q) // Authoritative, as RFC 8109 requires.
	for i, a := range roots {
		name := MustName(fmt.Sprintf("root%d.", i))
		typ := TypeA
		if a.Is6() {
			typ = TypeAAAA
		}
		m.Answer = append(m.Answer, RR{Name: Root, Type: TypeNS, Class: ClassIN, TTL: 3600, Data: []byte(name)})
		m.Additional = append(m.Additional, RR{Name: name, Type: uint16(typ), Class: ClassIN, TTL: 3600, Data: a.AsSlice()})
	}
	return m.Pack(), "root servers"
}

// Addresses lists where the scenario has servers: the addresses of its ranges
// and those mentioned in REPLY steps. Everything else is unreachable.
func (s *Scenario) Addresses() []netip.Addr {
	var out []netip.Addr
	for _, r := range s.Ranges {
		out = append(out, r.Addresses...)
	}
	for _, st := range s.Steps {
		if st.Kind != StepReply {
			continue
		}
		m := &st.Entry.Msg
		for _, rr := range slices.Concat(m.Answer, m.Authority, m.Additional) {
			if rr.Type != TypeA && rr.Type != TypeAAAA {
				continue
			}
			if a, ok := netip.AddrFromSlice(rr.Data); ok {
				out = append(out, a)
			}
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

func servfail(q *Msg) []byte {
	m := Msg{ID: q.ID, Flags: FlagQR | q.Flags&FlagRD, Rcode: RcodeServFail, Question: q.Question}
	return m.Pack()
}

func (e *Entry) reply(q *Msg) ([]byte, string) {
	if e.DoNotAnswer {
		return nil, "silence"
	}
	where := fmt.Sprintf("line %d", e.Line)
	if e.Raw != nil {
		return e.Raw, where
	}
	m := e.Msg
	if m.final() {
		// Many scripts leave out this flag, which a resolver may insist on.
		m.Flags |= FlagAA
	}
	m.EDNS = nil
	if q.EDNS != nil {
		m.EDNS = &EDNS{Size: 1232, DO: q.EDNS.DO}
	}
	if e.CopyID {
		m.ID = q.ID
		if len(m.Question) > 0 {
			question := m.Question[0]
			question.Name = q.Question[0].Name
			m.Question = []Question{question}
		}
	}
	if e.CopyQuery {
		m.Question = q.Question
	}
	return m.Pack(), where
}

// final tells whether a reply settles the question, instead of referring to
// other servers.
func (m *Msg) final() bool {
	if len(m.Question) != 1 || m.Rcode != RcodeNoError && m.Rcode != RcodeNXDomain {
		return false
	}
	if len(m.Answer) > 0 {
		return slices.ContainsFunc(m.Answer, func(rr RR) bool { return rr.Name.Equal(m.Question[0].Name) })
	}
	has := func(typ uint16) bool {
		return slices.ContainsFunc(m.Authority, func(rr RR) bool { return rr.Type == typ })
	}
	return has(TypeSOA) || !has(TypeNS)
}

// Run plays the script against the resolver, which must use n as its network.
func (s *Scenario) Run(ctx context.Context, n *Internet, resolve Subject) error {
	if len(s.Config.Unsupported) > 0 {
		return fmt.Errorf("unsupported settings: %s", strings.Join(s.Config.Unsupported, "; "))
	}
	var last []byte
	id := uint16(1)
	for _, st := range s.Steps {
		n.begin(st.ID)
		var err error
		switch st.Kind {
		case StepQuery:
			if last, err = ask(ctx, resolve, st.Entry, id); err != nil {
				break
			}
			id++
		case StepCheckAnswer:
			err = checkAnswer(st.Entry, last)
		case StepTimePasses:
			n.Sleep(st.Elapse)
		}
		if err = errors.Join(err, n.fault()); err != nil {
			return fmt.Errorf("step %d (line %d): %w%s", st.ID, st.Line, err, n.trace())
		}
	}
	for _, r := range s.Ranges {
		for _, e := range r.Entries {
			if e.Mandatory && !n.fired[e] {
				return fmt.Errorf("mandatory reply on line %d was never requested%s", e.Line, n.trace())
			}
		}
	}
	return nil
}

func (n *Internet) trace() string { return trace(n.Log()) }

// trace lists the most recent outgoing queries, to explain a failure.
func trace(log []Exchange) string {
	const most = 40
	var b strings.Builder
	b.WriteString("\noutgoing queries:")
	if skipped := len(log) - most; skipped > 0 {
		fmt.Fprintf(&b, "\n  (%d earlier ones not shown)", skipped)
		log = log[skipped:]
	}
	for _, x := range log {
		fmt.Fprintf(&b, "\n  %s", x)
	}
	return b.String()
}

func ask(ctx context.Context, resolve Subject, e *Entry, id uint16) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, answerLimit)
	defer cancel()
	start := time.Now()
	if e.Raw != nil {
		// Garbage must not crash the resolver; whether it answers is up to it.
		resolve(ctx, bytes.Clone(e.Raw))
		return nil, nil
	}
	q := e.Msg
	q.ID = id
	answer := resolve(ctx, q.Pack())
	if took := time.Since(start); took > answerLimit {
		return nil, fmt.Errorf("answer took %v", took)
	}
	if answer == nil {
		return nil, nil
	}
	m, err := Unpack(answer)
	if err != nil {
		return nil, fmt.Errorf("malformed answer: %w", err)
	}
	if m.ID != id || m.Flags&FlagQR == 0 || !slices.Equal(m.Question, q.Question) {
		return nil, fmt.Errorf("answer does not belong to the query:\n%s", m)
	}
	return answer, nil
}

func checkAnswer(e *Entry, answer []byte) error {
	if answer == nil {
		return errors.New("no answer")
	}
	if e.Raw != nil {
		if !bytes.Equal(e.Raw, answer) {
			return fmt.Errorf("expected bytes %x, got %x", e.Raw, answer)
		}
		return nil
	}
	m, err := Unpack(answer)
	if err != nil {
		return err
	}
	if err := e.Check(m); err != nil {
		return fmt.Errorf("%w\nfull answer: %s", err, m)
	}
	return nil
}
