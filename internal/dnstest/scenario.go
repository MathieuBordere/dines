package dnstest

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Scenario is a parsed Deckard .rpl file: simulated servers plus a script of
// queries and expected answers.
type Scenario struct {
	Title  string
	Config ScenarioConfig
	Ranges []*Range
	Steps  []*Step
}

// ScenarioConfig holds the settings from the top of the file.
type ScenarioConfig struct {
	RootServers     []netip.Addr
	TrustAnchors    []string
	InsecureDomains []string
	Start           time.Time // Zero when the scenario does not depend on the date.
	NoMinimisation  bool
	NoIPv4, NoIPv6  bool
	SHA1Signatures  bool           // Validates RSA with SHA-1 (RFC 9905).
	NoPrivate       bool           // Servers at private addresses must be avoided.
	Allow           []netip.Prefix // Clients that may ask. The default is 127.0.0.1.
	NoClients       bool           // Leaves out who may ask.
	Listen          netip.Addr     // Where the resolver listens. The default is 127.0.0.1.
	CacheBytes      int64
	Unsupported     []string // Settings with no counterpart in the resolver.
}

// Range is a set of scripted replies that servers give during some steps.
type Range struct {
	From, To  int
	Addresses []netip.Addr
	Entries   []*Entry
}

// StepKind is the action a step performs.
type StepKind int

// Step kinds.
const (
	StepQuery StepKind = iota
	StepCheckAnswer
	StepTimePasses
	StepReply
	StepIgnored
)

// Step is one line of the script.
type Step struct {
	ID     int
	Kind   StepKind
	Entry  *Entry
	Elapse time.Duration
	Line   int
}

// Entry is a scripted message with its match rules.
type Entry struct {
	Line        int
	Match       []string // Without rules an entry matches everything.
	CopyID      bool
	CopyQuery   bool
	DoNotAnswer bool
	Mandatory   bool
	Raw         []byte // Non-nil when the entry holds raw bytes.
	Msg         Msg
}

type parser struct {
	in     *bufio.Scanner
	line   int
	fields []string
}

// next reads the next line that is not blank, joining lines inside parentheses.
func (p *parser) next() error {
	var text strings.Builder
	depth := 0
	for p.in.Scan() {
		p.line++
		line := p.in.Text()
		depth += parenDepth(line)
		if depth > 0 {
			text.WriteString(stripComment(line) + " ")
			continue
		}
		text.WriteString(line)
		f, err := splitFields(text.String())
		if err != nil {
			return err
		}
		if len(f) > 0 {
			p.fields = f
			return nil
		}
		text.Reset()
	}
	if err := p.in.Err(); err != nil {
		return err
	}
	if depth > 0 {
		return errors.New("unbalanced parentheses")
	}
	return io.EOF
}

// scanUnquoted calls f for every byte outside quotes and escapes until it
// returns false.
func scanUnquoted(line string, f func(i int, c byte) bool) {
	quoted := false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case !quoted && !f(i, c):
			return
		}
	}
}

func parenDepth(line string) int {
	depth := 0
	scanUnquoted(line, func(_ int, c byte) bool {
		switch c {
		case '(':
			depth++
		case ')':
			depth--
		}
		return c != ';'
	})
	return depth
}

func stripComment(line string) string {
	end := len(line)
	scanUnquoted(line, func(i int, c byte) bool {
		if c == ';' {
			end = i
			return false
		}
		return true
	})
	return line[:end]
}

// ParseScenario reads a Deckard scenario. Anything it does not understand is an
// error, so that a typo or an unsupported feature cannot weaken a test.
func ParseScenario(r io.Reader) (*Scenario, error) {
	p := &parser{in: bufio.NewScanner(r)}
	p.in.Buffer(nil, 1<<20)
	s, err := p.scenario()
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return nil, fmt.Errorf("line %d: %w", p.line, err)
	}
	return s, nil
}

func (p *parser) scenario() (*Scenario, error) {
	// Most scripts have no reply to partial names, or only for one type.
	s := &Scenario{Config: ScenarioConfig{NoMinimisation: true, SHA1Signatures: true}}
	if err := p.config(&s.Config); err != nil {
		return nil, err
	}
	if err := p.next(); err != nil {
		return nil, err
	}
	if p.fields[0] != "SCENARIO_BEGIN" {
		return nil, fmt.Errorf("expected SCENARIO_BEGIN, found %q", p.fields[0])
	}
	if len(s.Config.RootServers) == 0 {
		// Some originals rely on the root servers built into a resolver.
		s.Config.RootServers = []netip.Addr{RootAddr}
	}
	s.Title = strings.Join(p.fields[1:], " ")

	// Some originals omit SCENARIO_END, so the end of the file ends them too.
	err := p.next()
	for err == nil && p.fields[0] != "SCENARIO_END" {
		switch p.fields[0] {
		case "RANGE_BEGIN":
			var r *Range
			if r, err = p.parseRange(); err != nil {
				return nil, err
			}
			s.Ranges = append(s.Ranges, r)
			err = p.next()
		case "STEP":
			var st *Step
			if st, err = p.step(); st == nil {
				return nil, err
			}
			if n := len(s.Steps); n > 0 && s.Steps[n-1].ID >= st.ID {
				return nil, fmt.Errorf("step %d follows step %d", st.ID, s.Steps[n-1].ID)
			}
			s.Steps = append(s.Steps, st)
		default:
			return nil, fmt.Errorf("unexpected %q", p.fields[0])
		}
	}
	if err != nil && err != io.EOF {
		return nil, err
	}
	return s, s.check()
}

// check rejects scripts that could pass without testing anything.
func (s *Scenario) check() error {
	checks, asked := 0, false
	for _, st := range s.Steps {
		switch st.Kind {
		case StepQuery:
			asked = true
		case StepCheckAnswer:
			checks++
			if !asked {
				return fmt.Errorf("step %d checks an answer before any query", st.ID)
			}
			if len(st.Entry.Match) == 0 && st.Entry.Raw == nil {
				return fmt.Errorf("step %d checks nothing", st.ID)
			}
		}
	}
	if !asked {
		return errors.New("scenario has no query")
	}
	return nil
}

// Checks returns how many answers the scenario inspects.
func (s *Scenario) Checks() int {
	n := 0
	for _, st := range s.Steps {
		if st.Kind == StepCheckAnswer {
			n++
		}
	}
	return n
}

func (p *parser) config(c *ScenarioConfig) error {
	for p.in.Scan() {
		p.line++
		line := strings.TrimSpace(p.in.Text())
		if line == "CONFIG_END" {
			return nil
		}
		if strings.HasPrefix(line, ";") {
			continue
		}
		line, _, _ = strings.Cut(line, "#")
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			if strings.TrimSpace(line) != "" && strings.TrimSpace(line) != "server" {
				return fmt.Errorf("bad setting %q", line)
			}
			continue
		}
		if err := c.set(strings.TrimSpace(key), strings.TrimSpace(value)); err != nil {
			return fmt.Errorf("setting %s: %w", key, err)
		}
	}
	return io.ErrUnexpectedEOF
}

func (c *ScenarioConfig) set(key, value string) error {
	unquoted := strings.Trim(value, `"'`)
	on := false
	switch strings.ToLower(unquoted) {
	case "yes", "true", "on", "1":
		on = true
	}
	switch key {
	case "stub-addr":
		a, err := netip.ParseAddr(unquoted)
		if err != nil {
			return err
		}
		c.RootServers = append(c.RootServers, a)
	case "trust-anchor":
		f, err := splitFields(unquoted)
		if err != nil {
			return err
		}
		if _, err := parseRR(f, 0); err != nil {
			return err
		}
		c.TrustAnchors = append(c.TrustAnchors, strings.Join(f, " "))
	case "domain-insecure":
		c.InsecureDomains = append(c.InsecureDomains, unquoted)
	case "val-override-date":
		t, err := time.Parse("20060102150405", unquoted)
		c.Start = t
		return err
	case "val-override-timestamp":
		n, err := strconv.ParseInt(unquoted, 10, 64)
		c.Start = time.Unix(n, 0)
		return err
	case "query-minimization", "qname-minimisation":
		c.NoMinimisation = !on
	case "do-ip4":
		c.NoIPv4 = !on
	case "do-ip6":
		c.NoIPv6 = !on
	case "name":
		// Unbound's own scenarios name the zone that the servers are for.
		if unquoted != "." {
			c.Unsupported = append(c.Unsupported, "stub zone "+value)
		}
	case "stub-name", "server", "stub-zone", "target-fetch-policy", "fake-sha1":
		// These have no bearing on which answers are right.
	default:
		c.Unsupported = append(c.Unsupported, key+": "+value)
	}
	return nil
}

func (p *parser) parseRange() (*Range, error) {
	if len(p.fields) != 3 && len(p.fields) != 4 {
		return nil, errors.New("RANGE_BEGIN needs two numbers and at most one address")
	}
	from, err1 := strconv.Atoi(p.fields[1])
	to, err2 := strconv.Atoi(p.fields[2])
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	if from > to {
		return nil, fmt.Errorf("range %d-%d is empty", from, to)
	}
	r := &Range{From: from, To: to}
	for _, f := range p.fields[3:] {
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, err
		}
		r.Addresses = append(r.Addresses, a)
	}
	for {
		if err := p.next(); err != nil {
			return nil, err
		}
		switch p.fields[0] {
		case "ADDRESS":
			for _, f := range p.fields[1:] {
				a, err := netip.ParseAddr(f)
				if err != nil {
					return nil, err
				}
				r.Addresses = append(r.Addresses, a)
			}
		case "ENTRY_BEGIN":
			e, err := p.entry()
			if err != nil {
				return nil, err
			}
			r.Entries = append(r.Entries, e)
		case "RANGE_END":
			return r, nil
		default:
			return nil, fmt.Errorf("unexpected %q in range", p.fields[0])
		}
	}
}

// step parses a step and leaves the parser on the line after it. The step is
// nil on failure; reaching the end of the file after a step is not a failure.
func (p *parser) step() (*Step, error) {
	if len(p.fields) < 3 {
		return nil, errors.New("incomplete STEP")
	}
	id, err := strconv.Atoi(p.fields[1])
	if err != nil {
		return nil, err
	}
	st := &Step{ID: id, Line: p.line}
	args := p.fields[3:]
	switch kind := p.fields[2]; kind {
	case "QUERY":
		st.Kind = StepQuery
	case "CHECK_ANSWER", "ANSWER":
		st.Kind = StepCheckAnswer
	case "REPLY":
		st.Kind = StepReply
	case "CHECK_OUT_QUERY":
		st.Kind = StepIgnored
	case "TIME_PASSES":
		st.Kind = StepTimePasses
		if len(args) != 2 || args[0] != "ELAPSE" {
			return nil, errors.New("TIME_PASSES needs ELAPSE and a number")
		}
		n, err := strconv.Atoi(args[1])
		if err != nil {
			return nil, err
		}
		st.Elapse = time.Duration(n) * time.Second
		args = nil
	default:
		return nil, fmt.Errorf("unknown step type %q", kind)
	}
	if len(args) > 0 {
		return nil, fmt.Errorf("unsupported step arguments %q", args)
	}

	err = p.next()
	if err == nil && p.fields[0] == "ENTRY_BEGIN" {
		if st.Entry, err = p.entry(); err != nil {
			return nil, err
		}
		err = p.next()
	}
	if err != nil && err != io.EOF {
		return nil, err
	}
	needsEntry := st.Kind == StepQuery || st.Kind == StepCheckAnswer || st.Kind == StepReply
	if needsEntry && st.Entry == nil {
		return nil, fmt.Errorf("step %d has no entry", id)
	}
	return st, err
}

var matchers = map[string]bool{
	"opcode": true, "qtype": true, "qname": true, "qcase": true, "subdomain": true,
	"flags": true, "rcode": true, "answer": true, "authority": true, "additional": true,
	"answertypes": true, "answerrrsigs": true, "edns": true,
}

func (p *parser) entry() (*Entry, error) {
	// Deckard's messages always carry EDNS with this buffer size.
	e := &Entry{Line: p.line, Msg: Msg{EDNS: &EDNS{Size: 4096}}}
	section := ""
	for {
		if err := p.next(); err != nil {
			return nil, err
		}
		args := p.fields[1:]
		switch p.fields[0] {
		case "ENTRY_END":
			return e, nil
		case "MATCH":
			for _, m := range args {
				switch {
				case m == "all":
					e.Match = append(e.Match, "opcode", "qtype", "qname", "flags", "rcode", "answer", "authority", "additional")
				case m == "question":
					e.Match = append(e.Match, "qtype", "qname")
				case matchers[m]:
					e.Match = append(e.Match, m)
				default:
					return nil, fmt.Errorf("unknown match rule %q", m)
				}
			}
		case "ADJUST":
			for _, a := range args {
				switch a {
				case "copy_id":
					e.CopyID = true
				case "copy_query":
					e.CopyQuery = true
				case "do_not_answer":
					e.DoNotAnswer = true
				default:
					return nil, fmt.Errorf("unknown adjustment %q", a)
				}
			}
		case "MANDATORY":
			e.Mandatory = true
		case "REPLY", "FLAGS":
			if err := e.header(args); err != nil {
				return nil, err
			}
		case "RAW":
			if err := p.next(); err != nil {
				return nil, err
			}
			raw, err := hex.DecodeString(strings.Join(p.fields, ""))
			if err != nil {
				return nil, err
			}
			e.Raw = raw
		case "SECTION":
			if len(args) != 1 {
				return nil, errors.New("SECTION needs a name")
			}
			section = args[0]
		default:
			if err := e.record(section, p.fields); err != nil {
				return nil, err
			}
		}
	}
}

func (e *Entry) header(words []string) error {
	haveRcode := false
next:
	for _, w := range words {
		for _, f := range flagNames {
			if f.name == w {
				e.Msg.Flags |= f.bit
				continue next
			}
		}
		if w == "DO" {
			e.Msg.EDNS.DO = true
			continue
		}
		if w == "QUERY" {
			continue
		}
		rcode, ok := rcodeValues[w]
		if !ok {
			return fmt.Errorf("unknown header word %q", w)
		}
		if haveRcode {
			return errors.New("two response codes")
		}
		e.Msg.Rcode, haveRcode = rcode, true
	}
	return nil
}

func (e *Entry) record(section string, f []string) error {
	if section == "QUESTION" {
		// A question may carry stray rdata in the originals; it is ignored there too.
		name, err := ParseName(f[0])
		if err != nil {
			return err
		}
		q := Question{Name: name, Class: ClassIN}
		for _, w := range f[1:] {
			if w == "IN" {
				continue
			}
			if _, err := parseTTL(w); err == nil {
				continue
			}
			t, ok := ParseType(w)
			if !ok {
				return fmt.Errorf("unknown type %q", w)
			}
			q.Type = t
			break
		}
		if q.Type == 0 {
			return errors.New("question has no type")
		}
		e.Msg.Question = append(e.Msg.Question, q)
		return nil
	}

	rr, err := parseRR(f, 3600)
	if err != nil {
		return err
	}
	switch section {
	case "ANSWER":
		e.Msg.Answer = append(e.Msg.Answer, rr)
	case "AUTHORITY":
		e.Msg.Authority = append(e.Msg.Authority, rr)
	case "ADDITIONAL":
		e.Msg.Additional = append(e.Msg.Additional, rr)
	default:
		return fmt.Errorf("record in section %q", section)
	}
	return nil
}
