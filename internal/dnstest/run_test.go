package dnstest

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const script = `	stub-addr: 192.0.2.1
CONFIG_END
SCENARIO_BEGIN example
RANGE_BEGIN 0 100
	ADDRESS 192.0.2.1
ENTRY_BEGIN
MATCH opcode qtype qname
ADJUST copy_id
REPLY QR AA NOERROR
SECTION QUESTION
www.example. IN A
SECTION ANSWER
www.example. IN A 10.0.0.1
www.example. IN A 10.0.0.2
ENTRY_END
RANGE_END
STEP 1 QUERY
ENTRY_BEGIN
REPLY RD
SECTION QUESTION
www.example. IN A
ENTRY_END
STEP 10 CHECK_ANSWER
ENTRY_BEGIN
MATCH all
REPLY QR RD RA NOERROR
SECTION QUESTION
www.example. IN A
SECTION ANSWER
www.example. IN A 10.0.0.2
www.example. IN A 10.0.0.1
ENTRY_END
SCENARIO_END
`

func parse(t *testing.T, text string) *Scenario {
	t.Helper()
	s, err := ParseScenario(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// forward is a minimal correct resolver for the script above. Change edits its
// answer, to imitate a faulty resolver.
func forward(n *Internet, change func(*Msg)) Subject {
	return func(ctx context.Context, query []byte) []byte {
		reply, err := n.Exchange(ctx, "udp", netip.MustParseAddrPort("192.0.2.1:53"), query)
		if err != nil {
			return nil
		}
		m, err := Unpack(reply)
		if err != nil {
			return nil
		}
		m.Flags = FlagQR | FlagRD | FlagRA
		change(m)
		return m.Pack()
	}
}

func play(t *testing.T, s *Scenario, subject func(*Internet) Subject) (err error) {
	synctest.Test(t, func(t *testing.T) {
		n := s.NewInternet()
		err = s.Run(t.Context(), n, subject(n))
	})
	return err
}

func TestRunAcceptsCorrectResolver(t *testing.T) {
	err := play(t, parse(t, script), func(n *Internet) Subject { return forward(n, func(*Msg) {}) })
	if err != nil {
		t.Error(err)
	}
}

func TestRunCatchesFaultyResolvers(t *testing.T) {
	answering := func(change func(*Msg)) func(*Internet) Subject {
		return func(n *Internet) Subject { return forward(n, change) }
	}
	sending := func(network, server string, query []byte) func(*Internet) Subject {
		return func(n *Internet) Subject {
			good := forward(n, func(*Msg) {})
			return func(ctx context.Context, q []byte) []byte {
				n.Exchange(ctx, network, netip.MustParseAddrPort(server), query)
				return good(ctx, q)
			}
		}
	}
	valid := (&Msg{Question: []Question{{Root, TypeNS, ClassIN}}}).Pack()

	for name, tt := range map[string]struct {
		subject func(*Internet) Subject
		want    string
	}{
		"missing record":  {answering(func(m *Msg) { m.Answer = m.Answer[:1] }), "answer: missing"},
		"extra record":    {answering(func(m *Msg) { m.Answer = append(m.Answer, MustRR("www.example. A 10.0.0.3")) }), "answer: missing"},
		"repeated record": {answering(func(m *Msg) { m.Answer[1] = m.Answer[0] }), "answer: missing"},
		"changed record":  {answering(func(m *Msg) { m.Answer[0].Data[3] = 9 }), "answer: missing"},
		"wrong section":   {answering(func(m *Msg) { m.Authority = m.Answer[:1] }), "authority: missing"},
		"wrong flags":     {answering(func(m *Msg) { m.Flags |= FlagAD }), "flags: expected"},
		"wrong rcode":     {answering(func(m *Msg) { m.Rcode = RcodeServFail }), "rcode: expected"},
		"wrong ID":        {answering(func(m *Msg) { m.ID++ }), "does not belong"},
		"wrong question":  {answering(func(m *Msg) { m.Question[0].Type = TypeAAAA }), "does not belong"},
		"no answer":       {func(*Internet) Subject { return func(context.Context, []byte) []byte { return nil } }, "no answer"},
		"garbage answer":  {func(*Internet) Subject { return func(context.Context, []byte) []byte { return []byte{1, 2, 3} } }, "malformed answer"},
		"late answer": {func(n *Internet) Subject {
			good := forward(n, func(*Msg) {})
			return func(ctx context.Context, q []byte) []byte {
				time.Sleep(answerLimit + time.Second)
				return good(context.WithoutCancel(ctx), q)
			}
		}, "answer took"},
		"query loop": {func(n *Internet) Subject {
			good := forward(n, func(*Msg) {})
			return func(ctx context.Context, q []byte) []byte {
				for range queryLimit {
					good(ctx, q)
				}
				return good(ctx, q)
			}
		}, "more than"},
		"malformed query": {sending("udp", "192.0.2.1:53", []byte{1}), "malformed query"},
		"wrong port":      {sending("udp", "192.0.2.1:5353", valid), "port 5353"},
		"unknown network": {sending("udp4", "192.0.2.1:53", valid), "unknown network"},
	} {
		t.Run(name, func(t *testing.T) {
			err := play(t, parse(t, script), tt.subject)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("expected %q, got %v", tt.want, err)
			}
		})
	}
}

func TestInternet(t *testing.T) {
	text := strings.Replace(script, "RANGE_END\n", `ENTRY_BEGIN
MATCH opcode subdomain
ADJUST do_not_answer
REPLY QR NOERROR
SECTION QUESTION
silent. IN A
ENTRY_END
RANGE_END
`, 1)
	n := parse(t, text).NewInternet()
	ask := func(server, name string) (*Msg, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		q := Msg{ID: 5, Question: []Question{{MustName(name), TypeA, ClassIN}}}
		reply, err := n.Exchange(ctx, "udp", netip.MustParseAddrPort(server), q.Pack())
		if err != nil {
			return nil, err
		}
		return Unpack(reply)
	}
	synctest.Test(t, func(t *testing.T) {
		if m, err := ask("192.0.2.1:53", "WWW.example."); err != nil || m.ID != 5 || len(m.Answer) != 2 || m.Question[0].Name != MustName("WWW.example.") || m.EDNS != nil {
			t.Errorf("scripted reply: %v, %v", m, err)
		}
		if m, err := ask("192.0.2.1:53", "other."); err != nil || m.Rcode != RcodeServFail {
			t.Errorf("unscripted question: %v, %v", m, err)
		}
		if _, err := ask("192.0.2.1:53", "a.silent."); err != context.DeadlineExceeded {
			t.Errorf("silent server: %v", err)
		}
		if _, err := ask("192.0.2.9:53", "www.example."); err != errUnreachable {
			t.Errorf("unknown server: %v", err)
		}
	})
}

func TestServersAnswerBeforeTheFirstStep(t *testing.T) {
	text := strings.NewReplacer("RANGE_BEGIN 0", "RANGE_BEGIN 1", "STEP 0", "STEP 1").Replace(script)
	n := parse(t, text).NewInternet()
	q := Msg{ID: 5, Question: []Question{{MustName("www.example."), TypeA, ClassIN}}}
	reply, err := n.Exchange(t.Context(), "udp", netip.MustParseAddrPort("192.0.2.1:53"), q.Pack())
	if err != nil {
		t.Fatal(err)
	}
	if m := mustUnpack(reply); m.Rcode != RcodeNoError || m.Flags&FlagAA == 0 {
		t.Errorf("got %s", m)
	}
}

func TestFinalReplies(t *testing.T) {
	question := []Question{{MustName("www.example."), TypeA, ClassIN}}
	ns, soa := MustRR("example. NS ns.example."), MustRR("example. SOA . . 0 0 0 0 0")
	for name, c := range map[string]struct {
		m    Msg
		want bool
	}{
		"answer":             {Msg{Answer: []RR{MustRR("WWW.example. A 192.0.2.1")}, Authority: []RR{ns}}, true},
		"alias":              {Msg{Answer: []RR{MustRR("www.example. CNAME a.example."), MustRR("a.example. A 192.0.2.1")}}, true},
		"missing type":       {Msg{Authority: []RR{soa}}, true},
		"missing name":       {Msg{Rcode: RcodeNXDomain, Authority: []RR{soa, ns}}, true},
		"nothing":            {Msg{}, true},
		"referral":           {Msg{Authority: []RR{ns}}, false},
		"referral as answer": {Msg{Answer: []RR{ns}}, false},
		"failure":            {Msg{Rcode: RcodeServFail}, false},
	} {
		c.m.Question = question
		if got := c.m.final(); got != c.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestParseScenarioRejects(t *testing.T) {
	for name, edit := range map[string][2]string{
		"unknown match rule":  {"MATCH all", "MATCH evrything"},
		"unknown adjustment":  {"copy_id", "copy_idd"},
		"unknown header word": {"REPLY QR AA", "REPLY QR AAA"},
		"unknown step":        {"STEP 10 CHECK_ANSWER", "STEP 10 CHECK"},
		"no match rules":      {"MATCH all\n", ""},
		"steps out of order":  {"STEP 10", "STEP 0"},
		"bad record":          {"IN A 10.0.0.1", "IN A 10.0.0"},
		"missing range end":   {"RANGE_END\n", ""},
		"missing entry end":   {"10.0.0.1\nENTRY_END\nSCENARIO_END", "10.0.0.1"},
		"no config end":       {"CONFIG_END\n", ""},
		"bad address":         {"ADDRESS 192.0.2.1", "ADDRESS 192.0.2"},
	} {
		text := strings.Replace(script, edit[0], edit[1], 1)
		if text == script {
			t.Fatalf("%s: edit does not apply", name)
		}
		if _, err := ParseScenario(strings.NewReader(text)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// Resolvers that never do any work must fail the scenarios, apart
// from those where failing is the whole answer.
func TestScenariosNeedARealResolver(t *testing.T) {
	files, err := filepath.Glob("../../testdata/scenarios/*/*.rpl")
	if err != nil || len(files) == 0 {
		t.Fatal("no scenarios", err)
	}
	for _, file := range files {
		f, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ParseScenario(f)
		f.Close()
		if err != nil {
			t.Errorf("%s: %v", file, err)
			continue
		}
		onlyFailures := true
		for _, st := range s.Steps {
			if st.Kind == StepCheckAnswer && st.Entry.Msg.Rcode != RcodeServFail {
				onlyFailures = false
			}
		}
		if s.Checks() == 0 {
			t.Errorf("%s checks no answer", file)
		}
		silent := func(*Internet) Subject { return func(context.Context, []byte) []byte { return nil } }
		if play(t, s, silent) == nil {
			t.Errorf("%s passes without any answer", file)
		}
		failing := func(*Internet) Subject {
			return func(_ context.Context, query []byte) []byte {
				q, err := Unpack(query)
				if err != nil {
					return nil
				}
				m := Msg{ID: q.ID, Flags: FlagQR | FlagRD | FlagRA, Rcode: RcodeServFail, Question: q.Question}
				return m.Pack()
			}
		}
		if play(t, s, failing) == nil && !onlyFailures {
			t.Errorf("%s passes with SERVFAIL for everything", file)
		}
	}
}
