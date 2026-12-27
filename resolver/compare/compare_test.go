package main

import (
	"flag"
	"net"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

func msg(rcode uint16, flags uint16, records ...string) *dnstest.Msg {
	m := &dnstest.Msg{Rcode: rcode, Flags: flags}
	for _, r := range records {
		m.Answer = append(m.Answer, dnstest.MustRR(r))
	}
	return m
}

func TestVerdicts(t *testing.T) {
	base := msg(0, dnstest.FlagAD, "a.test. 60 A 192.0.2.1", "a.test. 60 A 192.0.2.2")
	for name, c := range map[string]struct {
		other *dnstest.Msg
		want  verdict
	}{
		"order, case and lifetime": {msg(0, dnstest.FlagAD, "A.test. 5 A 192.0.2.2", "a.TEST. 5 A 192.0.2.1"), same},
		"other addresses":          {msg(0, dnstest.FlagAD, "a.test. 60 A 192.0.2.3"), otherData},
		"no AD":                    {msg(0, 0, "a.test. 60 A 192.0.2.1", "a.test. 60 A 192.0.2.2"), otherSecure},
		"no answer":                {msg(0, dnstest.FlagAD), otherRecords},
		"an alias":                 {msg(0, dnstest.FlagAD, "a.test. 60 CNAME b.test.", "b.test. 60 A 192.0.2.1"), otherRecords},
		"SERVFAIL":                 {msg(dnstest.RcodeServFail, 0), otherRcode},
	} {
		if got := compare(read(base, 0), read(c.other, 0)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	key := dnstest.NewKey(dnstest.MustName("a.test."), 256)
	signed := msg(0, dnstest.FlagAD, "a.test. 60 A 192.0.2.1", "a.test. 60 A 192.0.2.2")
	signed.Answer = append(signed.Answer, key.Sign(signed.Answer, time.Unix(0, 0), time.Unix(1, 0)))
	if got := compare(read(base, 0), read(signed, 0)); got != otherRecords {
		t.Errorf("a signature for one only: %q", got)
	}
}

func TestNames(t *testing.T) {
	got, err := readNames(strings.NewReader("# nothing\n1,a.test\nb.test. NS TYPE65 # two\n\n"))
	if err != nil {
		t.Fatal(err)
	}
	var text []string
	for _, q := range got {
		text = append(text, q.String())
	}
	want := []string{"a.test. A", "a.test. AAAA", "a.test. MX", "a.test. DS", "a.test. HTTPS",
		"doesnotexist-4711.a.test. A", "b.test. NS", "b.test. HTTPS"}
	if !slices.Equal(text, want) {
		t.Errorf("got %q", text)
	}
	if _, err := readNames(strings.NewReader("a.test NOTYPE")); err == nil {
		t.Error("took a wrong type")
	}
	if all, err := readNames(strings.NewReader(unusualNames)); err != nil || len(all) == 0 {
		t.Errorf("names.txt: %d questions, %v", len(all), err)
	}
}

// serve answers over UDP and TCP at one address.
func serve(t *testing.T, answer func(network string, q *dnstest.Msg) *dnstest.Msg) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p, err := net.ListenPacket("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); p.Close() })
	reply := func(network string, b []byte) []byte {
		q, err := dnstest.Unpack(b)
		if err != nil {
			return nil
		}
		m := answer(network, q)
		if m == nil {
			return nil
		}
		m.ID, m.Question = q.ID, q.Question
		m.Flags |= dnstest.FlagQR
		return m.Pack()
	}
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := p.ReadFrom(b)
			if err != nil {
				return
			}
			if r := reply("udp", b[:n]); r != nil {
				p.WriteTo(r, from)
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			b := make([]byte, 4096)
			if n, err := c.Read(b); err == nil && n > 2 {
				c.Write(dnstest.Frame(reply("tcp", b[2:n])))
			}
			c.Close()
		}
	}()
	return l.Addr().String()
}

func TestAskBoth(t *testing.T) {
	good := func(network string, q *dnstest.Msg) *dnstest.Msg {
		if network == "udp" && q.Question[0].Type == dnstest.TypeTXT {
			return msg(0, dnstest.FlagTC)
		}
		return msg(0, 0, "a.test. 60 A 192.0.2.1")
	}
	hasFailed := false
	other := func(network string, q *dnstest.Msg) *dnstest.Msg {
		switch q.Question[0].Type {
		case dnstest.TypeMX:
			return msg(dnstest.RcodeServFail, 0)
		case dnstest.TypeNS:
			if !hasFailed {
				hasFailed = true
				return msg(dnstest.RcodeServFail, 0)
			}
		}
		return good(network, q)
	}
	questions, err := readNames(strings.NewReader("a.test A TXT MX NS"))
	if err != nil {
		t.Fatal(err)
	}
	found := askBoth(serve(t, good), serve(t, other), questions, time.Millisecond)
	for i, want := range []result{{verdict: same}, {verdict: same}, {verdict: otherRcode}, {verdict: otherRcode, hasPassed: true}} {
		if found[i].verdict != want.verdict || found[i].hasPassed != want.hasPassed {
			t.Errorf("%s: %q, passed %t", found[i].question, found[i].verdict, found[i].hasPassed)
		}
	}
	var out strings.Builder
	report(&out, found, false)
	for _, want := range []string{"a.test. MX: another result\n", "a.test. NS: another result, but not when asked again\n",
		"4 questions\n", "2 the same\n", "2 another result (1 not when asked again)\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "a.test. A:") {
		t.Errorf("lists what is the same:\n%s", out.String())
	}
	out.Reset()
	report(&out, found, true)
	if !strings.Contains(out.String(), "a.test. A: the same\n") {
		t.Errorf("doesn't list everything:\n%s", out.String())
	}
}

func TestIntercepted(t *testing.T) {
	quiet := serve(t, func(string, *dnstest.Msg) *dnstest.Msg { return nil })
	if at := intercepted([]string{quiet}); at != "" {
		t.Errorf("found somebody at %s", at)
	}
	loud := serve(t, func(string, *dnstest.Msg) *dnstest.Msg { return msg(0, 0) })
	if at := intercepted([]string{quiet, loud}); at != loud {
		t.Errorf("found %q, want %s", at, loud)
	}
}

func TestShare(t *testing.T) {
	times := []time.Duration{5, 1, 4, 2, 3}
	if a, b, c := share(times, 50), share(times, 100), share(nil, 50); a != 3 || b != 5 || c != 0 {
		t.Errorf("got %d, %d, %d", a, b, c)
	}
}

var program = flag.String("program", "", "the resolver, to test that it and Unbound start")

// Both know localhost themselves, so this needs no name servers.
func TestStart(t *testing.T) {
	if *program == "" {
		t.Skip("no -program")
	}
	ours, err := startOurs(*program)
	if err != nil {
		t.Fatal(err)
	}
	defer ours.stop()
	theirs, err := startUnbound()
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.stop()
	questions, err := readNames(strings.NewReader("localhost A"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range askBoth(ourAddress, theirAddress, questions, 0) {
		if r.verdict != same || len(r.ours.records) != 1 {
			t.Errorf("%s: %s, ours %s, Unbound %s", r.question, r.verdict, r.ours, r.theirs)
		}
	}
	for _, p := range []*process{ours, theirs} {
		p.stop()
		if code := p.command.ProcessState.ExitCode(); code != 0 {
			t.Errorf("%s ended with status %d:\n%s", p.name, code, p.log.String())
		}
	}
	if _, err := start("nothing", "127.0.0.1:5463", func(string) *exec.Cmd { return exec.Command("false") }); err == nil {
		t.Error("a program that ends at once counts as started")
	}
}
