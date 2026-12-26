// Dnssectest checks how the resolver judges signatures, keys and proofs, with
// the program dnssecshow. These are the rules D1 to D11.
//
//	dnssectest [-seed N] [-count N] DNSSECSHOW
//	dnssectest -speed DNSSECSHOW
//
// It makes random zones, and shows records of them that may be damaged. The
// results have to agree with a model that was written from the rules, and with
// what the zone really has. Then come records that no honest zone signs, only
// for the model, and cases with fixed results. The crypto is a toy that
// dnssecshow has too. With -speed it measures costly replies instead.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

func main() {
	seed := flag.Uint64("seed", 1, "seed of the random records")
	count := flag.Int("count", 100000, "number of random questions")
	fast := flag.Bool("speed", false, "measure the speed")
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	check := func() error { return run(flag.Arg(0), *seed, *count) }
	if *fast {
		check = func() error { return speed(flag.Arg(0)) }
	}
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, "dnssectest:", err)
		os.Exit(1)
	}
}

// question is one for dnssecshow, and what it has to answer.
type question struct {
	about string
	input []byte
	want  []byte
}

func run(show string, seed uint64, count int) error {
	r := &source{rand.New(rand.NewPCG(seed, 0))}
	total := map[string]int{}
	var all []question
	for i := range count {
		var q question
		var err error
		switch i % 4 {
		case 0, 1:
			q, err = r.honest(total)
		case 2:
			q = r.wild(total)
		case 3:
			q = r.chain(total)
		}
		if err != nil {
			return fmt.Errorf("question %d: %w", i, err)
		}
		all = append(all, q)
	}
	for _, what := range outcomes {
		if total[what] < count/1000 {
			return fmt.Errorf("only %d times %q, so this tests too little: %v", total[what], what, total)
		}
	}
	fixed := cases()
	if err := compare(show, append(all, fixed...)); err != nil {
		return err
	}
	fmt.Printf("%d random questions %v and %d cases went as expected\n", count, total, len(fixed))
	return nil
}

func compare(show string, all []question) error {
	var input []byte
	for _, q := range all {
		input = append(input, q.input...)
	}
	output, err := ask(show, input)
	if err != nil {
		return err
	}
	for i, q := range all {
		if !bytes.HasPrefix(output, q.want) {
			return fmt.Errorf("question %d, %s:\nwant %x\ngot  %x", i, q.about, q.want, output[:min(len(output), len(q.want)+20)])
		}
		output = output[len(q.want):]
	}
	if len(output) > 0 {
		return fmt.Errorf("%d bytes too many", len(output))
	}
	return nil
}

func ask(show string, input []byte) ([]byte, error) {
	command := exec.Command(show)
	command.Stdin = bytes.NewReader(input)
	command.Stderr = os.Stderr
	return command.Output()
}

func part(b, data []byte) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(data))), data...)
}

func (s *settings) ask(letter byte, m *dnstest.Msg) []byte {
	fixed := binary.BigEndian.AppendUint64([]byte{0}, s.now)
	if s.sha1 {
		fixed[0] = 1
	}
	configured := &dnstest.Msg{Answer: s.anchors}
	for _, name := range s.insecure {
		configured.Question = append(configured.Question, dnstest.Question{Name: name, Class: 1})
	}
	return part(part(part([]byte{letter}, fixed), configured.Pack()), m.Pack())
}

// asked is what a question for verdicts has.
type asked struct {
	zone, name, delegation dnstest.Name
	kind                   uint16
	set, records, keys     []dnstest.RR
}

func (s *settings) verdicts(about string, a *asked, want []byte) question {
	m := &dnstest.Msg{
		Question: []dnstest.Question{{Name: a.zone, Class: 1}, {Name: a.name, Type: a.kind, Class: 1}, {Name: a.delegation, Class: 1}},
		Answer:   a.set, Authority: a.records, Additional: a.keys,
	}
	return question{about, s.ask('J', m), want}
}

func (s *settings) keys(about string, zone dnstest.Name, vouchers, keys, signatures []dnstest.RR, want []byte) question {
	m := &dnstest.Msg{Question: []dnstest.Question{{Name: zone, Class: 1}}, Answer: vouchers, Authority: keys, Additional: signatures}
	return question{about, s.ask('K', m), want}
}

// place is how dnssecshow prints the place of a signature.
func place(what byte, n int) []byte {
	if what == 0 {
		return []byte{0}
	}
	return binary.BigEndian.AppendUint32([]byte{what}, uint32(n))
}

// speed measures replies of nearly 64 KB.
func speed(show string) error {
	const times = 20
	s := &settings{anchors: nil, now: moment}
	zone := dnstest.MustName("z.")
	key := newKey(zone, 13, 1)
	s.anchors = []dnstest.RR{key.anchor()}
	deep := zone
	for len(deep) < 253 {
		deep = child(deep, "a")
	}
	set := []dnstest.RR{{Name: child(zone, "a"), Type: 1, Class: 1, TTL: 60, Data: []byte{192, 0, 2, 1}}}
	wrong := key.sign(set, 2, moment-10, moment+10)
	wrong.Data[len(wrong.Data)-1] ^= 1
	spans := []dnstest.RR{}
	for i := range 420 {
		one := dnstest.RR{Name: child(zone, fmt.Sprintf("n%04d", i)), Type: dnstest.TypeNSEC, Class: 1, TTL: 60}
		one.Data = append([]byte(child(zone, fmt.Sprintf("n%04d", i+1))), dnstest.TypeBitmap(1, 46, 47)...)
		spans = append(spans, one, key.sign([]dnstest.RR{one}, 2, moment-10, moment+10))
	}
	arcs := []dnstest.RR{}
	for i := range 340 {
		from := toyDigest(1, []byte{byte(i), byte(i >> 8)})
		one := arc(zone, from, from, 0, 50, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 1)
		arcs = append(arcs, one, key.sign([]dnstest.RR{one}, 2, moment-10, moment+10))
	}
	for _, c := range []struct {
		about   string
		records []dnstest.RR
	}{
		{"800 wrong signatures", repeat(wrong, 800)},
		{"420 signed NSEC records", spans},
		{"340 signed NSEC3 records", arcs},
	} {
		a := &asked{zone: zone, name: deep, delegation: deep, kind: 1, set: set, records: c.records, keys: []dnstest.RR{key.rr}}
		q := s.verdicts("", a, nil)
		if len(q.input) > 66000 {
			return fmt.Errorf("a packet can't have %d bytes", len(q.input))
		}
		start := time.Now()
		if _, err := ask(show, bytes.Repeat(q.input, times)); err != nil {
			return err
		}
		fmt.Printf("%s take %v, with the toy crypto and reading the packet\n", c.about, time.Since(start)/times)
	}
	return nil
}

func repeat(rr dnstest.RR, times int) []dnstest.RR {
	var out []dnstest.RR
	for range times {
		out = append(out, rr)
	}
	return out
}
