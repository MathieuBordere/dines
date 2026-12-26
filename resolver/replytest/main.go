// Replytest checks how the resolver understands replies, which addresses it may
// ask, and which names are special, with the program replyshow. These are the
// rules R1 to R6 and R10.
//
//	replytest [-seed N] [-count N] REPLYSHOW
//	replytest -speed REPLYSHOW
//
// It makes random replies about a few names, so that many records fit, and
// compares with a model that was written from the rules. Then come cases with
// fixed results. With -speed it measures the costliest replies instead.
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
	seed := flag.Uint64("seed", 1, "seed of the random replies")
	count := flag.Int("count", 100000, "number of replies")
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
		fmt.Fprintln(os.Stderr, "replytest:", err)
		os.Exit(1)
	}
}

// question is one for replyshow, and what it has to answer.
type question struct {
	about string
	input []byte
	want  []byte
}

func run(show string, seed uint64, count int) error {
	r := &source{rand.New(rand.NewPCG(seed, 0))}
	total := map[byte]int{}
	var all []question
	for range count {
		q := r.reply()
		total[q.want[4]]++
		all = append(all, q)
	}
	for range count / 10 {
		all = append(all, r.match())
	}
	for what := records; what <= failure; what++ {
		if total[what] < count/100 {
			return fmt.Errorf("only %d replies end as %d, so this tests too little", total[what], what)
		}
	}
	fixed := cases()
	if err := compare(show, append(all, fixed...)); err != nil {
		return err
	}
	fmt.Printf("%d random replies %v and %d cases went as expected\n", count, total, len(fixed))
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
			return fmt.Errorf("question %d, %s:\nwant %x\ngot  %x", i, q.about, q.want, output[:min(len(output), len(q.want)+40)])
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

// about asks what a reply says.
func about(zone, name dnstest.Name, kind uint16, reply *dnstest.Msg) []byte {
	asked := &dnstest.Msg{Question: []dnstest.Question{{Name: zone, Class: 1}, {Name: name, Type: kind, Class: 1}}}
	return part(part([]byte{'S'}, asked.Pack()), reply.Pack())
}

// speed measures replies of nearly 64 KB that name as many servers and
// addresses as fit, all with names of the same length.
func speed(show string) error {
	const times = 50
	zone, name := dnstest.MustName("test."), dnstest.MustName("www.a.test.")
	reply := &dnstest.Msg{}
	for i := range 1300 {
		host := dnstest.MustName(fmt.Sprintf("h%04d.a.test.", i))
		reply.Authority = append(reply.Authority, dnstest.RR{Name: dnstest.MustName("a.test."), Type: dnstest.TypeNS, Class: 1, Data: []byte(host)})
		reply.Additional = append(reply.Additional, dnstest.RR{Name: host, Type: dnstest.TypeA, Class: 1, Data: []byte{192, 0, 2, 1}})
	}
	if size := len(reply.Pack()); size > 65535 {
		return fmt.Errorf("a packet can't have %d bytes", size)
	}
	input := bytes.Repeat(about(zone, name, dnstest.TypeA, reply), times)
	start := time.Now()
	if _, err := ask(show, input); err != nil {
		return err
	}
	fmt.Printf("a reply with 1300 servers and addresses takes %v, with reading the packet\n", time.Since(start)/times)
	return nil
}
