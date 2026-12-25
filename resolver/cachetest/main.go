// Cachetest checks the rules C1 to C11 of the cache, with the program cacheshow.
//
//	cachetest [-seed N] [-count N] CACHESHOW
//	cachetest -speed CACHESHOW
//
// It runs random steps on large caches, and compares each result with a model
// that was written from the rules and never forgets. Small caches do forget, so
// there it checks that whatever they give was added before, under the same
// name, and is still valid. With -speed it measures a cache instead, which
// needs a computer that does nothing else.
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
)

func main() {
	seed := flag.Uint64("seed", 1, "seed of the random steps")
	count := flag.Int("count", 100, "number of caches")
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
		fmt.Fprintln(os.Stderr, "cachetest:", err)
		os.Exit(1)
	}
}

func run(show string, seed uint64, count int) error {
	random := rand.New(rand.NewPCG(seed, 0))
	total := map[string]int{}
	for i := range count {
		size := 64 << 20
		if i%2 == 1 {
			size = 500 + random.IntN(20000)
		}
		steps := make([]step, 3000)
		start := uint64(random.Uint32()) + uint64(random.IntN(2))<<32
		pool := newNames(random)
		now := start
		for j := range steps {
			// Mostly small steps in time, some large ones, and some back.
			switch random.IntN(1000) {
			case 0:
				now += uint64(random.IntN(700000))
			case 1, 2, 3:
				now -= min(now, uint64(random.IntN(5000)))
			case 4, 5, 6, 7:
				now += uint64(random.IntN(5000))
			default:
				now += uint64(random.IntN(5))
			}
			steps[j] = randomStep(random, pool, now)
		}
		if err := compare(show, size, steps, i%2 == 1, total); err != nil {
			return fmt.Errorf("cache %d of %d bytes: %w", i, size, err)
		}
	}
	fmt.Printf("%d caches went as expected: %v\n", count, total)
	for _, what := range []string{"added", "refused", "answers", "referrals", "proofs", "missing", "hidden", "forgotten"} {
		if total[what] < count {
			return fmt.Errorf("only %d steps were %s, so this tests too little", total[what], what)
		}
	}
	return cases(show)
}

func compare(show string, size int, steps []step, small bool, total map[string]int) error {
	input := binary.BigEndian.AppendUint32(nil, uint32(size))
	for _, s := range steps {
		input = s.write(input)
	}
	command := exec.Command(show)
	command.Stdin = bytes.NewReader(input)
	command.Stderr = os.Stderr
	output, err := command.Output()
	if err != nil {
		return err
	}
	m := &model{held: map[string]entry{}, all: map[string][]entry{}}
	r := &reader{left: output}
	for i, s := range steps {
		got, err := r.result(s)
		if err != nil {
			return fmt.Errorf("step %d: %w", i, err)
		}
		if small {
			err = m.allows(s, got, total)
		} else {
			err = m.demands(s, got, total)
		}
		if err != nil {
			return fmt.Errorf("step %d, %c: %w", i, s.letter, err)
		}
	}
	if len(r.left) > 0 {
		return fmt.Errorf("%d bytes too many", len(r.left))
	}
	return nil
}

// speed fills a cache of 8 MB, as in the frozen tests, with one address for
// each name, and then asks for the last ones. Each part is measured with the
// parts before it, so those are subtracted.
func speed(show string) error {
	const filling, more, asked = 50000, 50000, 200000
	question := func(letter byte, i int) step {
		s := step{letter: letter, now: 1000, kind: 1, label: insecure, names: []name{{fmt.Sprintf("host%d", i), "example", "test"}}}
		if letter == 'A' {
			s.answers = []record{{owner: s.names[0], kind: 1, ttl: 300, data: []byte{192, 0, 2, 1}}}
		}
		return s
	}
	fill := binary.BigEndian.AppendUint32(nil, 8<<20)
	for i := range filling {
		fill = question('A', i).write(fill)
	}
	adding, asking := bytes.Clone(fill), bytes.Clone(fill)
	for i := range more {
		adding = question('A', filling+i).write(adding)
	}
	for i := range asked {
		asking = question('a', filling-1-i%10000).write(asking)
	}
	var best [3]time.Duration
	for range 3 {
		for i, input := range [][]byte{fill, adding, asking} {
			start := time.Now()
			command := exec.Command(show)
			command.Stdin = bytes.NewReader(input)
			if _, err := command.Output(); err != nil {
				return err
			}
			if took := time.Since(start); best[i] == 0 || took < best[i] {
				best[i] = took
			}
		}
	}
	fmt.Printf("8 MB with addresses: %v for adding one, %v for finding one, with reading the packets of the steps\n",
		(best[1]-best[0])/more, (best[2]-best[0])/asked)
	return nil
}
