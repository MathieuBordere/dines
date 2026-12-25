// Storetest checks the memory of the cache, with the program storeshow.
//
//	storetest [-seed N] [-count N] STORESHOW
//	storetest -speed STORESHOW
//
// It runs random steps on stores of many sizes, and compares each result with
// a plain list of entries. With -speed it measures a large store instead, which
// needs a computer that does nothing else.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"time"
)

func main() {
	seed := flag.Uint64("seed", 1, "seed of the random steps")
	count := flag.Int("count", 200, "number of stores")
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
		fmt.Fprintln(os.Stderr, "storetest:", err)
		os.Exit(1)
	}
}

func run(show string, seed uint64, count int) error {
	random := rand.New(rand.NewPCG(seed, 0))
	total, found, dropped := 0, 0, 0
	for i := range count {
		size := random.IntN(3000)
		if i%20 == 0 {
			size = []int{0, 63, 64, 70, 128, 1 << 20}[i/20%6]
		}
		steps := 3000
		m := &model{size: size}
		input, want := m.run(random, steps)
		got, err := ask(show, input)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("store %d of %d bytes gives another result", i, size)
		}
		total, found, dropped = total+steps, found+m.found, dropped+m.dropped
	}
	fmt.Printf("%d steps on %d stores went as expected; %d found something, and %d entries were dropped\n", total, count, found, dropped)
	return limits(show)
}

func ask(show string, input []byte) ([]byte, error) {
	command := exec.Command(show)
	command.Stdin = bytes.NewReader(input)
	command.Stderr = os.Stderr
	return command.Output()
}

type entry struct{ key, value []byte }

// model is a store as a plain list, with the oldest entry first.
type model struct {
	size           int
	entries        []entry
	used           int
	found, dropped int
}

func (m *model) add(key, value []byte) bool {
	most := m.size / 64
	room := m.size - 4*most
	size := 6 + len(key) + len(value)
	if most == 0 || len(key) > 65535 || size > room {
		return false
	}
	for m.used+size > room || m.keysWith(key) > most {
		m.used -= 6 + len(m.entries[0].key) + len(m.entries[0].value)
		m.entries = m.entries[1:]
		m.dropped++
	}
	m.used += size
	m.entries = append(m.entries, entry{key, value})
	return true
}

// keysWith counts the different keys, once there is an entry with this one too.
func (m *model) keysWith(key []byte) int {
	keys := map[string]bool{string(key): true}
	for _, e := range m.entries {
		keys[string(e.key)] = true
	}
	return len(keys)
}

// find gives the newest entry with the last key that is at most this one.
func (m *model) find(key []byte) *entry {
	var best *entry
	for i, e := range m.entries {
		if bytes.Compare(e.key, key) <= 0 && (best == nil || bytes.Compare(e.key, best.key) >= 0) {
			best = &m.entries[i]
		}
	}
	return best
}

// limits has the longest key, one that is a byte too long, and values with a size
// of more than 2 bytes.
func limits(show string) error {
	m := &model{size: 1 << 20}
	input := binary.BigEndian.AppendUint32(nil, uint32(m.size))
	var want []byte
	block := bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7}, 1<<18)
	for _, sizes := range [][2]int{{65535, 5}, {65536, 5}, {3, 65535}, {4, 65536}, {5, 70000}, {65535, 70000}, {6, 1 << 20}} {
		key, value := block[:sizes[0]], block[:sizes[1]]
		input = put(put(append(input, 'A'), key), value)
		want = append(want, 0)
		if m.add(key, value) {
			want[len(want)-1] = 1
		}
		input = put(append(input, 'F'), key)
		if e := m.find(key); e != nil && bytes.Equal(e.key, key) {
			want = put(append(want, 1), e.value)
		} else {
			want = append(want, 0)
		}
	}
	got, err := ask(show, input)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errors.New("the longest keys and values give another result")
	}
	return nil
}

// put adds bytes after their size.
func put(out, b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(out, uint32(len(b))), b...)
}

func (m *model) run(random *rand.Rand, steps int) (input, want []byte) {
	input = binary.BigEndian.AppendUint32(nil, uint32(m.size))
	some := func(most int) []byte {
		b := make([]byte, random.IntN(most+1))
		for i := range b {
			b[i] = byte(random.Uint32())
		}
		return b
	}
	letters := 1 + random.IntN(8)
	for range steps {
		key := some(1 + random.IntN(8))
		for i := range key {
			key[i] = byte(random.IntN(letters)) * 85
		}
		if random.IntN(50) == 0 {
			key = some(400)
		}
		step := "AAFB"[random.IntN(4)]
		input = put(append(input, step), key)
		switch step {
		case 'A':
			value := some([]int{3, 60, 600}[random.IntN(3)])
			input = put(input, value)
			if m.add(key, value) {
				want = append(want, 1)
			} else {
				want = append(want, 0)
			}
		case 'F':
			if e := m.find(key); e != nil && bytes.Equal(e.key, key) {
				m.found++
				want = put(append(want, 1), e.value)
			} else {
				want = append(want, 0)
			}
		case 'B':
			if e := m.find(key); e != nil {
				m.found++
				want = put(put(append(want, 1), e.key), e.value)
			} else {
				want = append(want, 0)
			}
		}
	}
	return input, want
}

// speed measures a store of 16 MB that is full of tiny entries. Filling it
// takes most of the time, so that is measured alone and subtracted.
func speed(show string) error {
	const filling, added, found = 300000, 100000, 1000000
	key := func(i int) []byte {
		return binary.BigEndian.AppendUint64(nil, uint64(i)*0x9E3779B97F4A7C15)
	}
	fill := binary.BigEndian.AppendUint32(nil, 16<<20)
	add := func(input []byte, i int) []byte {
		input = append(binary.BigEndian.AppendUint32(append(input, 'A'), 8), key(i)...)
		return append(binary.BigEndian.AppendUint32(input, 40), make([]byte, 40)...)
	}
	for i := range filling {
		fill = add(fill, i)
	}
	adding, finding := bytes.Clone(fill), bytes.Clone(fill)
	for i := range added {
		adding = add(adding, filling+i)
	}
	for i := range found {
		finding = append(binary.BigEndian.AppendUint32(append(finding, 'F'), 8), key(filling-1-i%200000)...)
	}
	// The fastest of three runs is the least disturbed one.
	var best [3]time.Duration
	for range 3 {
		for i, input := range [][]byte{fill, adding, finding} {
			start := time.Now()
			if _, err := ask(show, input); err != nil {
				return err
			}
			if took := time.Since(start); best[i] == 0 || took < best[i] {
				best[i] = took
			}
		}
	}
	fmt.Printf("16 MB with tiny entries: %v for adding one, %v for finding one\n",
		(best[1]-best[0])/added, (best[2]-best[0])/found)
	return nil
}
