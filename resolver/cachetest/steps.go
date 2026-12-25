package main

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
)

const (
	secure = iota
	insecure
	unchecked
	bogus
)

const (
	records = iota
	missingType
	missingName
	failure
)

// name has its labels in the order in which they are written.
type name []string

func (n name) write(out []byte) []byte {
	for _, label := range n {
		out = append(append(out, byte(len(label))), label...)
	}
	return append(out, 0)
}

// key is the same for names that only differ in the case of letters.
func (n name) key() string {
	lower := make([]string, len(n))
	for i, label := range n {
		lower[i] = strings.Map(func(r rune) rune {
			if 'A' <= r && r <= 'Z' {
				return r + 'a' - 'A'
			}
			return r
		}, label)
	}
	return fmt.Sprintf("%q", lower)
}

// order compares names from the root down (RFC 4034, section 6.1).
func (n name) order(other name) int {
	for i := 1; i <= len(n) && i <= len(other); i++ {
		if c := strings.Compare(n[len(n)-i:].lastLabel(), other[len(other)-i:].lastLabel()); c != 0 {
			return c
		}
	}
	return len(n) - len(other)
}

// lastLabel gives the first written label in lowercase, for a name that was cut
// off there.
func (n name) lastLabel() string {
	lower := []byte(n[0])
	for i, b := range lower {
		if 'A' <= b && b <= 'Z' {
			lower[i] = b + 32
		}
	}
	return string(lower)
}

type record struct {
	owner name
	kind  uint16
	ttl   uint32
	data  []byte
}

// step is one thing to do with a cache. For a referral, answers has the servers
// and authority their addresses.
type step struct {
	letter             byte
	now                uint64
	kind               uint16
	label, nature      byte
	seconds            uint32
	names              []name
	answers, authority []record
}

func (s step) write(out []byte) []byte {
	out = binary.BigEndian.AppendUint64(append(out, s.letter), s.now)
	out = append(binary.BigEndian.AppendUint16(out, s.kind), s.label, s.nature)
	out = binary.BigEndian.AppendUint32(out, s.seconds)
	packet := make([]byte, 4, 12)
	for _, count := range []int{len(s.names), len(s.answers), len(s.authority), 0} {
		packet = binary.BigEndian.AppendUint16(packet, uint16(count))
	}
	for _, n := range s.names {
		packet = append(n.write(packet), 0, 1, 0, 1)
	}
	for _, r := range slices.Concat(s.answers, s.authority) {
		packet = binary.BigEndian.AppendUint16(r.owner.write(packet), r.kind)
		packet = binary.BigEndian.AppendUint32(append(packet, 0, 1), r.ttl)
		packet = append(binary.BigEndian.AppendUint16(packet, uint16(len(r.data))), r.data...)
	}
	return append(binary.BigEndian.AppendUint32(out, uint32(len(packet))), packet...)
}

// newNames gives names that are often below each other, in changing case, and
// with bytes that are special for the order.
func newNames(random *rand.Rand) []name {
	labels := []string{"a", "B", "ab", "\x00", "\x01", "\x02", "a\x00", "a\x01", "*", "-", "Z", "\xc1", "a b", strings.Repeat("x", 63)}
	pool := []name{{}, {"test"}}
	for range 15 {
		parent := pool[random.IntN(len(pool))]
		if len(parent) < 3 {
			pool = append(pool, append(name{labels[random.IntN(len(labels))]}, parent...))
		}
	}
	return pool
}

func anyCase(random *rand.Rand, n name) name {
	other := slices.Clone(n)
	for i := range other {
		switch random.IntN(4) {
		case 0:
			other[i] = change(other[i], 'a', 'z', -32)
		case 1:
			other[i] = change(other[i], 'A', 'Z', 32)
		}
	}
	return other
}

func change(label string, first, last byte, by int) string {
	b := []byte(label)
	for i := range b {
		if first <= b[i] && b[i] <= last {
			b[i] = byte(int(b[i]) + by)
		}
	}
	return string(b)
}

func randomStep(random *rand.Rand, pool []name, now uint64) step {
	pick := func() name { return anyCase(random, pool[random.IntN(len(pool))]) }
	s := step{
		letter: "AAAAFRPPaaaaarrppp"[random.IntN(18)], now: now, kind: uint16(1 + random.IntN(3)),
		names: []name{pick()},
	}
	some := func(least, most int) []record {
		list := make([]record, least+random.IntN(most-least+1))
		for i := range list {
			list[i] = randomRecord(random, pick(), now)
		}
		return list
	}
	switch s.letter {
	case 'A':
		s.label = byte([]int{secure, secure, insecure, insecure, unchecked, bogus}[random.IntN(6)])
		s.nature = byte([]int{records, records, missingType, missingName, missingName, failure}[random.IntN(6)])
		s.answers, s.authority = some(0, 2), some(0, 3)
		if s.nature != records && random.IntN(4) > 0 {
			s.authority = append(s.authority, soa(random, pick()))
		}
	case 'F':
		s.seconds = []uint32{0, 1, 60, 300, 301, 1 << 31, 1<<32 - 1}[random.IntN(7)]
	case 'R':
		s.answers, s.authority = some(1, 2), some(0, 2)
	case 'P':
		s.kind = uint16([]int{47, 50}[random.IntN(2)])
		s.names = []name{pool[random.IntN(3)], pick()}
		s.answers = some(1, 1)
	case 'a':
		s.label = byte(random.IntN(2))
	case 'p':
		s.kind = uint16([]int{47, 50}[random.IntN(2)])
		s.names = []name{anyCase(random, pool[random.IntN(3)]), pick()}
	}
	return s
}

func randomTTL(random *rand.Rand) uint32 {
	switch random.IntN(12) {
	case 0:
		return []uint32{0, 1, 1<<31 - 1, 1 << 31, 1<<32 - 1, 604800, 604801, 10800}[random.IntN(8)]
	case 1:
		return random.Uint32()
	}
	return uint32(20 + random.IntN(20000))
}

func soa(random *rand.Rand, owner name) record {
	data := append([]byte{0, 0}, make([]byte, 16)...)
	return record{owner, 6, randomTTL(random), binary.BigEndian.AppendUint32(data, randomTTL(random))}
}

func randomRecord(random *rand.Rand, owner name, now uint64) record {
	r := record{owner: owner, ttl: randomTTL(random)}
	switch random.IntN(8) {
	case 0:
		return soa(random, owner)
	case 1, 2:
		r.kind = 46
		r.data = append(r.data, 0, 1, 8, 1)
		r.data = binary.BigEndian.AppendUint32(r.data, randomTTL(random))
		end := uint32(now) + uint32(random.IntN(40000)) - 2000
		if random.IntN(10) == 0 {
			end = random.Uint32()
		}
		r.data = binary.BigEndian.AppendUint32(r.data, end)
		r.data = append(r.data, 0, 0, 0, 0, 1, 2, 0, 7, 7)
	case 3:
		r.kind, r.data = 47, []byte{0, 0, 1, 64}
	case 4:
		r.kind, r.data = 50, []byte{1, 0, 0, 0, 0, 1, 9, 0, 1, 64}
	default:
		r.kind, r.data = 1, []byte{192, 0, 2, byte(random.Uint32())}
	}
	return r
}
