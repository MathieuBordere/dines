// Packettest checks how the resolver reads and writes packets, with the program show.
//
//	packettest [-seed N] [-count N] SHOW
//
// It makes random messages with every type of record that has names or checks,
// and compares what show reads with what was written. Then it damages packets
// in many ways, and compares with the packet code of the frozen tests, plus
// the checks of data that rule P5 adds. Then come cases for single rules. Of
// each message that was read, it also checks the packet that the resolver
// writes: byte by byte, and with the packet code of the frozen tests. Last, it
// checks what a signature of the first answer's set covers, also with
// signatures that the frozen tests make.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

func main() {
	seed := flag.Uint64("seed", 1, "seed of the random packets")
	count := flag.Int("count", 100000, "number of random messages, and of damaged ones")
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(flag.Arg(0), *seed, *count); err != nil {
		fmt.Fprintln(os.Stderr, "packettest:", err)
		os.Exit(1)
	}
}

// check is a packet with what show has to say about it: the message, or nil
// if the packet is damaged.
type check struct {
	about  string
	packet []byte
	want   []byte
	// signature is one that the frozen tests made of the first answer's set.
	signature []byte
}

func run(show string, seed uint64, count int) error {
	random := &source{rand.New(rand.NewPCG(seed, 0))}
	checks := cases()
	for _, c := range checks {
		// The cases also check the judge of the changed messages below.
		// The frozen code has no limit for the number of steps.
		if want, known := judge(c.packet); known && !bytes.Equal(want, c.want) && c.about != too_long {
			return fmt.Errorf("the judge is wrong about %q", c.about)
		}
	}
	fmt.Printf("%d cases for single rules\n", len(checks))
	for range count {
		packet, want := random.message(types)
		checks = append(checks, check{about: "written", packet: packet, want: want})
	}
	fmt.Printf("%d random messages\n", count)
	for range count {
		checks = append(checks, random.set())
	}
	fmt.Printf("%d random sets of records\n", count)
	damaged, intact := 0, 0
	for damaged+intact < count {
		packet, _ := random.message(common)
		packet = random.damage(packet)
		want, known := judge(packet)
		if !known {
			continue
		}
		if want == nil {
			damaged++
		} else {
			intact++
		}
		checks = append(checks, check{about: "changed", packet: packet, want: want})
	}
	fmt.Printf("%d changed messages, of which %d damaged\n", count, damaged)

	var input []byte
	for _, c := range checks {
		input = binary.BigEndian.AppendUint16(input, uint16(len(c.packet)))
		input = append(input, c.packet...)
	}
	command := exec.Command(show)
	command.Stdin = bytes.NewReader(input)
	command.Stderr = os.Stderr
	output, err := command.Output()
	if err != nil {
		return err
	}
	next := func() ([]byte, bool) {
		if len(output) < 4 {
			return nil, false
		}
		size := int(binary.BigEndian.Uint32(output))
		if len(output) < 4+size {
			return nil, false
		}
		part := output[4 : 4+size]
		output = output[4+size:]
		return part, true
	}
	judged, forms, signatures := 0, 0, 0
	for i, c := range checks {
		got, whole := next()
		written, both := next()
		form, all := next()
		if !whole || !both || !all {
			return fmt.Errorf("the output ends in packet %d", i)
		}
		if !bytes.Equal(got, c.want) {
			return fmt.Errorf("packet %d (%s) differs\npacket %x\ngot    %x\nwant   %x", i, c.about, c.packet, got, c.want)
		}
		if want := compact(c.want); !bytes.Equal(written, want) {
			return fmt.Errorf("packet %d (%s) is written differently\nmessage %x\ngot     %x\nwant    %x", i, c.about, c.want, written, want)
		}
		if c.want == nil {
			if len(form) > 0 {
				return fmt.Errorf("packet %d (%s) is damaged, but has the signed form %x", i, c.about, form)
			}
			continue
		}
		if want := signed(c.want); !bytes.Equal(form, want) {
			return fmt.Errorf("packet %d (%s) has another signed form\nmessage %x\ngot     %x\nwant    %x", i, c.about, c.want, form, want)
		}
		if len(form) > 0 {
			forms++
		}
		if c.signature != nil {
			signatures++
			header, value := c.signature[:len(c.signature)-ed25519.SignatureSize], c.signature[len(c.signature)-ed25519.SignatureSize:]
			if !ed25519.Verify(public, slices.Concat(header, form), value) {
				return fmt.Errorf("packet %d (%s): the signature doesn't fit the signed form\nmessage %x\nform    %x", i, c.about, c.want, form)
			}
		}
		if again, known := judge(written); known {
			judged++
			if !bytes.Equal(again, c.want) {
				return fmt.Errorf("packet %d (%s) was written as %x, which reads as\n%x instead of\n%x", i, c.about, written, again, c.want)
			}
		}
	}
	if len(output) > 0 {
		return fmt.Errorf("%d bytes of output are left", len(output))
	}
	fmt.Printf("all packets were read and written as expected; the frozen code read %d of the written ones\n", judged)
	fmt.Printf("%d signed forms are as expected; %d of them fit a signature by the frozen code\n", forms, signatures)
	return nil
}

// ---- Which fields a type has, from the RFCs that define them

type field byte

const (
	byte1   field = iota // one byte
	packed               // a name that may be compressed
	plain                // a name that may not
	counted              // bytes after their number
	filled               // the same, but at least one
	bitmap               // the types of NSEC3
	listed               // those of NSEC, at least one
	options              // EDNS options
	rest                 // any bytes
)

func fixed(count int, more ...field) []field {
	return append(slices.Repeat([]field{byte1}, count), more...)
}

var fields = map[uint16][]field{
	1:   fixed(4),                                      // A
	2:   {packed},                                      // NS
	3:   {packed},                                      // MD
	4:   {packed},                                      // MF
	5:   {packed},                                      // CNAME
	6:   append([]field{packed, packed}, fixed(20)...), // SOA
	7:   {packed},                                      // MB
	8:   {packed},                                      // MG
	9:   {packed},                                      // MR
	12:  {packed},                                      // PTR
	14:  {packed, packed},                              // MINFO
	15:  fixed(2, packed),                              // MX
	16:  {rest},                                        // TXT
	17:  {packed, packed},                              // RP
	18:  fixed(2, packed),                              // AFSDB
	21:  fixed(2, packed),                              // RT
	24:  fixed(18, packed, rest),                       // SIG
	26:  fixed(2, packed, packed),                      // PX
	28:  fixed(16),                                     // AAAA
	30:  {packed, rest},                                // NXT
	33:  fixed(6, packed),                              // SRV
	35:  fixed(4, counted, counted, counted, packed),   // NAPTR
	36:  fixed(2, plain),                               // KX
	38:  {rest},                                        // A6, whose name only matters when signed
	39:  {plain},                                       // DNAME
	43:  fixed(4, rest),                                // DS
	46:  fixed(18, plain, rest),                        // RRSIG
	47:  {plain, listed},                               // NSEC
	48:  fixed(4, rest),                                // DNSKEY
	50:  fixed(4, counted, filled, bitmap),             // NSEC3
	51:  fixed(4, counted),                             // NSEC3PARAM
	65:  {rest},                                        // HTTPS
	999: {rest},                                        // unknown
}

const (
	opt = 41
	in  = 1 // the class of the internet
)

// types are those that random messages have, and common those that the packet
// code of the frozen tests knows as well.
var (
	types  = sorted(fields)
	common = []uint16{1, 2, 5, 6, 12, 15, 16, 28, 33, 39, 43, 46, 47, 48, 50, 51, 65, 999}
)

func sorted(m map[uint16][]field) []uint16 {
	var keys []uint16
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// ---- Random messages

type source struct{ *rand.Rand }

func (r *source) bytes(count int) []byte {
	b := make([]byte, count)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// name makes names that often share their last labels.
func (r *source) name() string {
	suffixes := []string{"\x00", "\x03com\x00", "\x07example\x03com\x00", "\x07EXAMPLE\x03com\x00"}
	name := suffixes[r.IntN(len(suffixes))]
	most := 3
	if r.IntN(50) == 0 {
		most = 127
	}
	for range r.IntN(most + 1) {
		size := 1 + r.IntN(4)
		if r.IntN(20) == 0 {
			size = 1 + r.IntN(63)
		}
		label := string(r.bytes(size))
		if r.IntN(3) > 0 {
			label = []string{"a", "www", "ns1", "*", "_tcp"}[r.IntN(5)]
		}
		if len(name)+1+len(label) > 255 {
			break
		}
		name = string(rune(len(label))) + label + name
	}
	return name
}

// writer writes a packet, and remembers where its names are.
type writer struct {
	*source
	packet []byte
	seen   map[string]int
}

// name writes a name, and usually points to an earlier copy of its end.
func (w *writer) write(name string, compress bool) {
	for name != "\x00" {
		if at, ok := w.seen[name]; ok && compress && w.IntN(4) > 0 {
			w.packet = binary.BigEndian.AppendUint16(w.packet, 0xC000|uint16(at))
			return
		}
		if len(w.packet) < 0x4000 {
			w.seen[name] = len(w.packet)
		}
		size := 1 + int(name[0])
		w.packet = append(w.packet, name[:size]...)
		name = name[size:]
	}
	w.packet = append(w.packet, 0)
}

func (w *writer) number(value uint16) []byte {
	w.packet = binary.BigEndian.AppendUint16(w.packet, value)
	return binary.BigEndian.AppendUint16(nil, value)
}

func (w *writer) raw(b []byte) []byte {
	w.packet = append(w.packet, b...)
	return b
}

// data writes the data of a record, and gives it without compression.
func (w *writer) data(layout []field) []byte {
	var want []byte
	for _, f := range layout {
		switch f {
		case byte1:
			want = append(want, w.raw(w.bytes(1))...)
		case packed, plain:
			name := w.name()
			w.write(name, f == packed)
			want = append(want, name...)
		case counted, filled:
			b := w.bytes(w.IntN(9))
			if f == filled {
				b = w.bytes(1 + w.IntN(40))
			}
			want = append(want, w.raw(append([]byte{byte(len(b))}, b...))...)
		case bitmap, listed:
			most := 300
			if f == listed {
				most = 256
			}
			for window := w.IntN(most); window < 256; window += 1 + w.IntN(200) {
				b := w.bytes(1 + w.IntN(32))
				want = append(want, w.raw(append([]byte{byte(window), byte(len(b))}, b...))...)
			}
		case options:
			for range w.IntN(3) {
				b := w.bytes(w.IntN(300))
				head := binary.BigEndian.AppendUint16(w.bytes(2), uint16(len(b)))
				want = append(want, w.raw(append(head, b...))...)
			}
		case rest:
			want = append(want, w.raw(w.bytes(w.IntN(20)))...)
		}
	}
	return want
}

// class is mostly that of the internet. In others, such as that of chaos and
// those of dynamic updates, no data is checked.
func (r *source) class() []byte {
	class := uint16(in)
	if r.IntN(8) == 0 {
		class = []uint16{0, 3, 4, 254, 255, 257}[r.IntN(6)]
	}
	return binary.BigEndian.AppendUint16(nil, class)
}

// record writes a record, and gives it as show does.
func (w *writer) record(owner string, kind uint16, layout []field) []byte {
	w.write(owner, true)
	want := append([]byte(owner), w.number(kind)...)
	class := w.class()
	if kind == opt {
		class = w.bytes(2) // a size
	}
	want = append(want, w.raw(class)...)
	want = append(want, w.raw(w.bytes(4))...)
	size := len(w.packet)
	w.packet = append(w.packet, 0, 0)
	var data []byte
	if kind == opt || binary.BigEndian.Uint16(class) == in {
		data = w.data(layout)
	} else {
		switch w.IntN(3) { // else empty
		case 0:
			data = w.raw(w.bytes(w.IntN(40)))
		case 1: // pointers stay as they are
			w.data(layout)
			data = slices.Clone(w.packet[size+2:])
		}
	}
	binary.BigEndian.PutUint16(w.packet[size:], uint16(len(w.packet)-size-2))
	want = binary.BigEndian.AppendUint32(want, uint32(len(data)))
	return append(want, data...)
}

// message makes a packet, and what show has to say about it.
func (r *source) message(kinds []uint16) (packet, want []byte) {
	w := &writer{r, r.bytes(4), map[string]int{}}
	want = slices.Clone(w.packet)
	counts := []int{r.IntN(3), r.IntN(4), r.IntN(3), r.IntN(3)}
	options_at := -1
	if r.IntN(2) == 0 {
		options_at = r.IntN(counts[3] + 1)
		counts[3]++
	}
	for _, count := range counts {
		want = append(want, w.number(uint16(count))...)
	}
	for range counts[0] {
		name := r.name()
		w.write(name, true)
		want = append(want, name...)
		want = append(want, w.raw(r.bytes(4))...)
	}
	for section, count := range counts[1:] {
		for i := range count {
			if section == 2 && i == options_at {
				want = append(want, w.record("\x00", opt, []field{options})...)
				continue
			}
			kind := kinds[r.IntN(len(kinds))]
			want = append(want, w.record(r.name(), kind, fields[kind])...)
		}
	}
	return w.packet, want
}

// ---- Sets of records, and what gets signed of them (RFC 4034, section 6)

const (
	a6   = 38
	nsec = 47
)

// Ed25519 signs the data itself, not a hash of it.
var (
	key    = dnstest.NewKeyWith(dnstest.MustName("example.com."), dnstest.ZSK, 15)
	public = ed25519.PublicKey(key.Record(0).Data[4:])
)

// set makes a message with one set of records as answers, some of which differ
// only in case, and sometimes with others between them.
func (r *source) set() check {
	kind := types[r.IntN(len(types))]
	owner := r.name()
	labels := split(owner)
	if len(labels) > 0 && labels[0] == "*" {
		labels = labels[1:]
	}
	count := len(labels)
	switch r.IntN(8) {
	case 0, 1, 2: // a wildcard produced the records
		count = r.IntN(count + 1)
	case 3: // damaged
		count++
	}
	w := &writer{r, []byte{0, byte(count), 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0}, map[string]int{}}
	want := slices.Clone(w.packet)
	head := append(r.class(), r.bytes(4)...)
	class := binary.BigEndian.Uint16(head)
	add := func(owner string, kind uint16, data []byte) {
		w.write(owner, true)
		want = append(append(want, owner...), w.number(kind)...)
		want = append(want, w.raw(head)...)
		w.number(uint16(len(data)))
		w.raw(data)
		want = binary.BigEndian.AppendUint32(want, uint32(len(data)))
		want = append(want, data...)
		w.packet[7]++
		want[7]++
	}
	var all [][]byte
	var records []dnstest.RR
	for range 1 + r.IntN(5) {
		data := r.fresh(kind)
		if len(all) > 0 {
			switch r.IntN(4) {
			case 0, 1: // the same as an earlier one, but for the case
				data = slices.Clone(all[r.IntN(len(all))])
				change_names(kind, data, r.recase)
			case 2: // the start of an earlier one
				if short := all[r.IntN(len(all))]; len(short) > 0 && fits(fields[kind], short[:len(short)-1]) {
					data = short[:len(short)-1]
				}
			}
		}
		name := []byte(owner)
		r.recase(name)
		add(string(name), kind, data)
		// The frozen code signs duplicates twice.
		if !slices.ContainsFunc(all, func(b []byte) bool { return bytes.Equal(lower(kind, class, b), lower(kind, class, data)) }) {
			records = append(records, dnstest.RR{Type: kind, Class: class,
				TTL: binary.BigEndian.Uint32(head[2:]), Data: data})
		}
		all = append(all, data)
		switch r.IntN(8) {
		case 0:
			add(r.name(), kind, r.fresh(kind))
		case 1:
			other := types[r.IntN(len(types))]
			add(owner, other, r.fresh(other))
		}
	}
	made := check{about: "set", packet: w.packet, want: want}
	// The others may belong to the set after all, and the frozen code doesn't know every type.
	if int(want[7]) == len(all) && class == in && slices.Contains(common, kind) && count <= len(labels) {
		name := owner
		if count < len(labels) {
			name = "\x01*"
			for _, label := range labels[len(labels)-count:] {
				name += string(rune(len(label))) + label
			}
			name += "\x00"
		}
		for i := range records {
			records[i].Name = dnstest.Name(name)
		}
		r.Shuffle(len(records), func(i, j int) { records[i], records[j] = records[j], records[i] })
		made.signature = key.Sign(records, time.Unix(0, 0), time.Unix(1, 0)).Data
	}
	return made
}

// fresh makes data without compression.
func (r *source) fresh(kind uint16) []byte {
	if kind == a6 && r.IntN(8) > 0 {
		bits := r.IntN(129)
		return slices.Concat([]byte{byte(bits)}, r.bytes((128-bits+7)/8), []byte(r.name()))
	}
	return (&writer{r, nil, map[string]int{}}).data(fields[kind])
}

// recase changes the case of some letters.
func (r *source) recase(b []byte) {
	for i, c := range b {
		if c|32 >= 'a' && c|32 <= 'z' && r.IntN(2) == 0 {
			b[i] ^= 32
		}
	}
}

func split(name string) []string {
	var labels []string
	for name != "\x00" {
		size := 1 + int(name[0])
		labels = append(labels, name[1:size])
		name = name[size:]
	}
	return labels
}

// change_names changes the names in data, in place.
func change_names(kind uint16, data []byte, change func([]byte)) {
	if kind == a6 {
		if len(data) > 0 {
			change(data[min(1+max(128-int(data[0])+7, 0)/8, len(data)):])
		}
		return
	}
	at := 0
	for _, f := range fields[kind] {
		switch f {
		case byte1:
			at++
		case packed, plain:
			start := at
			for data[at] != 0 {
				at += 1 + int(data[at])
			}
			at++
			change(data[start:at])
		case counted, filled:
			at += 1 + int(data[at])
		default: // it comes last
			return
		}
	}
}

func lower(kind, class uint16, data []byte) []byte {
	data = slices.Clone(data)
	if class == in && kind != nsec {
		change_names(kind, data, lower_ascii)
	}
	return data
}

func lower_ascii(b []byte) {
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
}

// signed gives the signed form of the first answer's set in a message that
// show wrote, or nil if there is none.
func signed(shown []byte) []byte {
	at := 12
	name := func() []byte {
		start := at
		for shown[at] != 0 {
			at += 1 + int(shown[at])
		}
		at++
		owner := slices.Clone(shown[start:at])
		lower_ascii(owner)
		return owner
	}
	for range binary.BigEndian.Uint16(shown[4:]) {
		name()
		at += 4
	}
	var first, ttl []byte
	var all [][]byte
	for range binary.BigEndian.Uint16(shown[6:]) {
		set := append(name(), shown[at:at+4]...) // with type and class
		kind := binary.BigEndian.Uint16(shown[at:])
		class := binary.BigEndian.Uint16(shown[at+2:])
		size := int(binary.BigEndian.Uint32(shown[at+8:]))
		if first == nil {
			first, ttl = set, shown[at+4:at+8]
		}
		if bytes.Equal(set, first) {
			all = append(all, lower(kind, class, shown[at+12:at+12+size]))
		}
		at += 12 + size
	}
	if first == nil {
		return nil
	}
	owner := string(first[:len(first)-4])
	labels, counts := split(owner), int(shown[1])
	if len(labels) > 0 && labels[0] == "*" {
		labels = labels[1:]
	}
	if counts > len(labels) {
		return nil
	}
	if counts < len(labels) {
		owner = "\x01*"
		for _, label := range labels[len(labels)-counts:] {
			owner += string(rune(len(label))) + label
		}
		owner += "\x00"
	}
	slices.SortFunc(all, bytes.Compare)
	var form []byte
	for _, data := range slices.CompactFunc(all, bytes.Equal) {
		form = slices.Concat(form, []byte(owner), first[len(first)-4:], ttl)
		form = binary.BigEndian.AppendUint16(form, uint16(len(data)))
		form = append(form, data...)
	}
	return form
}

// ---- Damaged messages

// damage changes a packet in one to three places.
func (r *source) damage(packet []byte) []byte {
	for range 1 + r.IntN(3) {
		if len(packet) == 0 {
			break
		}
		at := r.IntN(len(packet))
		switch r.IntN(8) {
		case 0:
			packet = packet[:at]
		case 1:
			packet = append(packet, r.bytes(1+r.IntN(20))...)
		case 2:
			packet[at] = byte(r.Uint32())
		case 3:
			packet[at] ^= 1 << r.IntN(8)
		case 4:
			packet[at]++
		case 5: // a pointer, mostly to somewhere near
			if at+1 < len(packet) {
				binary.BigEndian.PutUint16(packet[at:], 0xC000|uint16(r.IntN(len(packet)+5)))
			}
		case 6: // one of the counts
			packet[min(5+2*r.IntN(4), len(packet)-1)] = byte(r.IntN(5))
		case 7:
			packet = slices.Delete(packet, at, min(at+1+r.IntN(3), len(packet)))
		}
	}
	return packet
}

// judge says how a packet should be read, from the packet code of the frozen
// tests and P5. That code can't judge everything, which known tells.
func judge(packet []byte) (want []byte, known bool) {
	if foreign(packet) {
		return nil, false
	}
	message, err := dnstest.Unpack(packet)
	for err != nil && strings.HasSuffix(err.Error(), " trailing bytes") {
		// P5 ignores them.
		var count int
		fmt.Sscan(err.Error(), &count)
		packet = packet[:len(packet)-count]
		message, err = dnstest.Unpack(packet)
	}
	if err != nil {
		// RFC 3597 (section 4) wants compressed names in SRV to be read.
		return nil, !strings.Contains(err.Error(), "compressed name in SRV")
	}
	if message.EDNS != nil && !fits([]field{options}, message.EDNS.Options) {
		return nil, true
	}
	want = slices.Clone(packet[:12])
	for _, q := range message.Question {
		want = append(want, q.Name...)
		want = binary.BigEndian.AppendUint16(want, q.Type)
		want = binary.BigEndian.AppendUint16(want, q.Class)
	}
	additional := message.Additional
	if message.EDNS != nil {
		// Unpack loses the place of the OPT record, so take it from the packet.
		var ok bool
		if additional, ok = withOptions(packet, message); !ok {
			return nil, false
		}
	}
	for _, section := range [][]dnstest.RR{message.Answer, message.Authority, additional} {
		for _, rr := range section {
			layout, ok := fields[rr.Type]
			if rr.Type != opt {
				if ok && !slices.Contains(common, rr.Type) {
					return nil, false
				}
				if ok && !fits(layout, rr.Data) {
					return nil, true
				}
			}
			want = append(want, rr.Name...)
			want = binary.BigEndian.AppendUint16(want, rr.Type)
			want = binary.BigEndian.AppendUint16(want, rr.Class)
			want = binary.BigEndian.AppendUint32(want, rr.TTL)
			want = binary.BigEndian.AppendUint32(want, uint32(len(rr.Data)))
			want = append(want, rr.Data...)
		}
	}
	return want, true
}

// foreign tells whether a packet has records of another class than that of the
// internet. The frozen code checks them all by type alone.
func foreign(packet []byte) bool {
	if len(packet) < 12 {
		return false
	}
	at := 12
	name := func() {
		for at < len(packet) && packet[at] != 0 && packet[at] < 64 {
			at += 1 + int(packet[at])
		}
		if at < len(packet) && packet[at] >= 64 {
			at++
		}
		at++
	}
	for range binary.BigEndian.Uint16(packet[4:]) {
		name()
		at += 4
	}
	for i := 6; i < 12; i += 2 {
		for range binary.BigEndian.Uint16(packet[i:]) {
			name()
			if at+10 > len(packet) {
				return false
			}
			if binary.BigEndian.Uint16(packet[at+2:]) != in && binary.BigEndian.Uint16(packet[at:]) != opt {
				return true
			}
			at += 10 + int(binary.BigEndian.Uint16(packet[at+8:]))
		}
	}
	return false
}

// withOptions puts the OPT record back among the additional records. It reads
// the packet with fewer of them, until the OPT record is gone.
func withOptions(packet []byte, message *dnstest.Msg) ([]dnstest.RR, bool) {
	at := 0
	for count := range len(message.Additional) + 1 {
		shorter := slices.Clone(packet)
		binary.BigEndian.PutUint16(shorter[10:], uint16(count))
		part, err := dnstest.Unpack(shorter)
		if err != nil && strings.HasSuffix(err.Error(), " trailing bytes") {
			var left int
			fmt.Sscan(err.Error(), &left)
			part, err = dnstest.Unpack(shorter[:len(shorter)-left])
		}
		if err != nil {
			return nil, false
		}
		if part.EDNS == nil {
			at = count
		}
	}
	// The root's zero, and then type, class, TTL and size: search their bytes.
	e := message.EDNS
	head := binary.BigEndian.AppendUint16([]byte{0, 0, opt}, e.Size)
	for i := 12; i+11 <= len(packet); i++ {
		if !bytes.HasPrefix(packet[i:], head) || !bytes.HasPrefix(packet[i+11:], e.Options) ||
			int(binary.BigEndian.Uint16(packet[i+9:])) != len(e.Options) || packet[i+6] != e.Version ||
			uint16(packet[i+5])<<4|binary.BigEndian.Uint16(packet[2:])&15 != message.Rcode {
			continue
		}
		record := dnstest.RR{Name: dnstest.Root, Type: opt, Class: e.Size,
			TTL: binary.BigEndian.Uint32(packet[i+5:]), Data: e.Options}
		return slices.Insert(slices.Clone(message.Additional), at, record), true
	}
	return nil, false
}

// fits tells whether data without compression has these fields.
func fits(layout []field, data []byte) bool {
	take := func(count int) bool {
		if count > len(data) {
			return false
		}
		data = data[count:]
		return true
	}
	for _, f := range layout {
		switch f {
		case byte1:
			if !take(1) {
				return false
			}
		case packed, plain:
			for len(data) > 0 && data[0] != 0 {
				if data[0] > 63 || !take(1+int(data[0])) {
					return false
				}
			}
			if !take(1) {
				return false
			}
		case counted, filled:
			if len(data) == 0 || f == filled && data[0] == 0 || !take(1+int(data[0])) {
				return false
			}
		case bitmap, listed:
			if f == listed && len(data) == 0 {
				return false
			}
			for last := -1; len(data) > 0; {
				if len(data) < 2 || int(data[0]) <= last || data[1] == 0 || data[1] > 32 {
					return false
				}
				last = int(data[0])
				if !take(2 + int(data[1])) {
					return false
				}
			}
		case options:
			for len(data) > 0 {
				if len(data) < 4 || !take(4+int(binary.BigEndian.Uint16(data[2:]))) {
					return false
				}
			}
		case rest:
			data = nil
		}
	}
	return len(data) == 0
}

// ---- Written messages

// compact gives the packet for a message that show wrote. Owners point to the
// first copy of their longest end, if a pointer can reach it and it is among
// the first 64 ends.
func compact(shown []byte) []byte {
	if shown == nil {
		return nil
	}
	packet := slices.Clone(shown[:12])
	left := shown[12:]
	take := func(count int) []byte {
		part := left[:count]
		left = left[count:]
		return part
	}
	seen := map[string]int{}
	owner := func() {
		size := 1
		for left[size-1] != 0 {
			size += 1 + int(left[size-1])
		}
		name := string(take(size))
		for name != "\x00" {
			if at, ok := seen[name]; ok {
				packet = binary.BigEndian.AppendUint16(packet, 0xC000|uint16(at))
				return
			}
			if len(packet) < 0x4000 && len(seen) < 64 {
				seen[name] = len(packet)
			}
			packet = append(packet, name[:1+int(name[0])]...)
			name = name[1+int(name[0]):]
		}
		packet = append(packet, 0)
	}
	for range binary.BigEndian.Uint16(shown[4:]) {
		owner()
		packet = append(packet, take(4)...)
	}
	for len(left) > 0 {
		owner()
		packet = append(packet, take(8)...)
		size := binary.BigEndian.Uint32(take(4))
		packet = binary.BigEndian.AppendUint16(packet, uint16(size))
		packet = append(packet, take(int(size))...)
	}
	return packet
}

// ---- Cases for single rules

const too_long = "a name in 257 steps"

func cases() []check {
	var list []check
	add := func(about string, packet, want []byte) {
		list = append(list, check{about: about, packet: packet, want: want})
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
		if err != nil {
			panic(err)
		}
		return b
	}
	// header has a question for "a." at 12, and so many answers and additional records.
	header := func(answers, additional int) []byte {
		b := []byte{0, 1, 0x80, 0, 0, 1, 0, byte(answers), 0, 0, 0, byte(additional)}
		return append(b, 1, 'a', 0, 0, 1, 0, 1)
	}
	record := func(owner []byte, kind uint16, data []byte) []byte {
		b := binary.BigEndian.AppendUint16(slices.Clone(owner), kind)
		b = append(b, 0, 1, 0, 0, 0, 9)
		b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
		return append(b, data...)
	}
	shown := func(owner []byte, kind uint16, data []byte) []byte {
		b := binary.BigEndian.AppendUint16(slices.Clone(owner), kind)
		b = append(b, 0, 1, 0, 0, 0, 9)
		b = binary.BigEndian.AppendUint32(b, uint32(len(data)))
		return append(b, data...)
	}
	join := func(parts ...[]byte) []byte { return slices.Concat(parts...) }
	pointer := func(at int) []byte { return binary.BigEndian.AppendUint16(nil, 0xC000|uint16(at)) }
	a := []byte("\x01a\x00")
	root := []byte{0}

	add("empty", nil, nil)
	add("half a header", make([]byte, 6), nil)
	add("only a header", make([]byte, 12), make([]byte, 12))
	add("bytes after the last record", join(header(0, 0), []byte{1, 2, 3}), header(0, 0))
	add("all flags", unhex("ffff ffff 0000 0000 0000 0000"), unhex("ffff ffff 0000 0000 0000 0000"))
	add("65,535 records in 12 bytes", unhex("0000 0000 ffff ffff ffff ffff"), nil)

	// Every kind of record, with a pointer in each place for a name.
	for _, kind := range types {
		var written, want []byte
		var refused bool
		for _, f := range fields[kind] {
			switch f {
			case byte1:
				written, want = append(written, 7), append(want, 7)
			case packed, plain:
				written, want = append(written, pointer(12)...), append(want, a...)
				refused = refused || f == plain
			case counted, filled:
				written, want = append(written, 1, 5), append(want, 1, 5)
			case bitmap, listed:
				written, want = append(written, 0, 1, 1), append(want, 0, 1, 1)
			}
		}
		message := join(header(1, 0), shown(root, kind, want))
		if refused {
			message = nil
		}
		add(fmt.Sprintf("type %d with pointers", kind), join(header(1, 0), record(root, kind, written)), message)
		add(fmt.Sprintf("type %d without pointers", kind), join(header(1, 0), record(root, kind, want)),
			join(header(1, 0), shown(root, kind, want)))
		if !slices.Contains(fields[kind], rest) {
			add(fmt.Sprintf("type %d with too much data", kind), join(header(1, 0), record(root, kind, append(want, 1))), nil)
		}
		if len(want) > 0 {
			ends_early := !fits(fields[kind], want[:len(want)-1])
			message = join(header(1, 0), shown(root, kind, want[:len(want)-1]))
			if ends_early {
				message = nil
			}
			add(fmt.Sprintf("type %d with too little data", kind),
				join(header(1, 0), record(root, kind, want[:len(want)-1])), message)
		}
	}

	// Pointers. The record after the question starts at 19.
	owner := func(about string, name, want []byte) {
		packet := join(header(1, 0), record(name, 999, nil))
		if want == nil {
			add(about, packet, nil)
		} else {
			add(about, packet, join(header(1, 0), shown(want, 999, nil)))
		}
	}
	owner("a pointer", pointer(12), a)
	owner("a pointer to a zero", pointer(14), root)
	owner("a label and a pointer", join([]byte("\x01b"), pointer(12)), []byte("\x01b\x01a\x00"))
	owner("a pointer into the header", pointer(11), nil)
	owner("a pointer to itself", pointer(19), nil)
	owner("a pointer to its own label", join([]byte("\x01b"), pointer(19)), nil)
	owner("a pointer ahead", pointer(21), nil)
	owner("a pointer past the end", pointer(0x3FFF), nil)
	// The data of an unknown record, which starts at 30, ends with a pointer.
	// The next owner points there, so that its name has several jumps.
	hops := func(about string, data, want []byte) {
		packet := join(header(2, 0), record(root, 999, data), record(pointer(30+len(data)-2), 999, nil))
		if want != nil {
			want = join(header(2, 0), shown(root, 999, data), shown(want, 999, nil))
		}
		add(about, packet, want)
	}
	x := []byte("\x01x\x00")
	hops("two pointers back", join(x, pointer(30), pointer(33)), x)
	hops("a later pointer that goes ahead", join(pointer(32), x, pointer(30)), nil)
	hops("a later pointer to itself", join(pointer(30), x, pointer(30)), nil)
	owner("half a pointer", []byte{0xC0}, nil)
	owner("a label of type 01", []byte{0x41, 'a', 0}, nil)
	owner("a label of type 10", []byte{0x81, 'a', 0}, nil)

	// P3: 63 bytes per label and 255 per name.
	long := func(last int) []byte {
		var name []byte
		for _, size := range []int{63, 63, 63, last} {
			name = append(append(name, byte(size)), bytes.Repeat([]byte{0xFF}, size)...)
		}
		return append(name, 0)
	}
	owner("a name of 255 bytes", long(61), long(61))
	owner("a name of 256 bytes", long(62), nil)
	owner("a name of 257 bytes", long(63), nil)

	// The limit of 256 labels and pointers. The data of an unknown record holds
	// a chain, in which a label of 1 byte and a pointer to the one before
	// take turns. It starts at 30, after an owner of 1 byte and 10 bytes more.
	chain := func(labels, more int) (data []byte, top int) {
		data = []byte{0}
		last := 30
		for range labels {
			at := 30 + len(data)
			data = append(append(data, 1, 'x'), pointer(last)...)
			last = at
		}
		for range more {
			at := 30 + len(data)
			data = append(data, pointer(last)...)
			last = at
		}
		return data, last
	}
	for _, more := range []int{0, 1} {
		data, top := chain(127, more)
		var message []byte
		if more == 0 {
			name := append(bytes.Repeat([]byte("\x01x"), 127), 0)
			message = join(header(2, 0), shown(root, 999, data), shown(name, 999, nil))
		}
		add(fmt.Sprintf("a name in %d steps", 256+more),
			join(header(2, 0), record(root, 999, data), record(pointer(top), 999, nil)), message)
	}

	// Names around the last place that a pointer can reach, 0x3FFF, and more
	// ends than the writer remembers.
	for _, filler := range []int{0x3FFE, 0x3FFF, 0x4000} {
		// The first record starts at 19, and has 11 bytes before its data.
		data := make([]byte, filler-30)
		var written, want []byte
		for _, name := range []string{"\x01b\x01c\x00", "\x01b\x01c\x00", "\x01c\x00", "\x01a\x00"} {
			written = append(written, record([]byte(name), 999, nil)...)
			want = append(want, shown([]byte(name), 999, nil)...)
		}
		add(fmt.Sprintf("names from %#x", filler), join(header(5, 0), record(root, 999, data), written),
			join(header(5, 0), shown(root, 999, data), want))
	}
	var many, many_shown []byte
	for i := range 200 {
		name := []byte{1, byte(i % 100), 0}
		many = append(many, record(name, 999, nil)...)
		many_shown = append(many_shown, shown(name, 999, nil)...)
	}
	add("100 names, each twice", join(header(200, 0), many), join(header(200, 0), many_shown))

	// The OPT record.
	edns := record(root, opt, unhex("000a 0002 0102"))
	edns_shown := shown(root, opt, unhex("000a 0002 0102"))
	add("OPT", join(header(0, 1), edns), join(header(0, 1), edns_shown))
	add("OPT between others", join(header(0, 3), record(root, 999, nil), edns, record(root, 999, nil)),
		join(header(0, 3), shown(root, 999, nil), edns_shown, shown(root, 999, nil)))
	add("two OPT", join(header(0, 2), edns, edns), nil)
	add("two OPT with one between", join(header(0, 3), edns, record(root, 999, nil), edns), nil)
	add("OPT as answer", join(header(1, 0), edns), nil)
	add("OPT with a name", join(header(0, 1), record(a, opt, nil)), nil)
	add("OPT without options", join(header(0, 1), record(root, opt, nil)), join(header(0, 1), shown(root, opt, nil)))
	add("OPT with half an option", join(header(0, 1), record(root, opt, unhex("000a 00"))), nil)
	add("OPT with a short option", join(header(0, 1), record(root, opt, unhex("000a 0002 01"))), nil)

	// Outside the class of the internet, data passes through as it is.
	of_class := func(record []byte, owner int, class uint16) []byte {
		record = slices.Clone(record)
		binary.BigEndian.PutUint16(record[owner+2:], class)
		return record
	}
	foreigner := func(about string, kind, class uint16, data []byte) {
		add(fmt.Sprintf("%s of type %d in class %d", about, kind, class),
			join(header(1, 0), of_class(record(root, kind, data), 1, class)),
			join(header(1, 0), of_class(shown(root, kind, data), 1, class)))
	}
	for _, kind := range append([]uint16{250}, types...) {
		foreigner("no data", kind, 255, nil) // RFC 2136, sections 2.4 and 2.5
		foreigner("no data", kind, 254, nil)
		foreigner("a pointer", kind, 3, pointer(12))
		foreigner("capitals", kind, 3, []byte("\x01A\x00"))
		if !slices.Equal(fields[kind], []field{rest}) && kind != 250 {
			add(fmt.Sprintf("no data of type %d", kind), join(header(1, 0), record(root, kind, nil)), nil)
		}
	}
	foreigner("an address", 1, 3, unhex("0161 00 0102"))
	for _, class := range []uint16{0, 1, 3, 255, 4096} {
		add(fmt.Sprintf("OPT with size %d", class), join(header(0, 1), of_class(record(root, opt, unhex("000a 0000")), 1, class)),
			join(header(0, 1), of_class(shown(root, opt, unhex("000a 0000")), 1, class)))
		add(fmt.Sprintf("OPT with size %d and half an option", class),
			join(header(0, 1), of_class(record(root, opt, unhex("000a 00")), 1, class)), nil)
	}

	// The types that NSEC lists.
	list_of := func(about, windows string, good bool) {
		data := join(root, unhex(windows))
		var message []byte
		if good {
			message = join(header(1, 0), shown(a, 47, data))
		}
		add(about, join(header(1, 0), record(a, 47, data)), message)
	}
	list_of("no types", "", false)
	list_of("two windows", "00 01 40 ff 01 80", true)
	list_of("32 bytes", "00 20"+strings.Repeat("01", 32), true)
	list_of("33 bytes", "00 21"+strings.Repeat("01", 33), false)
	list_of("0 bytes", "00 00", false)
	list_of("the same window twice", "00 01 40 00 01 80", false)
	list_of("windows in the wrong order", "01 01 40 00 01 80", false)
	list_of("half a window", "00", false)
	list_of("a window that is cut off", "00 02 40", false)
	// NSEC3 may list no types, but has a hash (RFC 6840, section 6.4; RFC 5155, section 3.1.6).
	nsec3 := func(about, data string, good bool) {
		var message []byte
		if good {
			message = join(header(1, 0), shown(a, 50, unhex(data)))
		}
		add(about, join(header(1, 0), record(a, 50, unhex(data))), message)
	}
	nsec3("NSEC3 without types", "01 00 0000 00 01 aa", true)
	nsec3("NSEC3 with a salt", "01 00 0000 01 55 01 aa", true)
	nsec3("NSEC3 without a hash", "01 00 0000 00 00", false)
	nsec3("NSEC3 with types but no hash", "01 00 0000 00 00 00 01 40", false)
	return list
}
