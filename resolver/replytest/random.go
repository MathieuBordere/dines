package main

import (
	"encoding/binary"
	"math/rand/v2"
	"strings"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

type source struct{ *rand.Rand }

func pick[T any](r *source, from ...T) T { return from[r.IntN(len(from))] }

// name gives one of few names, sometimes with other case or very long. Most
// are below "z.".
func (r *source) name() dnstest.Name {
	name := pick(r, "z.", "z.", "z.", "z.", "z.", "z.", "z.", "y.", "yz.", ".")
	if name == "." {
		return dnstest.Root
	}
	for range r.IntN(4) {
		name = pick(r, "a", "a", "a", "b", "A") + "." + name
	}
	if r.IntN(50) == 0 {
		name = long(r) + name
	}
	return dnstest.MustName(name)
}

func long(r *source) string { return strings.Repeat(strings.Repeat("l", 60)+".", 2+r.IntN(2)) }

func (r *source) record(owner dnstest.Name, kind uint16) dnstest.RR {
	rr := dnstest.RR{Name: owner, Type: kind, Class: 1, TTL: r.Uint32()}
	if r.IntN(20) == 0 {
		rr.Class = pick[uint16](r, 0, 3, 254, 257)
	}
	switch kind {
	case dnstest.TypeA:
		rr.Data = []byte{192, 0, 2, byte(r.IntN(256))}
	case dnstest.TypeAAAA:
		rr.Data = append([]byte{0x20, 1, 0xd, 0xb8}, make([]byte, 12)...)
	case dnstest.TypeNS, dnstest.TypeCNAME, dnstest.TypeDNAME:
		rr.Data = []byte(r.name())
	case dnstest.TypeSOA:
		rr.Data = append([]byte(r.name()+r.name()), make([]byte, 20)...)
	case dnstest.TypeRRSIG:
		covered := pick[uint16](r, 1, 1, 2, 5, 5, 6, 6, 39, 39, 43, 43, 47, 47, 50, 50)
		rr.Data = binary.BigEndian.AppendUint16(nil, covered)
		rr.Data = append(append(append(rr.Data, make([]byte, 16)...), r.name()...), 1, 2, 3)
	case dnstest.TypeNSEC:
		rr.Data = append([]byte(r.name()), 0, 1, 0x40)
	case dnstest.TypeNSEC3:
		rr.Data = []byte{1, 0, 0, 1, 0, 2, 7, 8, 0, 1, 0x40}
	case dnstest.TypeDS:
		rr.Data = []byte{0, 1, 13, 2, 9, 9}
	default:
		rr.Data = []byte{1, 2, 3}
	}
	return rr
}

// section has records that often belong to one of the given names.
func (r *source) section(most int, names []dnstest.Name, kinds ...uint16) []dnstest.RR {
	var out []dnstest.RR
	for range r.IntN(most + 1) {
		owner := r.name()
		if r.IntN(3) > 0 {
			owner = pick(r, names...)
		}
		out = append(out, r.record(owner, pick(r, kinds...)))
	}
	return out
}

func (r *source) reply() question {
	name := r.name()
	// A DNAME record only makes a name too long if both are long.
	stretch := r.IntN(8) == 0
	if stretch {
		name = dnstest.MustName(long(r) + pick(r, "z.", "a.z."))
	}
	// Every name above this one is a possible zone, and other names are too.
	above := []dnstest.Name{name}
	for rest := name; rest != dnstest.Root; {
		rest = rest[1+int(rest[0]):]
		above = append(above, rest)
	}
	zone := pick(r, append(above, r.name())...)
	kind := pick[uint16](r, 1, 1, 1, 2, 5, 6, 28, 39, 43, 43, 46, 47, 16, 255)
	m := &dnstest.Msg{
		Rcode:     pick[uint16](r, 0, 0, 0, 0, 0, 0, 0, 0, 3, 3, 6, 1, 2, 5, 16, 19),
		Answer:    r.section(3, above, 1, 1, 5, 5, 39, 46, 46, 28, kind),
		Authority: r.section(6, above, 2, 2, 2, 6, 43, 46, 46, 47, 50),
	}
	if stretch {
		rr := r.record(pick(r, above[1:]...), dnstest.TypeDNAME)
		rr.Data = []byte(dnstest.MustName(long(r) + "z."))
		m.Answer = append(m.Answer, rr)
	}
	if m.Rcode > 15 || r.IntN(4) == 0 {
		m.EDNS = &dnstest.EDNS{Size: 1232, DO: true}
	}
	var hosts []dnstest.Name
	for _, rr := range m.Authority {
		if rr.Type == dnstest.TypeNS {
			hosts = append(hosts, dnstest.Name(rr.Data))
		}
	}
	m.Additional = r.section(4, append(hosts, name), 1, 28, 2, 46)
	return question{"a random reply", about(zone, name, kind, m), judge(zone, name, kind, m)}
}

// match changes at most a few things of a reply that fits its query.
func (r *source) match() question {
	name, kind := r.name(), pick[uint16](r, 1, 28, 43)
	id := uint16(r.Uint32())
	query := &dnstest.Msg{ID: id, Question: []dnstest.Question{{Name: name, Type: kind, Class: 1}}}
	reply := &dnstest.Msg{ID: id, Flags: dnstest.FlagQR | pick(r, 0, dnstest.FlagAA, dnstest.FlagTC|dnstest.FlagRA), Rcode: pick[uint16](r, 0, 3)}
	reply.Question = []dnstest.Question{{Name: pick(r, name, name.Lower(), upper(name)), Type: kind, Class: 1}}
	fits := byte(0)
	switch r.IntN(12) {
	case 0:
		reply.ID ^= 1 << r.IntN(16)
	case 1:
		reply.Flags &^= dnstest.FlagQR
	case 2:
		reply.Opcode = uint8(1 + r.IntN(15))
	case 3:
		reply.Question = nil
	case 4:
		reply.Question = append(reply.Question, reply.Question[0])
	case 5:
		reply.Question[0].Type ^= 1 << r.IntN(16)
	case 6:
		reply.Question[0].Class ^= 1 << r.IntN(16)
	case 7:
		reply.Question[0].Name = "\x01q" + name
	default:
		fits = 1
	}
	return question{"a random match", part(part([]byte{'R'}, query.Pack()), reply.Pack()), []byte{fits}}
}

func upper(name dnstest.Name) dnstest.Name { return dnstest.Name(strings.ToUpper(string(name))) }
